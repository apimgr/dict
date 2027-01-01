package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"mime"
	"net/http"
	"sync"
	"time"
)

const submissionBodyHashLimit = 1 << 20

type submissionGuard struct {
	mu      sync.Mutex
	entries map[string]*submissionResult
	ttl     time.Duration
}

type submissionResult struct {
	done    chan struct{}
	header  http.Header
	body    []byte
	status  int
	waiters int
}

type submissionResponseWriter struct {
	header http.Header
	body   bytes.Buffer
	status int
}

type submissionReplayBody struct {
	io.Reader
	closer io.Closer
}

func (body submissionReplayBody) Close() error {
	return body.closer.Close()
}

func (w *submissionResponseWriter) Header() http.Header {
	return w.header
}

func (w *submissionResponseWriter) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
}

func (w *submissionResponseWriter) Write(body []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.body.Write(body)
}

func (s *Server) inFlightSubmissionMiddleware(next http.Handler) http.Handler {
	s.submissionGuardMu.Lock()
	if s.submissionGuard == nil {
		s.submissionGuard = newSubmissionGuard(5 * time.Second)
	}
	guard := s.submissionGuard
	s.submissionGuardMu.Unlock()
	return guard.middleware(s, next)
}

func newSubmissionGuard(ttl time.Duration) *submissionGuard {
	return &submissionGuard{entries: make(map[string]*submissionResult), ttl: ttl}
}

func (guard *submissionGuard) middleware(server *Server, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || !isFormSubmission(r) {
			next.ServeHTTP(w, r)
			return
		}
		key, ok := server.submissionKey(r)
		if !ok {
			next.ServeHTTP(w, r)
			return
		}
		body, ok := readSubmissionBody(r)
		if !ok {
			next.ServeHTTP(w, r)
			return
		}
		key = submissionRequestKey(key, r, body)

		guard.mu.Lock()
		if existing := guard.entries[key]; existing != nil {
			existing.waiters++
			guard.mu.Unlock()
			select {
			case <-existing.done:
				writeSubmissionResult(w, existing)
			case <-r.Context().Done():
			}
			guard.mu.Lock()
			existing.waiters--
			guard.mu.Unlock()
			return
		}
		result := &submissionResult{done: make(chan struct{})}
		guard.entries[key] = result
		guard.mu.Unlock()

		response := &submissionResponseWriter{header: w.Header().Clone()}
		defer func() {
			if recovered := recover(); recovered != nil {
				response.status = http.StatusInternalServerError
				guard.finish(key, result, response)
				panic(recovered)
			}
		}()
		next.ServeHTTP(response, r)
		if response.status == 0 {
			response.status = http.StatusOK
		}
		guard.finish(key, result, response)
		writeSubmissionResult(w, result)
	})
}

func isFormSubmission(r *http.Request) bool {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	return err == nil && (mediaType == "application/x-www-form-urlencoded" || mediaType == "multipart/form-data")
}

func readSubmissionBody(r *http.Request) ([]byte, bool) {
	if r.Body == nil || r.Body == http.NoBody {
		return nil, true
	}
	original := r.Body
	body, err := io.ReadAll(io.LimitReader(original, submissionBodyHashLimit+1))
	if err != nil || len(body) > submissionBodyHashLimit {
		r.Body = submissionReplayBody{Reader: io.MultiReader(bytes.NewReader(body), original), closer: original}
		return nil, false
	}
	_ = original.Close()
	r.Body = io.NopCloser(bytes.NewReader(body))
	return body, true
}

func (s *Server) submissionKey(r *http.Request) (string, bool) {
	identity := ownerTokenCookieCredential(r)
	if identity != "" {
		digest := sha256.Sum256([]byte(identity))
		identity = "owner:" + hex.EncodeToString(digest[:])
	} else {
		identity = requestClientIP(r, s.currentCORSSettings())
		if identity == "" {
			return "", false
		}
		identity = "ip:" + identity
	}
	return identity, true
}

func submissionRequestKey(identity string, r *http.Request, body []byte) string {
	bodyDigest := sha256.Sum256(body)
	hash := sha256.New()
	for _, value := range []string{identity, r.Method, r.URL.RequestURI(), hex.EncodeToString(bodyDigest[:])} {
		_, _ = io.WriteString(hash, value)
		_, _ = hash.Write([]byte{0})
	}
	return hex.EncodeToString(hash.Sum(nil))
}

func (guard *submissionGuard) finish(key string, result *submissionResult, response *submissionResponseWriter) {
	guard.mu.Lock()
	result.header = response.header.Clone()
	result.body = append([]byte(nil), response.body.Bytes()...)
	result.status = response.status
	close(result.done)
	time.AfterFunc(guard.ttl, func() {
		guard.mu.Lock()
		if guard.entries[key] == result {
			delete(guard.entries, key)
		}
		guard.mu.Unlock()
	})
	guard.mu.Unlock()
}

func writeSubmissionResult(w http.ResponseWriter, result *submissionResult) {
	for key := range w.Header() {
		delete(w.Header(), key)
	}
	for key, values := range result.header {
		w.Header()[key] = append([]string(nil), values...)
	}
	w.WriteHeader(result.status)
	if len(result.body) > 0 {
		_, _ = w.Write(result.body)
	}
}
