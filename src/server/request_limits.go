package server

import (
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"
)

const maxConcurrentTransfersPerClient = 8

type requestLimitResponseWriter struct {
	http.ResponseWriter
	bodyTooLarge bool
	wroteHeader  bool
}

type requestLimitBody struct {
	body    io.ReadCloser
	writer  *requestLimitResponseWriter
	request *http.Request
	server  *Server
}

func (s *Server) requestLimitsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		settings := s.currentRateLimitSettings()
		if active := s.activeRequestCount.Add(1); active > int64(settings.MaxActiveRequests) {
			s.activeRequestCount.Add(-1)
			s.writeRequestUnavailable(w, r)
			return
		}
		defer s.activeRequestCount.Add(-1)
		class := "standard"
		if route, ok := s.currentRouteRegistry().Match(r.Method, r.URL.Path); ok {
			class = route.Class
		}
		transfer := class == "upload" || class == "download" || class == "stream"
		if transfer && !isAllowlistedRequest(r) {
			identity := requestClientIP(r, s.currentCORSSettings())
			if circuitID, ok := r.Context().Value(torCircuitContextKey{}).(uint32); ok {
				identity = "tor:" + strconv.FormatUint(uint64(circuitID), 10)
			}
			if identity == "" {
				identity = "unknown"
			}
			if !s.acquireTransfer(identity) {
				s.writeRateLimitResponse(w, r, time.Second, maxConcurrentTransfersPerClient)
				return
			}
			defer s.releaseTransfer(identity)
		}
		if class == "standard" || class == "job" {
			controller := http.NewResponseController(w)
			_ = controller.SetReadDeadline(time.Now().Add(settings.RequestReadTimeout))
			_ = controller.SetWriteDeadline(time.Now().Add(settings.RequestWriteTimeout))
			defer func() {
				_ = controller.SetReadDeadline(time.Time{})
				_ = controller.SetWriteDeadline(time.Time{})
			}()
		}
		if r.Body == nil || r.Body == http.NoBody || class == "upload" || class == "stream" || settings.MaxBodySizeBytes < 1 {
			next.ServeHTTP(w, r)
			return
		}
		if r.ContentLength > settings.MaxBodySizeBytes {
			s.writeRequestTooLarge(w, r)
			return
		}
		limitedWriter := &requestLimitResponseWriter{ResponseWriter: w}
		r.Body = &requestLimitBody{
			body: http.MaxBytesReader(limitedWriter, r.Body, settings.MaxBodySizeBytes), writer: limitedWriter, request: r, server: s,
		}
		next.ServeHTTP(limitedWriter, r)
	})
}

func (s *Server) acquireTransfer(identity string) bool {
	s.transferMu.Lock()
	defer s.transferMu.Unlock()
	if s.activeTransfers == nil {
		s.activeTransfers = make(map[string]int)
	}
	if s.activeTransfers[identity] >= maxConcurrentTransfersPerClient {
		return false
	}
	s.activeTransfers[identity]++
	return true
}

func (s *Server) releaseTransfer(identity string) {
	s.transferMu.Lock()
	defer s.transferMu.Unlock()
	if s.activeTransfers[identity] <= 1 {
		delete(s.activeTransfers, identity)
		return
	}
	s.activeTransfers[identity]--
}

func (s *Server) writeRequestUnavailable(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Retry-After", "1")
	if isAPIPath(r.URL.Path) {
		apiError(w, r, http.StatusServiceUnavailable, "error.unavailable")
		return
	}
	s.renderFrontendError(w, r, "error.unavailable", http.StatusServiceUnavailable)
}

func (w *requestLimitResponseWriter) Header() http.Header {
	return w.ResponseWriter.Header()
}

func (w *requestLimitResponseWriter) WriteHeader(statusCode int) {
	if w.bodyTooLarge || w.wroteHeader {
		return
	}
	w.wroteHeader = true
	w.ResponseWriter.WriteHeader(statusCode)
}

func (w *requestLimitResponseWriter) Write(body []byte) (int, error) {
	if w.bodyTooLarge {
		return len(body), nil
	}
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(body)
}

func (w *requestLimitResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func (w *requestLimitResponseWriter) rejectBodyTooLarge(request *http.Request, server *Server) {
	if w.wroteHeader {
		w.bodyTooLarge = true
		return
	}
	w.bodyTooLarge = true
	server.writeRequestTooLarge(w.ResponseWriter, request)
}

func (body *requestLimitBody) Read(target []byte) (int, error) {
	count, err := body.body.Read(target)
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		body.writer.rejectBodyTooLarge(body.request, body.server)
	}
	return count, err
}

func (body *requestLimitBody) Close() error {
	return body.body.Close()
}

func (s *Server) writeRequestTooLarge(w http.ResponseWriter, r *http.Request) {
	if isAPIPath(r.URL.Path) {
		apiError(w, r, http.StatusRequestEntityTooLarge, "error.content_too_large")
		return
	}
	s.renderFrontendError(w, r, "error.content_too_large", http.StatusRequestEntityTooLarge)
}
