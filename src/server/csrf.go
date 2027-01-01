package server

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"

	"github.com/apimgr/dict/src/common/i18n"
)

const csrfTokenCookieName = "dict_csrf"
const csrfTokenHeaderName = "X-CSRF-Token"
const csrfFormBodyLimit = 1 << 20
const csrfFailureMessage = "CSRF token validation failed"

// SetCSRFTokenSecret installs the database-backed key used for signed CSRF tokens.
func (s *Server) SetCSRFTokenSecret(secret []byte) {
	s.csrfTokenSecretMu.Lock()
	defer s.csrfTokenSecretMu.Unlock()
	for index := range s.csrfTokenSecret {
		s.csrfTokenSecret[index] = 0
	}
	s.csrfTokenSecret = nil
	if len(secret) == sha256.Size {
		s.csrfTokenSecret = append([]byte(nil), secret...)
	}
}

func (s *Server) currentCSRFTokenSecret() []byte {
	s.csrfTokenSecretMu.RLock()
	defer s.csrfTokenSecretMu.RUnlock()
	return append([]byte(nil), s.csrfTokenSecret...)
}

func (s *Server) csrfToken(w http.ResponseWriter, r *http.Request) string {
	secret := s.currentCSRFTokenSecret()
	if len(secret) != sha256.Size {
		return ""
	}
	if cookie, err := r.Cookie(csrfTokenCookieName); err == nil && validSignedCSRFToken(secret, cookie.Value) {
		s.setCSRFTokenCookie(w, r, cookie.Value)
		return cookie.Value
	}
	var nonce [sha256.Size]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return ""
	}
	token := signedCSRFToken(secret, nonce[:])
	s.setCSRFTokenCookie(w, r, token)
	return token
}

func (s *Server) setCSRFTokenCookie(w http.ResponseWriter, r *http.Request, token string) {
	secure := s.resolveRequestURL(r).proto == "https"
	http.SetCookie(w, &http.Cookie{
		Name: csrfTokenCookieName, Value: token, Path: "/", Secure: secure,
		HttpOnly: false, SameSite: http.SameSiteLaxMode, MaxAge: 30 * 24 * 60 * 60,
	})
}

func signedCSRFToken(secret []byte, nonce []byte) string {
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write(csrfMACMessage(nonce))
	return base64.RawURLEncoding.EncodeToString(nonce) + "." + hex.EncodeToString(mac.Sum(nil))
}

func validSignedCSRFToken(secret []byte, token string) bool {
	if len(secret) != sha256.Size {
		return false
	}
	parts := strings.Split(token, ".")
	if len(parts) != 2 {
		return false
	}
	nonce, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil || len(nonce) != sha256.Size || base64.RawURLEncoding.EncodeToString(nonce) != parts[0] {
		return false
	}
	providedMAC, err := hex.DecodeString(parts[1])
	if err != nil || len(providedMAC) != sha256.Size || hex.EncodeToString(providedMAC) != parts[1] {
		return false
	}
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write(csrfMACMessage(nonce))
	return subtle.ConstantTimeCompare(mac.Sum(nil), providedMAC) == 1
}

func csrfMACMessage(nonce []byte) []byte {
	return append([]byte("csrf-v1|"), nonce...)
}

func (s *Server) csrfMiddleware(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !csrfMethodRequiresToken(r) || strings.TrimSpace(r.Header.Get("Authorization")) != "" || csrfWebSocketRequest(r) {
			next.ServeHTTP(w, r)
			return
		}
		if reason := s.csrfFailureReason(r); reason != "" {
			s.recordCSRFFailure(r, reason)
			s.writeCSRFError(w, r)
			return
		}
		next.ServeHTTP(w, r)
	}
}

func csrfMethodRequiresToken(r *http.Request) bool {
	switch r.Method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}

func csrfWebSocketRequest(r *http.Request) bool {
	return strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket")
}

func (s *Server) csrfFailureReason(r *http.Request) string {
	if site := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); site == "cross-site" {
		return "cross_site"
	} else if site == "" {
		origin := strings.TrimSpace(r.Header.Get("Origin"))
		if origin == "" {
			origin = strings.TrimSpace(r.Header.Get("Referer"))
		}
		if origin != "" && !strings.EqualFold(origin, "null") {
			parsed, err := url.Parse(origin)
			if err != nil || parsed.Hostname() == "" || !s.isOwnURLHost(parsed.Hostname()) {
				return "cross_site"
			}
		}
	}
	cookie, err := r.Cookie(csrfTokenCookieName)
	if err != nil || cookie.Value == "" {
		return "no_cookie"
	}
	if !validSignedCSRFToken(s.currentCSRFTokenSecret(), cookie.Value) {
		return "bad_signature"
	}
	fieldToken, bodyOK := csrfFormToken(r)
	if !bodyOK {
		return "no_field"
	}
	headerToken := r.Header.Get(csrfTokenHeaderName)
	if headerToken == "" && fieldToken == "" {
		return "no_field"
	}
	if headerToken != "" && fieldToken != "" && !constantStringEqual(headerToken, fieldToken) {
		return "mismatch"
	}
	submitted := headerToken
	if submitted == "" {
		submitted = fieldToken
	}
	if !constantStringEqual(cookie.Value, submitted) {
		return "mismatch"
	}
	return ""
}

func csrfFormToken(r *http.Request) (string, bool) {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/x-www-form-urlencoded" || r.Body == nil {
		return "", true
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, csrfFormBodyLimit+1))
	r.Body = io.NopCloser(bytes.NewReader(body))
	if err != nil || len(body) > csrfFormBodyLimit {
		return "", false
	}
	values, err := url.ParseQuery(string(body))
	if err != nil {
		return "", false
	}
	return values.Get("csrf_token"), true
}

func (s *Server) writeCSRFError(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if acceptsExplicit(r.Header.Get("Accept"), "application/json") {
		writeJSON(w, http.StatusForbidden, map[string]any{
			"ok": false, "error": "CSRF_FAILED", "message": csrfFailureMessage,
		})
		return
	}
	if acceptsExplicit(r.Header.Get("Accept"), "text/plain") {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, csrfFailureMessage+"\n")
		return
	}
	locale := i18n.Resolve(r)
	s.render(w, r, pageData{
		Page: "csrf-error", Title: "csrf.error.title", Error: locale.Messages["csrf.error.message"],
		ErrorHeading: locale.Messages["csrf.error.heading"], ErrorReturnURL: csrfReturnPath(r), StatusCode: http.StatusForbidden,
	})
}

func csrfReturnPath(r *http.Request) string {
	fallback := "/"
	referer := r.Referer()
	parsed, err := url.Parse(referer)
	if err != nil || referer == "" {
		return fallback
	}
	if parsed.IsAbs() {
		if (parsed.Scheme != "http" && parsed.Scheme != "https") || !strings.EqualFold(parsed.Host, r.Host) || parsed.User != nil {
			return fallback
		}
	} else if parsed.Host != "" || strings.HasPrefix(parsed.Path, "//") || !strings.HasPrefix(parsed.Path, "/") {
		return fallback
	}
	return parsed.RequestURI()
}
