package server

import (
	"context"
	"log"
	"net/http"
	"strings"

	auditlog "github.com/apimgr/dict/src/audit"
)

type privacySignalContextKey struct{}

type privacySignal struct {
	gpcOptOut bool
	dntOptOut bool
}

func (signal privacySignal) optOut() bool {
	return signal.gpcOptOut || signal.dntOptOut
}

func (signal privacySignal) notice() string {
	if signal.gpcOptOut {
		return "Sec-GPC: 1"
	}
	if signal.dntOptOut {
		return "DNT: 1"
	}
	return ""
}

func (signal privacySignal) auditValue() string {
	if signal.gpcOptOut {
		return "gpc"
	}
	if signal.dntOptOut {
		return "dnt"
	}
	return ""
}

func requestPrivacySignal(r *http.Request) privacySignal {
	signal, _ := r.Context().Value(privacySignalContextKey{}).(privacySignal)
	return signal
}

func (s *Server) privacySignalForRequest(r *http.Request) privacySignal {
	if signal, ok := r.Context().Value(privacySignalContextKey{}).(privacySignal); ok {
		return signal
	}
	settings := s.currentCORSSettings()
	honorGPC := settings.HonorSecGPC == nil || *settings.HonorSecGPC
	return privacySignal{
		gpcOptOut: honorGPC && strings.TrimSpace(r.Header.Get("Sec-GPC")) == "1",
		dntOptOut: settings.HonorDNT && strings.TrimSpace(r.Header.Get("DNT")) == "1",
	}
}

func (s *Server) privacySignalMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		signal := s.privacySignalForRequest(r)
		if !signal.optOut() {
			next.ServeHTTP(w, r)
			return
		}
		r = r.WithContext(context.WithValue(r.Context(), privacySignalContextKey{}, signal))
		r = withoutNonEssentialCookies(r)
		s.recordPrivacySignal(r, signal.auditValue())
		next.ServeHTTP(&privacySignalResponseWriter{ResponseWriter: w, request: r}, r)
	})
}

func withoutNonEssentialCookies(r *http.Request) *http.Request {
	filtered := r.Clone(r.Context())
	filtered.Header = r.Header.Clone()
	filtered.Header.Del("Cookie")
	for _, cookie := range r.Cookies() {
		if essentialPrivacyCookie(cookie.Name, r) {
			filtered.AddCookie(cookie)
		}
	}
	return filtered
}

func essentialPrivacyCookie(name string, r *http.Request) bool {
	return name == "cookie_consent" || name == "dict_build" ||
		name == ownerTokenCookieName || name == ownerTokenViewCookieName ||
		name == csrfCookieName(r)
}

type privacySignalResponseWriter struct {
	http.ResponseWriter
	request *http.Request
	wrote   bool
}

func (w *privacySignalResponseWriter) WriteHeader(status int) {
	if w.wrote {
		return
	}
	w.wrote = true
	w.Header().Set("Cache-Control", "private, no-store")
	filterNonEssentialSetCookies(w.Header(), w.request)
	w.ResponseWriter.WriteHeader(status)
}

func (w *privacySignalResponseWriter) Write(body []byte) (int, error) {
	if !w.wrote {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(body)
}

func (w *privacySignalResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func filterNonEssentialSetCookies(header http.Header, r *http.Request) {
	values := header.Values("Set-Cookie")
	if len(values) == 0 {
		return
	}
	header.Del("Set-Cookie")
	for _, value := range values {
		name, _, found := strings.Cut(value, "=")
		if found && (essentialPrivacyCookie(strings.TrimSpace(name), r) || strings.Contains(strings.ToLower(value), "max-age=0")) {
			header.Add("Set-Cookie", value)
		}
	}
}

func (s *Server) recordPrivacySignal(r *http.Request, signal string) {
	if s.auditLogger == nil {
		log.Printf("WARN: privacy signal audit logger unavailable")
		return
	}
	event := auditlog.Event{
		Name: "compliance.gpc_honored", Category: "compliance", Severity: "info",
		Actor:  auditlog.Actor{Type: "anonymous", IP: auditClientIdentity(r, s.currentCORSSettings()), UserAgent: r.UserAgent()},
		Source: "web", Result: "success", Target: map[string]any{"type": "visitor"},
		Details: map[string]any{"signal": signal},
	}
	if _, err := s.auditLogger.Append(event); err != nil {
		log.Printf("WARN: privacy signal audit append failed")
	}
}
