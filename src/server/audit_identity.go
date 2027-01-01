package server

import (
	"context"
	"log"
	"net/http"
	"strconv"
	"strings"

	auditlog "github.com/apimgr/dict/src/audit"
	"github.com/apimgr/dict/src/securitylog"
)

type torCircuitContextKey struct{}
type torBackendRequestContextKey struct{}
type i2pBackendRequestContextKey struct{}

func withTorCircuitID(ctx context.Context, circuitID uint32) context.Context {
	ctx = context.WithValue(ctx, torBackendRequestContextKey{}, struct{}{})
	return context.WithValue(ctx, torCircuitContextKey{}, circuitID)
}

// TorBackendHandler attaches the opaque circuit ID exported by Tor's PROXY header.
func TorBackendHandler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		address := normalizedClientAddress(r.RemoteAddr)
		ctx := context.WithValue(r.Context(), torBackendRequestContextKey{}, struct{}{})
		if address.IsValid() && address.Is6() {
			bytes := address.As16()
			circuitID := uint32(bytes[12])<<24 | uint32(bytes[13])<<16 | uint32(bytes[14])<<8 | uint32(bytes[15])
			ctx = context.WithValue(ctx, torCircuitContextKey{}, circuitID)
		}
		r = r.WithContext(ctx)
		next.ServeHTTP(w, r)
	})
}

func I2PBackendHandler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := context.WithValue(r.Context(), i2pBackendRequestContextKey{}, struct{}{})
		r = r.WithContext(ctx)
		next.ServeHTTP(w, r)
	})
}

func isI2PBackendRequest(r *http.Request) bool {
	_, ok := r.Context().Value(i2pBackendRequestContextKey{}).(struct{})
	return ok
}

func requestClientIP(r *http.Request, settings CORSSettings) string {
	if isI2PBackendRequest(r) {
		return "i2p"
	}
	return reportClientIP(r, settings)
}

func isTorBackendRequest(r *http.Request) bool {
	_, ok := r.Context().Value(torBackendRequestContextKey{}).(struct{})
	return ok
}

func auditClientIdentity(r *http.Request, settings CORSSettings) string {
	if isI2PBackendRequest(r) {
		return "i2p"
	}
	if isTorBackendRequest(r) {
		if circuitID, ok := r.Context().Value(torCircuitContextKey{}).(uint32); ok {
			return "tor:" + strconv.FormatUint(uint64(circuitID), 10)
		}
		return "tor"
	}
	return reportClientIP(r, settings)
}

func (s *Server) appendRequestAudit(r *http.Request, event auditlog.Event) {
	if s.auditLogger == nil && s.securityLogger == nil {
		return
	}
	settings := s.currentCORSSettings()
	actor := auditlog.Actor{Type: "anonymous", IP: auditClientIdentity(r, settings), UserAgent: r.UserAgent()}
	if s.validOperatorBearerToken(r) {
		actor.Type = "operator"
	} else if credential := ownerTokenCookieCredential(r); credential != "" {
		s.operatorTokenMu.RLock()
		store := s.ownerTokenStore
		s.operatorTokenMu.RUnlock()
		if store != nil {
			ownerID, valid, err := store.ConsentOwnerID(r.Context(), credential)
			if err != nil {
				log.Printf("WARN: audit owner lookup failed: %v", err)
			} else if valid {
				actor.Type = "owner"
				actor.ID = ownerID
			}
		}
	}
	event.Actor = actor
	event.Source = requestAuditSource(r, s.resolveRequestURL(r).baseURL)
	if s.auditLogger != nil {
		if _, err := s.auditLogger.Append(event); err != nil {
			log.Printf("ERROR: append audit event %s: %v", event.Name, err)
		}
	}
	if event.Category == "security" || strings.HasPrefix(event.Name, "security.") {
		s.appendSecurityLog(event)
	}
}

func (s *Server) appendSecurityLog(event auditlog.Event) {
	if s.securityLogger == nil {
		return
	}
	details := make(map[string]any, len(event.Details)+2)
	for key, value := range event.Details {
		details[key] = value
	}
	if event.Actor.IP != "" {
		details["ip"] = event.Actor.IP
	}
	if event.Name == "security.security_id_invalid" && event.Actor.UserAgent != "" {
		details["user_agent"] = event.Actor.UserAgent
	}
	message := event.Name
	switch event.Name {
	case "security.rate_limit_exceeded":
		message = "Rate limit exceeded from " + event.Actor.IP
	case "security.security_id_invalid":
		message = "Security report id rejected from " + event.Actor.IP
	case "security.csrf_failure":
		message = "CSRF validation failed from " + event.Actor.IP
	}
	if err := s.securityLogger.Append(securitylog.Event{
		Name: event.Name, Level: event.Severity, Message: message, Source: event.Source,
		Result: event.Result, Details: details,
	}); err != nil {
		log.Printf("ERROR: append security log event %s: %v", event.Name, err)
	}
}

func (s *Server) recordCSRFFailure(r *http.Request, reason string) {
	s.appendRequestAudit(r, auditlog.Event{
		Name: "security.csrf_failure", Category: "security", Severity: "warn", Result: "failure",
		Details: map[string]any{
			"ip": auditClientIdentity(r, s.currentCORSSettings()), "endpoint": requestAuditPath(r, s.resolveRequestURL(r).baseURL),
			"reason": reason,
		},
	})
}

func requestAuditSource(r *http.Request, baseURL string) string {
	path := requestAuditPath(r, baseURL)
	if isMCPAuthEndpoint(path) {
		return "mcp"
	}
	if strings.HasPrefix(path, "/api/") {
		return "api"
	}
	return "web"
}

func requestAuditPath(r *http.Request, baseURL string) string {
	path := r.URL.Path
	if baseURL != "" && strings.HasPrefix(path, baseURL+"/") {
		path = strings.TrimPrefix(path, baseURL)
	}
	return path
}
