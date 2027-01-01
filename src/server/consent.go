package server

import (
	"encoding/json"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"

	auditlog "github.com/apimgr/dict/src/audit"
	"github.com/apimgr/dict/src/database"
)

type cookieConsent struct {
	Essential   bool  `json:"essential"`
	Preferences bool  `json:"preferences"`
	Analytics   bool  `json:"analytics"`
	Timestamp   int64 `json:"timestamp"`
}

func decodeCookieConsent(r *http.Request) (cookieConsent, bool) {
	cookie, err := r.Cookie("cookie_consent")
	if err != nil {
		return cookieConsent{}, false
	}
	value, err := url.PathUnescape(cookie.Value)
	if err != nil {
		return cookieConsent{}, false
	}
	var consent cookieConsent
	decoder := json.NewDecoder(strings.NewReader(value))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&consent); err != nil || !consent.Essential || consent.Timestamp <= 0 {
		return cookieConsent{}, false
	}
	return consent, true
}

func (s *Server) saveCookieConsent(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	if err := r.ParseForm(); err != nil {
		localizedHTTPError(w, r, "error.invalid_request", http.StatusBadRequest)
		return
	}

	choice := r.FormValue("choice")
	if !s.applyCookieConsentChoice(w, r, choice) {
		return
	}
	baseURL := s.resolveRequestURL(r).baseURL
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, consentRedirectTarget(r, baseURL), http.StatusSeeOther)
}

func (s *Server) applyCookieConsentChoice(w http.ResponseWriter, r *http.Request, choice string) bool {
	consent := cookieConsent{Essential: true, Timestamp: time.Now().Unix()}
	settings := s.currentPageSettings()
	optOut := s.privacySignalForRequest(r).optOut()
	switch choice {
	case "accept":
		consent.Preferences = !optOut && settings.PreferencesCookiesEnabled
		consent.Analytics = !optOut && settings.AnalyticsCookiesEnabled
	case "decline":
	case "save":
		consent.Preferences = !optOut && settings.PreferencesCookiesEnabled && r.Form.Has("consent_preferences")
		consent.Analytics = !optOut && settings.AnalyticsCookiesEnabled && r.Form.Has("consent_analytics")
	default:
		localizedHTTPError(w, r, "error.invalid_request", http.StatusBadRequest)
		return false
	}
	previous, previouslySet := decodeCookieConsent(r)
	if choice != "decline" && previouslySet && previous.Preferences == consent.Preferences && previous.Analytics == consent.Analytics {
		return true
	}
	if !s.recordConsentAudit(w, r, consent) {
		return false
	}

	encoded, err := json.Marshal(consent)
	if err != nil {
		localizedHTTPError(w, r, "error.internal", http.StatusInternalServerError)
		return false
	}
	baseURL := s.resolveRequestURL(r).baseURL
	http.SetCookie(w, &http.Cookie{
		Name: "cookie_consent", Value: url.PathEscape(string(encoded)),
		Path: prefixURLPath(baseURL, "/"), Secure: s.ownerCookieSecure(r),
		SameSite: http.SameSiteLaxMode, MaxAge: 86400 * 365,
	})

	w.Header().Set("Cache-Control", "no-store")
	if settings.ClearSiteDataOnConsentWithdrawal && (choice == "decline" || previouslySet &&
		(previous.Preferences && !consent.Preferences || previous.Analytics && !consent.Analytics)) {
		w.Header().Set("Clear-Site-Data", `"cache", "storage"`)
	}
	return true
}

func (s *Server) recordConsentAudit(w http.ResponseWriter, r *http.Request, consent cookieConsent) bool {
	s.operatorTokenMu.RLock()
	store := s.ownerTokenStore
	s.operatorTokenMu.RUnlock()
	ownerID := ""
	credential := ownerTokenCookieCredential(r)
	if store != nil && credential != "" {
		if s.validOperatorTokenValue(credential) {
			ownerID = "system"
		} else {
			var valid bool
			var err error
			ownerID, valid, err = store.ConsentOwnerID(r.Context(), credential)
			if err != nil {
				log.Printf("compliance.consent_updated actor lookup failed: %v", err)
				localizedHTTPError(w, r, "error.internal", http.StatusInternalServerError)
				return false
			}
			if !valid {
				ownerID = ""
			}
		}
	}
	settings := s.currentCORSSettings()
	policyVersion := s.currentPageSettings().ConsentPolicyVersion
	if policyVersion == "" {
		policyVersion = "1"
	}
	value := database.ConsentAuditValue{Essential: true, Preferences: consent.Preferences, Analytics: consent.Analytics}
	if s.auditLogger != nil {
		actor := auditlog.Actor{Type: "anonymous", IP: auditClientIdentity(r, settings), UserAgent: r.UserAgent()}
		target := map[string]any{"type": "visitor"}
		if ownerID == "system" {
			actor.Type = "operator"
		} else if ownerID != "" {
			actor.Type = "owner"
			actor.ID = ownerID
			target["type"] = "owner"
			target["id"] = ownerID
		}
		_, err := s.auditLogger.Append(auditlog.Event{
			Name: "compliance.consent_updated", Category: "compliance", Severity: "info",
			Actor: actor, Source: "web", Result: "success", Target: target,
			Details: map[string]any{
				"consent_type": "cookie", "new_value": value, "policy_version": policyVersion,
			},
		})
		if err != nil {
			log.Printf("compliance.consent_updated audit file append failed: %v", err)
			localizedHTTPError(w, r, "error.internal", http.StatusInternalServerError)
			return false
		}
	}
	if store == nil {
		return true
	}
	if err := store.RecordConsentAudit(r.Context(), value, policyVersion, ownerID, auditClientIdentity(r, settings)); err != nil {
		log.Printf("compliance.consent_updated audit write failed: %v", err)
		localizedHTTPError(w, r, "error.internal", http.StatusInternalServerError)
		return false
	}
	return true
}

func consentRedirectTarget(r *http.Request, baseURL string) string {
	fallback := prefixURLPath(baseURL, "/")
	referer, err := url.Parse(r.Header.Get("Referer"))
	if err != nil || referer.Scheme == "" || referer.Host == "" || !strings.EqualFold(referer.Host, r.Host) ||
		(referer.Scheme != "http" && referer.Scheme != "https") || referer.User != nil ||
		strings.ContainsAny(referer.RequestURI(), "\r\n\\") || strings.HasPrefix(referer.EscapedPath(), "//") {
		return fallback
	}
	target := referer.RequestURI()
	if target == "" || !strings.HasPrefix(target, "/") {
		return fallback
	}
	return target
}

func (s *Server) saveCCPAOptOut(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	if err := r.ParseForm(); err != nil {
		localizedHTTPError(w, r, "error.invalid_request", http.StatusBadRequest)
		return
	}
	baseURL := s.resolveRequestURL(r).baseURL
	if s.currentPageSettings().DataSold && !s.privacySignalForRequest(r).optOut() {
		if r.Form.Has("ccpa_opt_out") {
			http.SetCookie(w, &http.Cookie{
				Name: "ccpa_opt_out", Value: "true", Path: prefixURLPath(baseURL, "/"),
				HttpOnly: true, Secure: s.ownerCookieSecure(r), SameSite: http.SameSiteLaxMode, MaxAge: 86400 * 365,
			})
		} else {
			http.SetCookie(w, &http.Cookie{
				Name: "ccpa_opt_out", Value: "", Path: prefixURLPath(baseURL, "/"),
				HttpOnly: true, Secure: s.ownerCookieSecure(r), SameSite: http.SameSiteLaxMode, MaxAge: -1,
			})
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, consentRedirectTarget(r, baseURL), http.StatusSeeOther)
}
