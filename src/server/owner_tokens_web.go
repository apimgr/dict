package server

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/apimgr/dict/src/common/i18n"
	"github.com/apimgr/dict/src/database"
	"github.com/go-chi/chi/v5"
)

const ownerTokenCookieName = "dict_owner_token_unmmmcrg"
const ownerTokenViewCookieName = "dict_token_view"

func ownerCookieMaxAgeSeconds(value string) (int, bool) {
	value = strings.TrimSpace(strings.ToLower(value))
	if value == "" {
		return 0, false
	}
	if strings.HasSuffix(value, "y") {
		amount, err := strconv.ParseInt(strings.TrimSuffix(value, "y"), 10, 32)
		if err != nil || amount < 1 || amount > 20 {
			return 0, false
		}
		return int(amount * 365 * 24 * 60 * 60), true
	}
	if strings.HasSuffix(value, "d") {
		amount, err := strconv.ParseInt(strings.TrimSuffix(value, "d"), 10, 32)
		if err != nil || amount < 1 || amount > 3650 {
			return 0, false
		}
		return int(amount * 24 * 60 * 60), true
	}
	duration, err := time.ParseDuration(value)
	if err != nil || duration < time.Minute || duration > 20*365*24*time.Hour {
		return 0, false
	}
	return int(duration / time.Second), true
}

func (s *Server) ownerCookieSecure(r *http.Request) bool {
	resolved := s.resolveRequestURL(r)
	hostname := strings.ToLower(resolved.fqdn)
	if isOverlayHost(hostname, s.currentI2PAddress()) {
		return false
	}
	if isOverlayHost(hostname, s.currentTorAddress()) {
		return true
	}
	return resolved.proto == "https"
}

func (s *Server) setOwnerTokenCookie(w http.ResponseWriter, r *http.Request, value string) {
	s.operatorTokenMu.RLock()
	maxAge := s.ownerTokenCookieMaxAge
	s.operatorTokenMu.RUnlock()
	if maxAge < 1 {
		maxAge = 365 * 24 * 60 * 60
	}
	http.SetCookie(w, &http.Cookie{Name: ownerTokenCookieName, Value: value, Path: "/", HttpOnly: true, Secure: s.ownerCookieSecure(r), SameSite: http.SameSiteStrictMode, MaxAge: maxAge})
}

func (s *Server) clearOwnerTokenCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{Name: ownerTokenCookieName, Value: "", Path: "/", HttpOnly: true, Secure: s.ownerCookieSecure(r), SameSite: http.SameSiteStrictMode, MaxAge: -1})
}

func ownerTokenCookieCredential(r *http.Request) string {
	cookie, err := r.Cookie(ownerTokenCookieName)
	if err != nil {
		return ""
	}
	return cookie.Value
}

func linkedTokenExpiryChoice(token database.OwnerToken) string {
	if !token.ExpiresAt.Valid {
		return "never"
	}
	created := time.Unix(token.CreatedAt, 0).UTC()
	expires := token.ExpiresAt.Int64
	for _, choice := range []struct {
		value string
		at    int64
	}{
		{"7d", created.Add(7 * 24 * time.Hour).Unix()},
		{"30d", created.Add(30 * 24 * time.Hour).Unix()},
		{"90d", created.Add(90 * 24 * time.Hour).Unix()},
		{"1y", created.AddDate(1, 0, 0).Unix()},
	} {
		if expires == choice.at {
			return choice.value
		}
	}
	return "custom"
}

func (s *Server) setOwnerTokenViewCookie(w http.ResponseWriter, r *http.Request, card string) bool {
	if card == "" || strings.ContainsAny(card, ".\r\n") {
		return false
	}
	s.operatorTokenMu.RLock()
	key := append([]byte(nil), s.ownerTokenCookieKey...)
	s.operatorTokenMu.RUnlock()
	if len(key) != 32 {
		return false
	}
	var nonce [24]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return false
	}
	expires := time.Now().UTC().Add(time.Minute).Unix()
	payload := card + "." + base64.RawURLEncoding.EncodeToString(nonce[:]) + "." + strconv.FormatInt(expires, 10)
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte("v1." + payload))
	value := base64.RawURLEncoding.EncodeToString([]byte(payload)) + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	http.SetCookie(w, &http.Cookie{Name: ownerTokenViewCookieName, Value: value, Path: "/server/preferences/tokens", HttpOnly: true, Secure: s.ownerCookieSecure(r), SameSite: http.SameSiteStrictMode, MaxAge: 60})
	return true
}

func (s *Server) consumeOwnerTokenViewCookie(w http.ResponseWriter, r *http.Request, store *database.Store, now time.Time) (string, bool) {
	http.SetCookie(w, &http.Cookie{Name: ownerTokenViewCookieName, Value: "", Path: "/server/preferences/tokens", HttpOnly: true, Secure: s.ownerCookieSecure(r), SameSite: http.SameSiteStrictMode, MaxAge: -1})
	cookie, err := r.Cookie(ownerTokenViewCookieName)
	if err != nil {
		return "", false
	}
	separator := strings.LastIndexByte(cookie.Value, '.')
	if separator < 1 || separator == len(cookie.Value)-1 {
		return "", false
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(cookie.Value[:separator])
	if err != nil {
		return "", false
	}
	parts := strings.Split(string(payloadBytes), ".")
	if len(parts) != 3 || parts[0] == "" || len(parts[1]) < 32 {
		return "", false
	}
	expires, err := strconv.ParseInt(parts[2], 10, 64)
	if err != nil || expires <= now.Unix() {
		return "", false
	}
	s.operatorTokenMu.RLock()
	key := append([]byte(nil), s.ownerTokenCookieKey...)
	previousKey := append([]byte(nil), s.ownerTokenCookiePreviousKey...)
	previousUntil := s.ownerTokenCookiePreviousUntil
	s.operatorTokenMu.RUnlock()
	if len(key) != 32 {
		return "", false
	}
	provided, err := base64.RawURLEncoding.DecodeString(cookie.Value[separator+1:])
	if err != nil || len(provided) != sha256.Size || !validOwnerTokenViewMAC(key, string(payloadBytes), provided) && (len(previousKey) != 32 || !now.Before(previousUntil) || !validOwnerTokenViewMAC(previousKey, string(payloadBytes), provided)) {
		return "", false
	}
	nonce, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || len(nonce) != 24 {
		return "", false
	}
	consumed, err := store.ConsumeTokenViewNonce(r.Context(), parts[1], expires, now.Unix())
	if err != nil || !consumed {
		return "", false
	}
	return parts[0], true
}

func validOwnerTokenViewMAC(key []byte, payload string, provided []byte) bool {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte("v1." + payload))
	return hmac.Equal(provided, mac.Sum(nil))
}

func (s *Server) ownerTokensPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	s.operatorTokenMu.RLock()
	store := s.ownerTokenStore
	key := append([]byte(nil), s.ownerTokenKey...)
	maxLinked := s.ownerTokenMaxLinked
	s.operatorTokenMu.RUnlock()
	if store == nil || len(key) != 32 {
		localizedHTTPError(w, r, "error.unavailable", http.StatusServiceUnavailable)
		return
	}
	locale := i18n.Resolve(r)
	data := ownerTokensTemplateData{BaseURL: s.resolveRequestURL(r).baseURL, Messages: locale.Messages, MaxLinked: maxLinked, Linked: make([]ownerTokenTemplateToken, 0), TodayUTC: time.Now().UTC().Format("2006-01-02"), ResourceLabel: "items", NotDeletedMessage: i18n.Format(locale.Meta.Language, "tokens.browser.not_deleted", map[string]any{"resource_label": "items"})}
	if r.URL.Query().Get("error") != "" {
		data.FlashError = data.Messages["tokens.error.generic"]
		if r.URL.Query().Get("error") == "limit" {
			count, _ := strconv.Atoi(r.URL.Query().Get("count"))
			limit, _ := strconv.Atoi(r.URL.Query().Get("max"))
			data.FlashError = i18n.Pluralize(locale.Meta.Language, "plurals.tokens.merge.limit", count, map[string]any{"limit": limit})
		}
	}
	if r.URL.Query().Get("merged") == "1" {
		data.FlashNotice = i18n.Pluralize(locale.Meta.Language, "plurals.tokens.merge.notice", 0, map[string]any{"resource_label": data.ResourceLabel})
	}
	if r.URL.Query().Get("success") != "" {
		data.FlashNotice = data.Messages["tokens.success"]
	}
	credential := ownerTokenCookieCredential(r)
	var owner database.OwnerToken
	if credential != "" && s.validOperatorTokenValue(credential) {
		createdAt, err := store.OwnerCreatedAt(r.Context(), "system")
		if err == nil {
			owner = database.OwnerToken{ID: "system", OwnerID: "system", Kind: "primary", Scope: "global", Last4: credential[len(credential)-4:], CreatedAt: createdAt, Status: "active"}
			data.Operator = true
		}
	} else if credential != "" {
		var err error
		owner, err = s.lookupOwnerTokenForAuth(r.Context(), store, credential)
		if err != nil {
			s.clearOwnerTokenCookie(w, r)
		}
	}
	data.HasOwner = owner.OwnerID != ""
	if data.HasOwner {
		locale := i18n.ResolveWithDefault(r, s.currentLanguage())
		s.setOwnerTokenCookie(w, r, credential)
		data.Primary = ownerTokenSummary{ID: owner.ID, Name: owner.Name, Kind: owner.Kind, Scope: owner.Scope, TokenMasked: "own_..." + owner.Last4, CreatedAt: i18n.FormatTime(r, time.Unix(owner.CreatedAt, 0), locale.Meta.Language), Status: "active"}
		if data.Operator {
			data.Primary.Name = "Operator token"
			data.Primary.TokenMasked = "adm_..." + owner.Last4
		}
		data.PrimaryLast4 = owner.Last4
		tokens, err := store.ListOwnerTokens(r.Context(), owner.OwnerID)
		if err != nil {
			localizedHTTPError(w, r, "error.unavailable", http.StatusServiceUnavailable)
			return
		}
		for _, token := range tokens {
			if token.Kind == "primary" {
				continue
			}
			item := ownerTokenTemplateToken{Token: ownerTokenSummary{ID: token.ID, Name: token.Name, Kind: token.Kind, Scope: token.Scope, TokenMasked: "own_..." + token.Last4, CreatedAt: i18n.FormatTime(r, time.Unix(token.CreatedAt, 0), locale.Meta.Language), Status: token.Status}, ExpiryChoice: "never"}
			if token.Status == "active" {
				data.ActiveLinkedCount++
			}
			if token.LastUsedAt.Valid {
				value := i18n.FormatTime(r, time.Unix(token.LastUsedAt.Int64, 0), locale.Meta.Language)
				item.Token.LastUsedAt = &value
			}
			if token.ExpiresAt.Valid {
				value := time.Unix(token.ExpiresAt.Int64, 0)
				item.Expiry = i18n.FormatTime(r, value, locale.Meta.Language)
				item.ExpiryChoice = linkedTokenExpiryChoice(token)
				if item.ExpiryChoice == "custom" {
					item.ExpiryDate = value.UTC().Add(-time.Second).Format("2006-01-02")
				}
			}
			data.Linked = append(data.Linked, item)
		}
		data.LinkedCount = len(data.Linked)
		if card, ok := s.consumeOwnerTokenViewCookie(w, r, store, time.Now().UTC()); ok {
			if card == "primary" && !data.Operator {
				if value, err := store.RevealOwnerToken(r.Context(), owner.OwnerID, owner.ID, key); err == nil {
					data.RevealedCard, data.RevealedToken = card, value
					w.Header().Set("Cache-Control", "private, no-store")
				}
			} else {
				for _, item := range data.Linked {
					if item.Token.ID == card {
						if value, err := store.RevealOwnerToken(r.Context(), owner.OwnerID, card, key); err == nil {
							data.RevealedCard, data.RevealedToken = card, value
							w.Header().Set("Cache-Control", "private, no-store")
						}
						break
					}
				}
			}
		}
	}
	csrfToken := s.csrfToken(w, r)
	forms := []*ownerTokenFormFields{&data.Forms.NewToken, &data.Forms.Restore, &data.Forms.RestoreSaved, &data.Forms.PrimaryReveal, &data.Forms.PrimaryRotate, &data.Forms.PrimaryRevoke, &data.Forms.Forget, &data.Forms.CreateLinked}
	for i := range data.Linked {
		forms = append(forms, &data.Linked[i].Forms.Reveal, &data.Linked[i].Forms.Rotate, &data.Linked[i].Forms.Update, &data.Linked[i].Forms.Revoke)
	}
	for _, form := range forms {
		form.CSRFToken = csrfToken
	}
	content, err := renderOwnerTokensContent(data)
	if err != nil {
		localizedHTTPError(w, r, "error.internal", http.StatusInternalServerError)
		return
	}
	page := pageData{Page: "owner-tokens", Title: "tokens.title", OwnerTokensHTML: content, CSRFToken: csrfToken}
	s.render(w, r, page)
}

func (s *Server) forgetOwnerTokenBrowser(w http.ResponseWriter, r *http.Request) {
	if !s.validOwnerTokenWebForm(w, r) {
		return
	}
	s.clearOwnerTokenCookie(w, r)
	w.Header().Set("Clear-Site-Data", `"storage"`)
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, prefixURLPath(s.resolveRequestURL(r).baseURL, "/server/preferences/tokens"), http.StatusSeeOther)
}

func (s *Server) validOwnerTokenWebForm(w http.ResponseWriter, r *http.Request) bool {
	w.Header().Set("Cache-Control", "no-store")
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	if err := r.ParseForm(); err != nil {
		localizedHTTPError(w, r, "error.invalid_request", http.StatusBadRequest)
		return false
	}
	return true
}

type ownerTokenSourceContextKey struct{}

func (s *Server) ownerTokenWebIdentity(r *http.Request, store *database.Store) (database.OwnerToken, string, bool) {
	credential := ownerTokenCookieCredential(r)
	if credential == "" {
		s.recordAuthAttempt("owner_token", "failed")
		return database.OwnerToken{}, "", false
	}
	if s.validOperatorTokenValue(credential) {
		s.recordAuthAttempt("operator_token", "success")
		createdAt, err := store.OwnerCreatedAt(r.Context(), "system")
		if err != nil {
			return database.OwnerToken{}, credential, false
		}
		return database.OwnerToken{ID: "system", OwnerID: "system", Kind: "primary", Scope: "global", Last4: credential[len(credential)-4:], CreatedAt: createdAt}, credential, true
	}
	owner, err := s.lookupOwnerTokenForAuth(r.Context(), store, credential)
	if err != nil || owner.Kind != "primary" || owner.Scope != "global" {
		return database.OwnerToken{}, credential, false
	}
	return owner, credential, true
}

func (s *Server) callOwnerTokenAPI(w http.ResponseWriter, r *http.Request, path string, body []byte, handler http.HandlerFunc) *httptest.ResponseRecorder {
	store := s.getOwnerTokenStore()
	if store == nil {
		localizedHTTPError(w, r, "error.unavailable", http.StatusServiceUnavailable)
		return nil
	}
	_, credential, ok := s.ownerTokenWebIdentity(r, store)
	if !ok {
		if ownerTokenCookieCredential(r) != "" {
			s.clearOwnerTokenCookie(w, r)
		}
		localizedHTTPError(w, r, "error.authentication_required", http.StatusUnauthorized)
		return nil
	}
	s.setOwnerTokenCookie(w, r, credential)
	request := r.Clone(context.WithValue(r.Context(), ownerTokenSourceContextKey{}, "web"))
	request.URL = new(url.URL)
	*request.URL = *r.URL
	request.URL.Path = path
	request.Header = r.Header.Clone()
	request.Header.Set("Authorization", "Bearer "+credential)
	request.Header.Set("Content-Type", "application/json")
	request.Body = io.NopCloser(bytes.NewReader(body))
	routeContext := chi.NewRouteContext()
	if id := chi.URLParam(r, "token_id"); id != "" {
		routeContext.URLParams.Add("token_id", id)
	}
	request = request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, routeContext))
	response := httptest.NewRecorder()
	handler(response, request)
	return response
}

func (s *Server) redirectTokenAction(w http.ResponseWriter, r *http.Request, response *httptest.ResponseRecorder, card, anchor string, primary bool) {
	if response == nil {
		return
	}
	if response.Code < 200 || response.Code >= 300 {
		http.Redirect(w, r, prefixURLPath(s.resolveRequestURL(r).baseURL, "/server/preferences/tokens?error=invalid"), http.StatusSeeOther)
		return
	}
	var envelope struct {
		Data struct {
			OwnerToken  string `json:"owner_token"`
			LinkedToken string `json:"linked_token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		localizedHTTPError(w, r, "error.internal", http.StatusInternalServerError)
		return
	}
	if primary && envelope.Data.OwnerToken != "" {
		s.setOwnerTokenCookie(w, r, envelope.Data.OwnerToken)
	}
	if primary && envelope.Data.LinkedToken != "" {
		s.setOwnerTokenCookie(w, r, envelope.Data.LinkedToken)
	}
	if card != "" && !s.setOwnerTokenViewCookie(w, r, card) {
		localizedHTTPError(w, r, "error.internal", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	destination := "/server/preferences/tokens?success=1"
	if anchor != "" {
		destination += "#" + anchor
	}
	http.Redirect(w, r, prefixURLPath(s.resolveRequestURL(r).baseURL, destination), http.StatusSeeOther)
}

func (s *Server) createOwnerTokenForBrowser(w http.ResponseWriter, r *http.Request) {
	if !s.validOwnerTokenWebForm(w, r) {
		return
	}
	if credential := ownerTokenCookieCredential(r); credential != "" {
		if s.validOperatorTokenValue(credential) {
			s.setOwnerTokenCookie(w, r, credential)
			http.Redirect(w, r, prefixURLPath(s.resolveRequestURL(r).baseURL, "/server/preferences/tokens?error=invalid"), http.StatusSeeOther)
			return
		}
		store := s.getOwnerTokenStore()
		if store == nil {
			localizedHTTPError(w, r, "error.unavailable", http.StatusServiceUnavailable)
			return
		}
		if _, err := s.lookupOwnerTokenForAuth(r.Context(), store, credential); err == nil {
			s.setOwnerTokenCookie(w, r, credential)
			http.Redirect(w, r, prefixURLPath(s.resolveRequestURL(r).baseURL, "/server/preferences/tokens?error=invalid"), http.StatusSeeOther)
			return
		}
	}
	request := r.Clone(context.WithValue(r.Context(), ownerTokenSourceContextKey{}, "issue"))
	request.Header = r.Header.Clone()
	request.Header.Del("Authorization")
	response := httptest.NewRecorder()
	s.issueOwnerTokenAPI(response, request)
	s.redirectTokenAction(w, r, response, "primary", "primary", true)
}

func (s *Server) restoreOwnerTokenForBrowser(w http.ResponseWriter, r *http.Request) {
	if !s.validOwnerTokenWebForm(w, r) {
		return
	}
	credential := strings.TrimSpace(r.FormValue("token"))
	store := s.getOwnerTokenStore()
	if store == nil {
		localizedHTTPError(w, r, "error.unavailable", http.StatusServiceUnavailable)
		return
	}
	var restored database.OwnerToken
	if s.validOperatorTokenValue(credential) {
		createdAt, err := store.OwnerCreatedAt(r.Context(), "system")
		if err == nil {
			restored = database.OwnerToken{ID: "system", OwnerID: "system", Kind: "primary", Scope: "global", CreatedAt: createdAt}
		}
	} else {
		var err error
		restored, err = s.lookupOwnerTokenForAuth(r.Context(), store, credential)
		if err != nil || restored.Kind != "primary" || restored.Scope != "global" {
			restored = database.OwnerToken{}
		}
	}
	if restored.OwnerID == "" {
		http.Redirect(w, r, prefixURLPath(s.resolveRequestURL(r).baseURL, "/server/preferences/tokens?error=invalid"), http.StatusSeeOther)
		return
	}
	current, _, validCurrent := s.ownerTokenWebIdentity(r, store)
	didMerge := validCurrent && current.OwnerID != restored.OwnerID && current.OwnerID != "system" && restored.OwnerID != "system"
	if didMerge {
		_, _, err := store.MergeOwner(r.Context(), current.OwnerID, restored.OwnerID, time.Now().UTC().Format("2006-01-02"), restored.Prefix, requestClientIP(r, s.currentCORSSettings()), s.ownerTokenMaxLinked)
		if err != nil {
			if errors.Is(err, database.ErrOwnerTokenMergeLimit) {
				count, countErr := store.OwnerMergeLinkedTokenCount(r.Context(), current.OwnerID, restored.OwnerID)
				if countErr == nil {
					destination := fmt.Sprintf("/server/preferences/tokens?error=limit&count=%d&max=%d", count, s.ownerTokenMaxLinked)
					http.Redirect(w, r, prefixURLPath(s.resolveRequestURL(r).baseURL, destination), http.StatusSeeOther)
					return
				}
			}
			http.Redirect(w, r, prefixURLPath(s.resolveRequestURL(r).baseURL, "/server/preferences/tokens?error=invalid"), http.StatusSeeOther)
			return
		}
	}
	if !didMerge {
		if s.validOperatorTokenValue(credential) {
			if err := store.RecordTokenAudit(r.Context(), "token.restored", "system", "", "adm_", "web", "operator", requestClientIP(r, s.currentCORSSettings()), nil); err != nil {
				localizedHTTPError(w, r, "error.internal", http.StatusInternalServerError)
				return
			}
		} else if err := store.RecordTokenAudit(r.Context(), "token.restored", restored.OwnerID, restored.ID, restored.Prefix, "web", "owner", requestClientIP(r, s.currentCORSSettings()), nil); err != nil {
			localizedHTTPError(w, r, "error.internal", http.StatusInternalServerError)
			return
		}
	}
	s.setOwnerTokenCookie(w, r, credential)
	w.Header().Set("Cache-Control", "no-store")
	destination := "/server/preferences/tokens"
	if didMerge {
		destination += "?merged=1"
	}
	http.Redirect(w, r, prefixURLPath(s.resolveRequestURL(r).baseURL, destination), http.StatusSeeOther)
}

func (s *Server) revealPrimaryOwnerTokenForBrowser(w http.ResponseWriter, r *http.Request) {
	if !s.validOwnerTokenWebForm(w, r) {
		return
	}
	response := s.callOwnerTokenAPI(w, r, "/api/"+apiVersion+"/server/preferences/tokens/primary/reveal", []byte("{}"), s.revealOwnerTokenAPI)
	s.redirectTokenAction(w, r, response, "primary", "primary", false)
}

func (s *Server) rotatePrimaryOwnerTokenForBrowser(w http.ResponseWriter, r *http.Request) {
	if !s.validOwnerTokenWebForm(w, r) {
		return
	}
	response := s.callOwnerTokenAPI(w, r, "/api/"+apiVersion+"/server/preferences/tokens/primary/rotate", []byte("{}"), s.rotateOwnerTokenAPI)
	s.redirectTokenAction(w, r, response, "primary", "primary", true)
}

func (s *Server) revokePrimaryOwnerTokenForBrowser(w http.ResponseWriter, r *http.Request) {
	if !s.validOwnerTokenWebForm(w, r) {
		return
	}
	body, _ := json.Marshal(ownerRevokeRequest{Confirm: r.FormValue("confirm")})
	response := s.callOwnerTokenAPI(w, r, "/api/"+apiVersion+"/server/preferences/tokens/primary", body, s.revokePrimaryOwnerTokenAPI)
	if response == nil {
		return
	}
	if response.Code != http.StatusOK {
		http.Redirect(w, r, prefixURLPath(s.resolveRequestURL(r).baseURL, "/server/preferences/tokens?error=invalid"), http.StatusSeeOther)
		return
	}
	s.clearOwnerTokenCookie(w, r)
	s.setTokenRevocationClearSiteData(w)
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, "/server/preferences/tokens", http.StatusSeeOther)
}

func (s *Server) createLinkedOwnerTokenForBrowser(w http.ResponseWriter, r *http.Request) {
	if !s.validOwnerTokenWebForm(w, r) {
		return
	}
	body, _ := json.Marshal(linkedTokenCreateRequest{Name: r.FormValue("name"), Scope: r.FormValue("scope"), Expires: r.FormValue("expires"), ExpiresOn: r.FormValue("expires_on")})
	response := s.callOwnerTokenAPI(w, r, "/api/"+apiVersion+"/server/preferences/tokens", body, s.createLinkedOwnerTokenAPI)
	var envelope struct {
		Data struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if response != nil && response.Code >= 200 && response.Code < 300 {
		_ = json.Unmarshal(response.Body.Bytes(), &envelope)
	}
	s.redirectTokenAction(w, r, response, envelope.Data.ID, "token-"+envelope.Data.ID, false)
}

func (s *Server) linkedTokenWebAction(w http.ResponseWriter, r *http.Request, apiPath string, body []byte, handler http.HandlerFunc, reveal, rotate bool) {
	if !s.validOwnerTokenWebForm(w, r) {
		return
	}
	response := s.callOwnerTokenAPI(w, r, "/api/"+apiVersion+"/server/preferences/tokens/"+chi.URLParam(r, "token_id")+apiPath, body, handler)
	id := chi.URLParam(r, "token_id")
	card := ""
	if reveal || rotate {
		card = id
	}
	s.redirectTokenAction(w, r, response, card, "token-"+id, false)
}

func (s *Server) revealLinkedOwnerTokenForBrowser(w http.ResponseWriter, r *http.Request) {
	s.linkedTokenWebAction(w, r, "/reveal", []byte("{}"), s.revealOwnerTokenAPI, true, false)
}
func (s *Server) rotateLinkedOwnerTokenForBrowser(w http.ResponseWriter, r *http.Request) {
	s.linkedTokenWebAction(w, r, "/rotate", []byte("{}"), s.rotateOwnerTokenAPI, false, true)
}
func (s *Server) updateLinkedOwnerTokenForBrowser(w http.ResponseWriter, r *http.Request) {
	if !s.validOwnerTokenWebForm(w, r) {
		return
	}
	name := r.FormValue("name")
	request := linkedTokenUpdateRequest{Name: &name}
	if expiresOn := r.FormValue("expires_on"); expiresOn != "" {
		request.ExpiresOn = &expiresOn
	} else {
		expires := r.FormValue("expires")
		request.Expires = &expires
	}
	body, _ := json.Marshal(request)
	path := "/api/" + apiVersion + "/server/preferences/tokens/" + chi.URLParam(r, "token_id")
	response := s.callOwnerTokenAPI(w, r, path, body, s.updateLinkedOwnerTokenAPI)
	http.Redirect(w, r, tokenActionRedirect(s.resolveRequestURL(r).baseURL, response, "token-"+chi.URLParam(r, "token_id")), http.StatusSeeOther)
}
func (s *Server) revokeLinkedOwnerTokenForBrowser(w http.ResponseWriter, r *http.Request) {
	if !s.validOwnerTokenWebForm(w, r) {
		return
	}
	response := s.callOwnerTokenAPI(w, r, "/api/"+apiVersion+"/server/preferences/tokens/"+chi.URLParam(r, "token_id"), nil, s.revokeLinkedOwnerTokenAPI)
	if response != nil && response.Code >= 200 && response.Code < 300 && s.currentPageSettings().ClearSiteDataOnTokenRevocation {
		s.setTokenRevocationClearSiteData(w)
	}
	s.redirectTokenAction(w, r, response, "", "token-"+chi.URLParam(r, "token_id"), false)
}

func (s *Server) setTokenRevocationClearSiteData(w http.ResponseWriter) {
	settings := s.currentPageSettings()
	if !settings.ClearSiteDataOnTokenRevocation {
		return
	}
	value := `"cache", "storage"`
	if settings.ClearSiteDataExecutionContexts {
		value += `, "executionContexts"`
	}
	w.Header().Set("Clear-Site-Data", value)
}
func tokenActionRedirect(base string, response *httptest.ResponseRecorder, anchor string) string {
	if response != nil && (response.Code < 200 || response.Code >= 300) {
		return prefixURLPath(base, "/server/preferences/tokens?error=invalid")
	}
	return prefixURLPath(base, "/server/preferences/tokens?success=1#"+anchor)
}

func (s *Server) operatorTokenAuditSource(r *http.Request) string {
	if value, ok := r.Context().Value(ownerTokenSourceContextKey{}).(string); ok && value != "" {
		return value
	}
	return "api"
}
