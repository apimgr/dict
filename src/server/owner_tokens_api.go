package server

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/apimgr/dict/src/database"
	"github.com/go-chi/chi/v5"
)

type ownerTokenIssueResponse struct {
	OwnerToken string `json:"owner_token"`
}

type ownerTokenSummary struct {
	ID          string  `json:"id"`
	Name        string  `json:"name"`
	Kind        string  `json:"kind"`
	Scope       string  `json:"scope"`
	TokenMasked string  `json:"token_masked"`
	CreatedAt   string  `json:"created_at"`
	LastUsedAt  *string `json:"last_used_at"`
	ExpiresAt   *string `json:"expires_at"`
	Status      string  `json:"status"`
}

type ownerTokensAPIResponse struct {
	Primary   ownerTokenSummary   `json:"primary"`
	Linked    []ownerTokenSummary `json:"linked"`
	MaxLinked int                 `json:"max_linked"`
}

type linkedTokenCreateRequest struct {
	Name      string `json:"name"`
	Scope     string `json:"scope"`
	Expires   string `json:"expires"`
	ExpiresOn string `json:"expires_on"`
}

type linkedTokenUpdateRequest struct {
	Name      *string `json:"name"`
	Expires   *string `json:"expires"`
	ExpiresOn *string `json:"expires_on"`
}

type ownerTokenRevokedResponse struct {
	ID     string `json:"id"`
	Status string `json:"status"`
}

type ownerRevokeRequest struct {
	Confirm string `json:"confirm"`
}

type ownerRevokeResponse struct {
	Tokens    int `json:"tokens"`
	Resources int `json:"resources"`
}

type linkedTokenCreateResponse struct {
	ownerTokenSummary
	LinkedToken string `json:"linked_token"`
}

type ownerTokenRevealResponse struct {
	ownerTokenSummary
	OwnerToken  string `json:"owner_token,omitempty"`
	LinkedToken string `json:"linked_token,omitempty"`
}

func (s *Server) issueOwnerTokenAPI(w http.ResponseWriter, r *http.Request) {
	s.operatorTokenMu.RLock()
	store := s.ownerTokenStore
	key := append([]byte(nil), s.ownerTokenKey...)
	s.operatorTokenMu.RUnlock()
	if store == nil || len(key) != 32 {
		apiError(w, r, http.StatusServiceUnavailable, "error.unavailable")
		return
	}
	if credential := bearerCredential(r); credential != "" {
		if s.validOperatorBearerToken(r) {
			s.recordAuthAttempt("operator_token", "success")
			apiError(w, r, http.StatusConflict, "error.conflict")
			return
		}
		if _, err := s.lookupOwnerTokenForAuth(r.Context(), store, credential); err == nil {
			apiError(w, r, http.StatusConflict, "error.conflict")
			return
		} else if !errors.Is(err, database.ErrInvalidOwnerToken) {
			apiError(w, r, http.StatusInternalServerError, "error.internal")
			return
		}
	}
	issued, err := store.CreateOwnerToken(r.Context(), key)
	if err != nil {
		apiError(w, r, http.StatusInternalServerError, "error.internal")
		return
	}
	if !s.recordOwnerTokenAudit(w, r, store, "token.created", issued.OwnerID, issued.ID, issued.Prefix, "issue", nil) {
		return
	}
	w.Header().Set("Cache-Control", "private, no-store")
	writeJSON(w, http.StatusCreated, map[string]any{
		"ok":   true,
		"data": ownerTokenIssueResponse{OwnerToken: issued.Value},
	})
}

func (s *Server) listOwnerTokensAPI(w http.ResponseWriter, r *http.Request) {
	s.operatorTokenMu.RLock()
	store := s.ownerTokenStore
	maxLinked := s.ownerTokenMaxLinked
	s.operatorTokenMu.RUnlock()
	if store == nil {
		apiError(w, r, http.StatusServiceUnavailable, "error.unavailable")
		return
	}
	credential := bearerCredential(r)
	if credential == "" {
		s.recordAuthAttempt("owner_token", "failed")
		w.Header().Set("WWW-Authenticate", "Bearer")
		apiError(w, r, http.StatusUnauthorized, "error.unauthorized")
		return
	}
	operator := s.validOperatorBearerToken(r)
	if operator {
		s.recordAuthAttempt("operator_token", "success")
	}
	var authenticated database.OwnerToken
	if operator {
		createdAt, err := store.OwnerCreatedAt(r.Context(), "system")
		if err != nil {
			apiError(w, r, http.StatusInternalServerError, "error.internal")
			return
		}
		authenticated = database.OwnerToken{ID: "system", OwnerID: "system", Kind: "primary", Name: "Operator token", Scope: "global", Prefix: "adm_", Last4: credential[max(0, len(credential)-4):], CreatedAt: createdAt, Status: "active"}
	} else {
		var err error
		authenticated, err = s.lookupOwnerTokenForAuth(r.Context(), store, credential)
		if err != nil {
			if errors.Is(err, database.ErrInvalidOwnerToken) {
				w.Header().Set("WWW-Authenticate", "Bearer")
				apiError(w, r, http.StatusUnauthorized, "error.unauthorized")
				return
			}
			apiError(w, r, http.StatusInternalServerError, "error.internal")
			return
		}
		if authenticated.Kind != "primary" || authenticated.Scope != "global" {
			w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_scope"`)
			apiError(w, r, http.StatusForbidden, "error.forbidden")
			return
		}
	}
	tokens, err := store.ListOwnerTokens(r.Context(), authenticated.OwnerID)
	if err != nil {
		apiError(w, r, http.StatusInternalServerError, "error.internal")
		return
	}
	response := ownerTokensAPIResponse{Linked: make([]ownerTokenSummary, 0), MaxLinked: maxLinked}
	if operator {
		response.Primary = ownerTokenSummary{ID: "system", Name: "Operator token", Kind: "primary", Scope: "global", TokenMasked: "adm_..." + authenticated.Last4, CreatedAt: time.Unix(authenticated.CreatedAt, 0).UTC().Format(time.RFC3339), Status: "active"}
	}
	for _, token := range tokens {
		item := ownerTokenSummary{
			ID: token.ID, Name: token.Name, Kind: token.Kind, Scope: token.Scope,
			TokenMasked: "own_..." + token.Last4,
			CreatedAt:   time.Unix(token.CreatedAt, 0).UTC().Format(time.RFC3339),
			Status:      token.Status,
		}
		if token.LastUsedAt.Valid {
			formatted := time.Unix(token.LastUsedAt.Int64, 0).UTC().Format(time.RFC3339)
			item.LastUsedAt = &formatted
		}
		if token.ExpiresAt.Valid {
			formatted := time.Unix(token.ExpiresAt.Int64, 0).UTC().Format(time.RFC3339)
			item.ExpiresAt = &formatted
		}
		if token.Kind == "primary" {
			response.Primary = item
		} else {
			response.Linked = append(response.Linked, item)
		}
	}
	if response.Primary.ID == "" {
		apiError(w, r, http.StatusUnauthorized, "error.unauthorized")
		return
	}
	w.Header().Set("Cache-Control", "private, no-store")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": response})
}

func (s *Server) createLinkedOwnerTokenAPI(w http.ResponseWriter, r *http.Request) {
	s.operatorTokenMu.RLock()
	store := s.ownerTokenStore
	key := append([]byte(nil), s.ownerTokenKey...)
	maxLinked := s.ownerTokenMaxLinked
	s.operatorTokenMu.RUnlock()
	if store == nil || len(key) != 32 {
		apiError(w, r, http.StatusServiceUnavailable, "error.unavailable")
		return
	}
	owner, ok := s.requirePrimaryOwnerToken(w, r, store)
	if !ok {
		return
	}
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		apiError(w, r, http.StatusUnsupportedMediaType, "error.unsupported_media_type")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	var request linkedTokenCreateRequest
	if err := decoder.Decode(&request); err != nil {
		apiError(w, r, http.StatusBadRequest, "error.invalid_token_request")
		return
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		apiError(w, r, http.StatusBadRequest, "error.invalid_token_request")
		return
	}
	request.Name = strings.TrimSpace(request.Name)
	if request.Name == "" || len([]rune(request.Name)) > 64 || (request.Scope != "" && request.Scope != "read" && request.Scope != "read-write") || (request.Expires != "" && request.ExpiresOn != "") {
		apiError(w, r, http.StatusBadRequest, "error.invalid_token_request")
		return
	}
	if request.Scope == "" {
		request.Scope = "read-write"
	}
	expiresAt, valid := linkedTokenExpiry(request.Expires, request.ExpiresOn, time.Now().UTC())
	if !valid {
		apiError(w, r, http.StatusBadRequest, "error.invalid_token_request")
		return
	}
	issued, err := store.CreateLinkedOwnerToken(r.Context(), owner.OwnerID, request.Name, request.Scope, expiresAt, maxLinked, key)
	if errors.Is(err, database.ErrOwnerTokenLimit) || errors.Is(err, database.ErrOwnerTokenNameExists) {
		apiError(w, r, http.StatusConflict, "error.conflict")
		return
	}
	if err != nil {
		apiError(w, r, http.StatusInternalServerError, "error.internal")
		return
	}
	if !s.recordOwnerTokenAudit(w, r, store, "token.created", owner.OwnerID, issued.ID, issued.Prefix, "api", nil) {
		return
	}
	createdAt := time.Now().UTC().Truncate(time.Second)
	item := ownerTokenSummary{
		ID: issued.ID, Name: request.Name, Kind: "linked", Scope: request.Scope,
		TokenMasked: "own_..." + issued.Last4, CreatedAt: createdAt.Format(time.RFC3339), Status: "active",
	}
	if expiresAt != nil {
		formatted := time.Unix(*expiresAt, 0).UTC().Format(time.RFC3339)
		item.ExpiresAt = &formatted
	}
	w.Header().Set("Cache-Control", "private, no-store")
	writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "data": linkedTokenCreateResponse{ownerTokenSummary: item, LinkedToken: issued.Value}})
}

func (s *Server) revealOwnerTokenAPI(w http.ResponseWriter, r *http.Request) {
	s.operatorTokenMu.RLock()
	store := s.ownerTokenStore
	key := append([]byte(nil), s.ownerTokenKey...)
	s.operatorTokenMu.RUnlock()
	if store == nil || len(key) != 32 {
		apiError(w, r, http.StatusServiceUnavailable, "error.unavailable")
		return
	}
	owner, ok := s.requirePrimaryOwnerToken(w, r, store)
	if !ok {
		return
	}
	if owner.OwnerID == "system" && strings.HasSuffix(r.URL.Path, "/tokens/primary/reveal") {
		apiError(w, r, http.StatusForbidden, "error.forbidden")
		return
	}
	tokenID := chi.URLParam(r, "token_id")
	kind := "linked"
	if strings.HasSuffix(r.URL.Path, "/tokens/primary/reveal") {
		tokenID = owner.ID
		kind = "primary"
	}
	tokens, err := store.ListOwnerTokens(r.Context(), owner.OwnerID)
	if err != nil {
		apiError(w, r, http.StatusInternalServerError, "error.internal")
		return
	}
	var summary *ownerTokenSummary
	var tokenPrefix string
	for _, token := range tokens {
		if token.ID != tokenID || token.Kind != kind {
			continue
		}
		item := ownerTokenSummary{ID: token.ID, Name: token.Name, Kind: token.Kind, Scope: token.Scope, TokenMasked: "own_..." + token.Last4, CreatedAt: time.Unix(token.CreatedAt, 0).UTC().Format(time.RFC3339), Status: token.Status}
		tokenPrefix = token.Prefix
		if token.LastUsedAt.Valid {
			value := time.Unix(token.LastUsedAt.Int64, 0).UTC().Format(time.RFC3339)
			item.LastUsedAt = &value
		}
		if token.ExpiresAt.Valid {
			value := time.Unix(token.ExpiresAt.Int64, 0).UTC().Format(time.RFC3339)
			item.ExpiresAt = &value
		}
		summary = &item
		break
	}
	if summary == nil {
		apiError(w, r, http.StatusNotFound, "error.not_found")
		return
	}
	value, err := store.RevealOwnerToken(r.Context(), owner.OwnerID, tokenID, key)
	if err != nil {
		apiError(w, r, http.StatusNotFound, "error.not_found")
		return
	}
	if !s.recordOwnerTokenAudit(w, r, store, "token.revealed", owner.OwnerID, tokenID, tokenPrefix, "api", nil) {
		return
	}
	response := ownerTokenRevealResponse{ownerTokenSummary: *summary}
	if kind == "primary" {
		response.OwnerToken = value
	} else {
		response.LinkedToken = value
	}
	w.Header().Set("Cache-Control", "private, no-store")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": response})
}

func (s *Server) rotateOwnerTokenAPI(w http.ResponseWriter, r *http.Request) {
	s.operatorTokenMu.RLock()
	store := s.ownerTokenStore
	key := append([]byte(nil), s.ownerTokenKey...)
	s.operatorTokenMu.RUnlock()
	if store == nil || len(key) != 32 {
		apiError(w, r, http.StatusServiceUnavailable, "error.unavailable")
		return
	}
	owner, ok := s.requirePrimaryOwnerToken(w, r, store)
	if !ok {
		return
	}
	if owner.OwnerID == "system" && strings.HasSuffix(r.URL.Path, "/tokens/primary/rotate") {
		apiError(w, r, http.StatusForbidden, "error.forbidden")
		return
	}
	tokenID := chi.URLParam(r, "token_id")
	kind := "linked"
	if strings.HasSuffix(r.URL.Path, "/tokens/primary/rotate") {
		tokenID = owner.ID
		kind = "primary"
	}
	issued, err := store.RotateOwnerToken(r.Context(), owner.OwnerID, tokenID, key)
	if errors.Is(err, database.ErrInvalidOwnerToken) {
		apiError(w, r, http.StatusNotFound, "error.not_found")
		return
	}
	if err != nil {
		apiError(w, r, http.StatusInternalServerError, "error.internal")
		return
	}
	if !s.recordOwnerTokenAudit(w, r, store, "token.rotated", owner.OwnerID, issued.ID, issued.Prefix, "api", nil) {
		return
	}
	tokens, err := store.ListOwnerTokens(r.Context(), owner.OwnerID)
	if err != nil {
		apiError(w, r, http.StatusInternalServerError, "error.internal")
		return
	}
	var item *ownerTokenSummary
	for _, token := range tokens {
		if token.ID != tokenID {
			continue
		}
		value := ownerTokenSummary{ID: token.ID, Name: token.Name, Kind: token.Kind, Scope: token.Scope, TokenMasked: "own_..." + token.Last4, CreatedAt: time.Unix(token.CreatedAt, 0).UTC().Format(time.RFC3339), Status: token.Status}
		if token.LastUsedAt.Valid {
			formatted := time.Unix(token.LastUsedAt.Int64, 0).UTC().Format(time.RFC3339)
			value.LastUsedAt = &formatted
		}
		if token.ExpiresAt.Valid {
			formatted := time.Unix(token.ExpiresAt.Int64, 0).UTC().Format(time.RFC3339)
			value.ExpiresAt = &formatted
		}
		item = &value
		break
	}
	if item == nil {
		apiError(w, r, http.StatusNotFound, "error.not_found")
		return
	}
	response := ownerTokenRevealResponse{ownerTokenSummary: *item}
	if kind == "primary" {
		response.OwnerToken = issued.Value
	} else {
		response.LinkedToken = issued.Value
	}
	w.Header().Set("Cache-Control", "private, no-store")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": response})
}

func (s *Server) updateLinkedOwnerTokenAPI(w http.ResponseWriter, r *http.Request) {
	store := s.getOwnerTokenStore()
	if store == nil {
		apiError(w, r, http.StatusServiceUnavailable, "error.unavailable")
		return
	}
	owner, ok := s.requirePrimaryOwnerToken(w, r, store)
	if !ok {
		return
	}
	var request linkedTokenUpdateRequest
	if !decodeLinkedTokenJSON(w, r, &request) {
		return
	}
	if (request.Name == nil && request.Expires == nil && request.ExpiresOn == nil) || (request.Expires != nil && request.ExpiresOn != nil) {
		apiError(w, r, http.StatusBadRequest, "error.invalid_token_request")
		return
	}
	var expiresAt *int64
	setExpiry := request.Expires != nil || request.ExpiresOn != nil
	if setExpiry {
		expires, expiresOn := "", ""
		if request.Expires != nil {
			expires = *request.Expires
		}
		if request.ExpiresOn != nil {
			expiresOn = *request.ExpiresOn
		}
		var valid bool
		expiresAt, valid = linkedTokenExpiry(expires, expiresOn, time.Now().UTC())
		if !valid {
			apiError(w, r, http.StatusBadRequest, "error.invalid_token_request")
			return
		}
	}
	tokenID := chi.URLParam(r, "token_id")
	err := store.UpdateLinkedOwnerToken(r.Context(), owner.OwnerID, tokenID, request.Name, expiresAt, setExpiry)
	if errors.Is(err, database.ErrInvalidOwnerToken) {
		apiError(w, r, http.StatusNotFound, "error.not_found")
		return
	}
	if errors.Is(err, database.ErrOwnerTokenNameExists) {
		apiError(w, r, http.StatusConflict, "error.conflict")
		return
	}
	if err != nil {
		apiError(w, r, http.StatusBadRequest, "error.invalid_token_request")
		return
	}
	tokens, err := store.ListOwnerTokens(r.Context(), owner.OwnerID)
	if err != nil {
		apiError(w, r, http.StatusInternalServerError, "error.internal")
		return
	}
	for _, token := range tokens {
		if token.ID == tokenID && token.Kind == "linked" {
			if !s.recordOwnerTokenAudit(w, r, store, "token.updated", owner.OwnerID, tokenID, token.Prefix, "api", nil) {
				return
			}
			w.Header().Set("Cache-Control", "private, no-store")
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": ownerTokenSummaryFromDatabase(token)})
			return
		}
	}
	apiError(w, r, http.StatusNotFound, "error.not_found")
}

func (s *Server) revokeLinkedOwnerTokenAPI(w http.ResponseWriter, r *http.Request) {
	store := s.getOwnerTokenStore()
	if store == nil {
		apiError(w, r, http.StatusServiceUnavailable, "error.unavailable")
		return
	}
	owner, ok := s.requirePrimaryOwnerToken(w, r, store)
	if !ok {
		return
	}
	tokenID := chi.URLParam(r, "token_id")
	tokens, listErr := store.ListOwnerTokens(r.Context(), owner.OwnerID)
	if listErr != nil {
		apiError(w, r, http.StatusInternalServerError, "error.internal")
		return
	}
	var tokenPrefix string
	for _, token := range tokens {
		if token.ID == tokenID && token.Kind == "linked" {
			tokenPrefix = token.Prefix
			break
		}
	}
	if tokenPrefix == "" {
		apiError(w, r, http.StatusNotFound, "error.not_found")
		return
	}
	if err := store.RevokeLinkedOwnerToken(r.Context(), owner.OwnerID, tokenID); errors.Is(err, database.ErrInvalidOwnerToken) {
		apiError(w, r, http.StatusNotFound, "error.not_found")
		return
	} else if err != nil {
		apiError(w, r, http.StatusInternalServerError, "error.internal")
		return
	}
	if !s.recordOwnerTokenAudit(w, r, store, "token.revoked", owner.OwnerID, tokenID, tokenPrefix, "api", nil) {
		return
	}
	w.Header().Set("Cache-Control", "private, no-store")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": ownerTokenRevokedResponse{ID: tokenID, Status: "revoked"}})
}

func (s *Server) recordOwnerTokenAudit(w http.ResponseWriter, r *http.Request, store *database.Store, action, ownerID, tokenID, prefix, source string, attributes map[string]int) bool {
	if value, ok := r.Context().Value(ownerTokenSourceContextKey{}).(string); ok && value != "" {
		source = value
	}
	actor := "owner"
	if ownerID == "system" && s.validOperatorBearerToken(r) {
		actor = "operator"
	}
	if err := store.RecordTokenAudit(r.Context(), action, ownerID, tokenID, prefix, source, actor, requestClientIP(r, s.currentCORSSettings()), attributes); err != nil {
		apiError(w, r, http.StatusInternalServerError, "error.internal")
		return false
	}
	return true
}

func (s *Server) revokePrimaryOwnerTokenAPI(w http.ResponseWriter, r *http.Request) {
	store := s.getOwnerTokenStore()
	if store == nil {
		apiError(w, r, http.StatusServiceUnavailable, "error.unavailable")
		return
	}
	owner, ok := s.requirePrimaryOwnerToken(w, r, store)
	if !ok {
		return
	}
	if owner.OwnerID == "system" {
		apiError(w, r, http.StatusForbidden, "error.forbidden")
		return
	}
	var request ownerRevokeRequest
	if !decodeLinkedTokenJSON(w, r, &request) {
		return
	}
	if len(request.Confirm) != len(owner.Last4) || subtle.ConstantTimeCompare([]byte(request.Confirm), []byte(owner.Last4)) != 1 {
		apiError(w, r, http.StatusBadRequest, "error.invalid_token_request")
		return
	}
	actor := "owner"
	if owner.OwnerID == "system" {
		actor = "operator"
	}
	tokenCount, err := store.RevokeOwner(r.Context(), owner.OwnerID, requestClientIP(r, s.currentCORSSettings()), s.operatorTokenAuditSource(r), actor)
	if errors.Is(err, database.ErrInvalidOwnerToken) {
		apiError(w, r, http.StatusNotFound, "error.not_found")
		return
	}
	if err != nil {
		apiError(w, r, http.StatusInternalServerError, "error.internal")
		return
	}
	w.Header().Set("Cache-Control", "private, no-store")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": ownerRevokeResponse{Tokens: tokenCount, Resources: 0}})
}

func (s *Server) getOwnerTokenStore() *database.Store {
	s.operatorTokenMu.RLock()
	store := s.ownerTokenStore
	s.operatorTokenMu.RUnlock()
	return store
}

func decodeLinkedTokenJSON(w http.ResponseWriter, r *http.Request, target any) bool {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		apiError(w, r, http.StatusUnsupportedMediaType, "error.unsupported_media_type")
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		var maxBytesError *http.MaxBytesError
		if errors.As(err, &maxBytesError) {
			apiError(w, r, http.StatusRequestEntityTooLarge, "error.content_too_large")
			return false
		}
		apiError(w, r, http.StatusBadRequest, "error.invalid_token_request")
		return false
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		apiError(w, r, http.StatusBadRequest, "error.invalid_token_request")
		return false
	}
	return true
}

func ownerTokenSummaryFromDatabase(token database.OwnerToken) ownerTokenSummary {
	item := ownerTokenSummary{ID: token.ID, Name: token.Name, Kind: token.Kind, Scope: token.Scope, TokenMasked: "own_..." + token.Last4, CreatedAt: time.Unix(token.CreatedAt, 0).UTC().Format(time.RFC3339), Status: token.Status}
	if token.LastUsedAt.Valid {
		value := time.Unix(token.LastUsedAt.Int64, 0).UTC().Format(time.RFC3339)
		item.LastUsedAt = &value
	}
	if token.ExpiresAt.Valid {
		value := time.Unix(token.ExpiresAt.Int64, 0).UTC().Format(time.RFC3339)
		item.ExpiresAt = &value
	}
	return item
}

func (s *Server) requirePrimaryOwnerToken(w http.ResponseWriter, r *http.Request, store *database.Store) (database.OwnerToken, bool) {
	credential := bearerCredential(r)
	if credential == "" {
		s.recordAuthAttempt("owner_token", "failed")
		w.Header().Set("WWW-Authenticate", "Bearer")
		apiError(w, r, http.StatusUnauthorized, "error.unauthorized")
		return database.OwnerToken{}, false
	}
	if s.validOperatorBearerToken(r) {
		s.recordAuthAttempt("operator_token", "success")
		createdAt, err := store.OwnerCreatedAt(r.Context(), "system")
		if err != nil {
			apiError(w, r, http.StatusServiceUnavailable, "error.unavailable")
			return database.OwnerToken{}, false
		}
		return database.OwnerToken{ID: "system", OwnerID: "system", Kind: "primary", Name: "Operator token", Scope: "global", Prefix: "adm_", Last4: credential[max(0, len(credential)-4):], CreatedAt: createdAt, Status: "active"}, true
	}
	owner, err := s.lookupOwnerTokenForAuth(r.Context(), store, credential)
	if err != nil {
		if errors.Is(err, database.ErrInvalidOwnerToken) {
			w.Header().Set("WWW-Authenticate", "Bearer")
			apiError(w, r, http.StatusUnauthorized, "error.unauthorized")
		} else {
			apiError(w, r, http.StatusInternalServerError, "error.internal")
		}
		return database.OwnerToken{}, false
	}
	if owner.Kind != "primary" || owner.Scope != "global" {
		w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_scope"`)
		apiError(w, r, http.StatusForbidden, "error.forbidden")
		return database.OwnerToken{}, false
	}
	return owner, true
}

func linkedTokenExpiry(expires, expiresOn string, now time.Time) (*int64, bool) {
	if expiresOn != "" {
		date, err := time.Parse("2006-01-02", expiresOn)
		if err != nil || date.Format("2006-01-02") != expiresOn || date.Before(time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)) {
			return nil, false
		}
		value := date.AddDate(0, 0, 1).Unix()
		return &value, true
	}
	switch expires {
	case "", "never":
		return nil, true
	case "7d":
		value := now.Add(7 * 24 * time.Hour).Unix()
		return &value, true
	case "30d":
		value := now.Add(30 * 24 * time.Hour).Unix()
		return &value, true
	case "90d":
		value := now.Add(90 * 24 * time.Hour).Unix()
		return &value, true
	case "1y":
		value := now.AddDate(1, 0, 0).Unix()
		return &value, true
	default:
		return nil, false
	}
}
