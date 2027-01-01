package server

import (
	"errors"
	"net/http"

	"github.com/apimgr/dict/src/database"
)

type authCheckResponse struct {
	Kind string `json:"kind"`
}

func (s *Server) authCheckAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	credential := bearerCredential(r)
	if credential == "" {
		s.recordAuthAttempt("owner_token", "failed")
		w.Header().Set("WWW-Authenticate", "Bearer")
		apiError(w, r, http.StatusUnauthorized, "error.unauthorized")
		return
	}
	if s.validOperatorBearerToken(r) {
		s.recordAuthAttempt("operator_token", "success")
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": authCheckResponse{Kind: "operator"}})
		return
	}
	s.operatorTokenMu.RLock()
	store := s.ownerTokenStore
	s.operatorTokenMu.RUnlock()
	if store == nil {
		apiError(w, r, http.StatusServiceUnavailable, "error.unavailable")
		return
	}
	if _, err := s.validateOwnerTokenForAuth(r.Context(), store, credential); errors.Is(err, database.ErrInvalidOwnerToken) {
		w.Header().Set("WWW-Authenticate", "Bearer")
		apiError(w, r, http.StatusUnauthorized, "error.unauthorized")
		return
	} else if err != nil {
		apiError(w, r, http.StatusInternalServerError, "error.internal")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": authCheckResponse{Kind: "owner"}})
}
