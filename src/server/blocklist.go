package server

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/apimgr/dict/src/blocklist"
	"github.com/go-chi/chi/v5"
)

type blocklistDetailResponse struct {
	OK   bool             `json:"ok"`
	Data blocklist.Detail `json:"data"`
}

func (s *Server) blocklistDetailAPI(w http.ResponseWriter, r *http.Request) {
	if !s.validOperatorBearerToken(r) {
		w.Header().Set("WWW-Authenticate", "Bearer")
		apiError(w, r, http.StatusUnauthorized, "error.unauthorized")
		return
	}
	s.abuseMu.RLock()
	manager, enabled := s.blocklistManager, s.blocklistEnabled
	s.abuseMu.RUnlock()
	if !enabled || manager == nil {
		apiError(w, r, http.StatusNotFound, "error.not_found")
		return
	}
	detail, ok := manager.Detail(chi.URLParam(r, "id"))
	if !ok {
		apiError(w, r, http.StatusNotFound, "error.not_found")
		return
	}
	if apiResponseFormat(r) == "text" {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintf(w, "id: %s\ntype: %s\nstatus: %s\nurl: %s\n", detail.ID, detail.Type, detail.Status, detail.URL)
		if detail.LastError != "" {
			_, _ = fmt.Fprintf(w, "last_error: %s\n", detail.LastError)
		}
		if detail.UpdatedAt != "" {
			_, _ = fmt.Fprintf(w, "updated_at: %s\n", detail.UpdatedAt)
		}
		return
	}
	writeJSON(w, http.StatusOK, blocklistDetailResponse{OK: true, Data: detail})
}

func (s *Server) blocklistRefreshAPI(w http.ResponseWriter, r *http.Request) {
	if !s.validOperatorBearerToken(r) {
		w.Header().Set("WWW-Authenticate", "Bearer")
		apiError(w, r, http.StatusUnauthorized, "error.unauthorized")
		return
	}
	s.abuseMu.RLock()
	manager, enabled := s.blocklistManager, s.blocklistEnabled
	s.abuseMu.RUnlock()
	if !enabled || manager == nil {
		apiError(w, r, http.StatusNotFound, "error.not_found")
		return
	}
	id := chi.URLParam(r, "id")
	if _, ok := manager.Detail(id); !ok {
		apiError(w, r, http.StatusNotFound, "error.not_found")
		return
	}
	refreshContext, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	err := manager.UpdateSource(refreshContext, id, true)
	cancel()
	if err != nil {
		apiError(w, r, http.StatusBadGateway, "error.unavailable")
		return
	}
	detail, _ := manager.Detail(id)
	writeJSON(w, http.StatusOK, blocklistDetailResponse{OK: true, Data: detail})
}
