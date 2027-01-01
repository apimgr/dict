package server

import (
	"fmt"
	"net/http"

	"github.com/apimgr/dict/src/geoip"
	"github.com/go-chi/chi/v5"
)

type geoIPDetailResponse struct {
	OK   bool         `json:"ok"`
	Data geoip.Detail `json:"data"`
}

func (s *Server) geoIPDetailAPI(w http.ResponseWriter, r *http.Request) {
	if !s.validOperatorBearerToken(r) {
		w.Header().Set("WWW-Authenticate", "Bearer")
		apiError(w, r, http.StatusUnauthorized, "error.unauthorized")
		return
	}
	s.geoIPMu.RLock()
	manager := s.geoIPManager
	s.geoIPMu.RUnlock()
	if manager == nil {
		apiError(w, r, http.StatusNotFound, "error.not_found")
		return
	}
	detail, ok := manager.Detail(chi.URLParam(r, "database"))
	if !ok {
		apiError(w, r, http.StatusNotFound, "error.not_found")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if apiResponseFormat(r) == "text" {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintf(w, "id: %s\ndatabase_type: %s\nstatus: %s\nurl: %s\n", detail.ID, detail.DatabaseType, detail.Status, detail.URL)
		if detail.LastError != "" {
			_, _ = fmt.Fprintf(w, "last_error: %s\n", detail.LastError)
		}
		if detail.UpdatedAt != "" {
			_, _ = fmt.Fprintf(w, "updated_at: %s\n", detail.UpdatedAt)
		}
		return
	}
	writeJSON(w, http.StatusOK, geoIPDetailResponse{OK: true, Data: detail})
}
