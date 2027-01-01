package server

import (
	"net/http"

	"github.com/apimgr/dict/src/i2p"
)

func (s *Server) registerI2PRoutes(addRoute func(Route)) {
	addRoute(Route{
		Method: http.MethodPost, Kind: "internal", Internal: true, Path: "/server/i2p/regenerate",
		OperationID: "regenerateI2PAddress", Summary: "Regenerate the managed I2P address", Auth: "service", Listed: false,
		Handler: s.i2pRegenerateInternal,
	})
}

func (s *Server) i2pRegenerateInternal(w http.ResponseWriter, r *http.Request) {
	if !s.authorizeTorControl(r) {
		http.NotFound(w, r)
		return
	}
	var request struct {
		Confirm bool `json:"confirm"`
	}
	if err := decodeTorJSON(w, r, &request); err != nil {
		writeTorError(w, r, http.StatusBadRequest, "error.invalid_request", nil)
		return
	}
	if !request.Confirm {
		writeTorError(w, r, http.StatusUnprocessableEntity, "error.invalid_request", map[string]any{"field": "confirm"})
		return
	}
	runtime := s.i2pRuntimeSnapshot()
	if runtime == nil {
		writeTorError(w, r, http.StatusServiceUnavailable, "error.unavailable", nil)
		return
	}
	if err := runtime.RegenerateAddress(r.Context()); err != nil {
		writeTorError(w, r, http.StatusConflict, "error.state_conflict", nil)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "data": map[string]any{"accepted": true}})
}

func (s *Server) i2pRuntimeSnapshot() *i2p.Runtime {
	s.databaseHealthMu.RLock()
	defer s.databaseHealthMu.RUnlock()
	return s.i2pRuntime
}
