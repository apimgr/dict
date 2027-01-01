package server

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"path/filepath"
	"strings"

	"github.com/apimgr/dict/src/tor"
)

type torVanityStatus struct {
	State          string   `json:"state"`
	Prefix         string   `json:"prefix,omitempty"`
	Workers        int      `json:"workers,omitempty"`
	Attempts       uint64   `json:"attempts,omitempty"`
	Rate           float64  `json:"rate,omitempty"`
	ElapsedSeconds float64  `json:"elapsed_seconds,omitempty"`
	Candidates     []string `json:"candidates,omitempty"`
}

type torStatusData struct {
	Running            bool            `json:"running"`
	PID                int             `json:"pid,omitempty"`
	Version            string          `json:"version"`
	OnionAddress       string          `json:"onion_address,omitempty"`
	BootstrapPercent   int             `json:"bootstrap_percent"`
	CircuitEstablished bool            `json:"circuit_established"`
	Vanity             torVanityStatus `json:"vanity"`
}

type torValidateData struct {
	Valid  bool                  `json:"valid"`
	Errors []tor.ValidationError `json:"errors"`
}

func (s *Server) registerTorRoutes(addRoute func(Route)) {
	addRoute(Route{
		Method: http.MethodGet, Kind: "internal", Internal: true, Path: "/server/tor/status",
		OperationID: "getTorStatus", Summary: "Read managed Tor process status", Auth: "service", Listed: false,
		Handler: s.torStatusInternal,
	})
	addRoute(Route{
		Method: http.MethodPost, Kind: "internal", Internal: true, Path: "/server/tor/validate",
		OperationID: "validateTorConfiguration", Summary: "Validate the generated Tor configuration", Auth: "service", Listed: false,
		Handler: s.torValidateInternal,
	})
	addRoute(Route{Method: http.MethodPost, Kind: "internal", Internal: true, Path: "/server/tor/restart", OperationID: "restartTor", Summary: "Restart the managed Tor process", Auth: "service", Listed: false, Handler: s.torRestartInternal})
	addRoute(Route{Method: http.MethodPost, Kind: "internal", Internal: true, Path: "/server/tor/regenerate", OperationID: "regenerateTorAddress", Summary: "Regenerate the Tor hidden-service address", Auth: "service", Listed: false, Handler: s.torRegenerateInternal})
	addRoute(Route{Method: http.MethodPost, Kind: "internal", Internal: true, Path: "/server/tor/import-keys", OperationID: "importTorKeys", Summary: "Import Tor hidden-service keys", Auth: "service", Listed: false, Handler: s.torImportKeysInternal})
	addRoute(Route{Method: http.MethodPost, Kind: "internal", Internal: true, Path: "/server/tor/vanity/start", OperationID: "startTorVanity", Summary: "Start Tor vanity address search", Auth: "service", Listed: false, Handler: s.torVanityStartInternal})
	addRoute(Route{Method: http.MethodPost, Kind: "internal", Internal: true, Path: "/server/tor/vanity/stop", OperationID: "stopTorVanity", Summary: "Stop Tor vanity address search", Auth: "service", Listed: false, Handler: s.torVanityStopInternal})
	addRoute(Route{Method: http.MethodPost, Kind: "internal", Internal: true, Path: "/server/tor/vanity/apply", OperationID: "applyTorVanity", Summary: "Apply Tor vanity address", Auth: "service", Listed: false, Handler: s.torVanityApplyInternal})
}

func (s *Server) torStatusInternal(w http.ResponseWriter, r *http.Request) {
	if !s.authorizeTorControl(r) {
		http.NotFound(w, r)
		return
	}
	if !torRequestHasNoBody(r) {
		apiError(w, r, http.StatusBadRequest, "error.invalid_request")
		return
	}
	s.databaseHealthMu.RLock()
	service := s.torService
	s.databaseHealthMu.RUnlock()
	data := torStatusData{Version: "", Vanity: torVanityStatus{State: "idle"}}
	if service != nil {
		data.Running = service.Running()
		data.PID = service.PID()
		data.Version = service.Version()
		data.OnionAddress = service.OnionAddress()
		data.BootstrapPercent = service.BootstrapPercent()
		data.CircuitEstablished = service.CircuitEstablished()
	}
	if runtime := s.torRuntimeSnapshot(); runtime != nil {
		vanity := runtime.VanityStatus()
		data.Vanity = torVanityStatus{State: vanity.State, Prefix: vanity.Prefix, Workers: vanity.Workers, Attempts: vanity.Attempts, Rate: vanity.Rate, ElapsedSeconds: vanity.ElapsedSeconds, Candidates: vanity.Candidates}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": data})
}

func (s *Server) torVanityStartInternal(w http.ResponseWriter, r *http.Request) {
	if !s.authorizeTorControl(r) {
		http.NotFound(w, r)
		return
	}
	var request struct {
		Prefix  string `json:"prefix"`
		Workers int    `json:"workers,omitempty"`
	}
	if err := decodeTorJSON(w, r, &request); err != nil {
		writeTorError(w, r, http.StatusBadRequest, "error.invalid_request", nil)
		return
	}
	runtime := s.torRuntimeSnapshot()
	if runtime == nil {
		writeTorError(w, r, http.StatusInternalServerError, "error.internal", nil)
		return
	}
	status, err := runtime.StartVanity(request.Prefix, request.Workers)
	if err != nil {
		var validation tor.ValidationError
		if errors.As(err, &validation) {
			writeTorError(w, r, http.StatusUnprocessableEntity, "error.invalid_request", map[string]any{"field": validation.Field})
			return
		}
		writeTorError(w, r, http.StatusConflict, "error.state_conflict", map[string]any{"prefix": status.Prefix})
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "data": map[string]any{"state": status.State, "prefix": status.Prefix, "workers": status.Workers}})
}

func (s *Server) torVanityStopInternal(w http.ResponseWriter, r *http.Request) {
	if !s.authorizeTorControl(r) {
		http.NotFound(w, r)
		return
	}
	if !torRequestHasNoBody(r) {
		writeTorError(w, r, http.StatusBadRequest, "error.invalid_request", nil)
		return
	}
	runtime := s.torRuntimeSnapshot()
	if runtime == nil {
		writeTorError(w, r, http.StatusInternalServerError, "error.internal", nil)
		return
	}
	stopped, candidates := runtime.StopVanity()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"stopped": stopped, "candidates": candidates}})
}

func (s *Server) torVanityApplyInternal(w http.ResponseWriter, r *http.Request) {
	if !s.authorizeTorControl(r) {
		http.NotFound(w, r)
		return
	}
	var request struct {
		Address string `json:"address,omitempty"`
		Confirm bool   `json:"confirm"`
	}
	if err := decodeTorJSON(w, r, &request); err != nil {
		writeTorError(w, r, http.StatusBadRequest, "error.invalid_request", nil)
		return
	}
	runtime := s.torRuntimeSnapshot()
	if runtime == nil {
		writeTorError(w, r, http.StatusInternalServerError, "error.internal", nil)
		return
	}
	address, err := runtime.ApplyVanity(r.Context(), request.Address, request.Confirm)
	if err != nil {
		var validation tor.ValidationError
		if errors.As(err, &validation) {
			writeTorError(w, r, http.StatusUnprocessableEntity, "error.invalid_request", map[string]any{"field": validation.Field})
			return
		}
		if strings.Contains(err.Error(), "ambiguous vanity candidate prefix") {
			writeTorError(w, r, http.StatusConflict, "error.state_conflict", map[string]any{"candidates": runtime.VanityStatus().Candidates})
			return
		}
		writeTorError(w, r, http.StatusInternalServerError, "error.internal", nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"onion_address": address}})
}

func (s *Server) torValidateInternal(w http.ResponseWriter, r *http.Request) {
	if !s.authorizeTorControl(r) {
		http.NotFound(w, r)
		return
	}
	if !torRequestHasNoBody(r) {
		apiError(w, r, http.StatusBadRequest, "error.invalid_request")
		return
	}
	s.databaseHealthMu.RLock()
	config := s.torConfig
	s.databaseHealthMu.RUnlock()
	errorsFound := tor.ValidateConfig(r.Context(), config)
	if errorsFound == nil {
		errorsFound = []tor.ValidationError{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": torValidateData{Valid: len(errorsFound) == 0, Errors: errorsFound}})
}

func (s *Server) torRestartInternal(w http.ResponseWriter, r *http.Request) {
	if !s.authorizeTorControl(r) {
		http.NotFound(w, r)
		return
	}
	if !torRequestHasNoBody(r) {
		writeTorError(w, r, http.StatusBadRequest, "error.invalid_request", nil)
		return
	}
	runtime := s.torRuntimeSnapshot()
	if runtime == nil {
		writeTorError(w, r, http.StatusInternalServerError, "error.internal", nil)
		return
	}
	address, err := runtime.Restart(r.Context())
	if err != nil {
		writeTorError(w, r, http.StatusInternalServerError, "error.internal", nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"restarted": true, "onion_address": address}})
}

func (s *Server) torRegenerateInternal(w http.ResponseWriter, r *http.Request) {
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
	runtime := s.torRuntimeSnapshot()
	if runtime == nil {
		writeTorError(w, r, http.StatusInternalServerError, "error.internal", nil)
		return
	}
	address, previous, err := runtime.Regenerate(r.Context(), true)
	if err != nil {
		writeTorError(w, r, http.StatusInternalServerError, "error.internal", nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"onion_address": address, "previous_address": previous}})
}

func (s *Server) torImportKeysInternal(w http.ResponseWriter, r *http.Request) {
	if !s.authorizeTorControl(r) {
		http.NotFound(w, r)
		return
	}
	var request struct {
		Path    string `json:"path"`
		Confirm bool   `json:"confirm"`
	}
	if err := decodeTorJSON(w, r, &request); err != nil {
		writeTorError(w, r, http.StatusBadRequest, "error.invalid_request", nil)
		return
	}
	if !request.Confirm {
		writeTorError(w, r, http.StatusUnprocessableEntity, "error.invalid_request", map[string]any{"field": "confirm"})
		return
	}
	if !filepath.IsAbs(request.Path) {
		writeTorError(w, r, http.StatusUnprocessableEntity, "error.invalid_request", map[string]any{"field": "path"})
		return
	}
	runtime := s.torRuntimeSnapshot()
	if runtime == nil {
		writeTorError(w, r, http.StatusInternalServerError, "error.internal", nil)
		return
	}
	address, err := runtime.ImportKeys(r.Context(), request.Path, true)
	if err != nil {
		var validation tor.ValidationError
		if errors.As(err, &validation) {
			writeTorError(w, r, http.StatusUnprocessableEntity, "error.invalid_request", map[string]any{"field": validation.Field})
		} else {
			writeTorError(w, r, http.StatusInternalServerError, "error.internal", nil)
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"onion_address": address}})
}

func (s *Server) torRuntimeSnapshot() *tor.Runtime {
	s.databaseHealthMu.RLock()
	defer s.databaseHealthMu.RUnlock()
	return s.torRuntime
}

func decodeTorJSON(w http.ResponseWriter, r *http.Request, target any) error {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" || r.Body == nil || r.Body == http.NoBody {
		return errors.New("invalid request body")
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return errors.New("request must contain one JSON object")
	}
	return nil
}

func writeTorError(w http.ResponseWriter, r *http.Request, status int, key string, details map[string]any) {
	body := map[string]any{"ok": false, "error": apiErrorCode(status, key), "message": i18nText(r, key)}
	if details != nil {
		body["details"] = details
	}
	writeJSON(w, status, body)
}

func torRequestHasNoBody(r *http.Request) bool {
	if r.ContentLength > 0 {
		return false
	}
	if r.Body == nil || r.Body == http.NoBody {
		return true
	}
	var probe [1]byte
	count, err := io.ReadFull(r.Body, probe[:])
	return count == 0 && err == io.EOF
}

func (s *Server) authorizeTorControl(r *http.Request) bool {
	peer := normalizedClientAddress(r.RemoteAddr)
	valid := peer.IsValid() && peer.IsLoopback() && s.validOperatorBearerToken(r)
	if valid {
		s.recordAuthAttempt("operator_token", "success")
	} else {
		s.recordAuthAttempt("operator_token", "failed")
	}
	return valid
}
