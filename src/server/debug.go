package server

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"expvar"
	"net/http"
	"net/http/pprof"
	"os"
	"path/filepath"
	"strings"

	"github.com/go-chi/chi/v5"
)

func (s *Server) registerDebugRoutes(router chi.Router) {
	if !s.DebugEnabled {
		return
	}
	router.Route("/debug", func(debug chi.Router) {
		debug.Use(s.requireOperatorToken)
		debug.Get("/pprof", pprof.Index)
		debug.Get("/pprof/cmdline", func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(filepath.Base(os.Args[0]) + "\n"))
		})
		debug.Get("/pprof/profile", pprof.Profile)
		debug.Get("/pprof/symbol", pprof.Symbol)
		debug.Post("/pprof/symbol", pprof.Symbol)
		debug.Get("/pprof/trace", pprof.Trace)
		debug.Get("/vars", s.debugVars)
		for _, profile := range []string{"heap", "goroutine", "allocs", "block", "mutex", "threadcreate"} {
			debug.Get("/pprof/"+profile, pprof.Handler(profile).ServeHTTP)
		}
	})
}

func (s *Server) debugVars(w http.ResponseWriter, _ *http.Request) {
	variables := make(map[string]json.RawMessage)
	expvar.Do(func(variable expvar.KeyValue) {
		if variable.Key == "cmdline" {
			value, err := json.Marshal(filepath.Base(os.Args[0]))
			if err == nil {
				variables[variable.Key] = value
			}
			return
		}
		variables[variable.Key] = json.RawMessage(variable.Value.String())
	})
	encoded, err := json.Marshal(variables)
	if err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_, _ = w.Write(encoded)
}

func (s *Server) requireOperatorToken(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		operatorToken, valid := s.operatorTokenSnapshot()
		expected := sha256.Sum256([]byte(operatorToken))
		credential, found := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		provided := sha256.Sum256([]byte(credential))
		if !found || !valid || subtle.ConstantTimeCompare(provided[:], expected[:]) != 1 {
			w.Header().Set("WWW-Authenticate", "Bearer")
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}
