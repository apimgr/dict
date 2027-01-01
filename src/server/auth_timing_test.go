package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestAuthResponseTimingFloorDelaysAndPreservesResponse(t *testing.T) {
	handler := authResponseTimingFloor(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Cache-Control", "private, no-store")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte("Invalid credentials"))
	})
	started := time.Now()
	response := httptest.NewRecorder()
	handler(response, httptest.NewRequest(http.MethodGet, "/api/v1/server/auth/check", nil))
	elapsed := time.Since(started)
	if elapsed < authResponseTimeFloor {
		t.Fatalf("authentication response took %s, below floor %s", elapsed, authResponseTimeFloor)
	}
	if response.Code != http.StatusUnauthorized || response.Body.String() != "Invalid credentials" {
		t.Fatalf("response = %d %q, want unauthorized generic body", response.Code, response.Body.String())
	}
	if response.Header().Get("Cache-Control") != "private, no-store" {
		t.Fatalf("Cache-Control = %q, want private, no-store", response.Header().Get("Cache-Control"))
	}
}
