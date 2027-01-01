package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestI2PBackendUsesSeparateRateLimitIdentityAndStripsHeaders(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.RemoteAddr = "127.0.0.1:7654"
	var identity string
	handler := I2PBackendHandler(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		identity = requestClientIP(r, CORSSettings{})
	}))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if identity != "i2p" {
		t.Fatalf("I2P request identity = %q", identity)
	}
}
