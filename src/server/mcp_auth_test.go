package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/apimgr/dict/src/database"
)

func TestMCPAcceptsOwnerAndLinkedTokensWithoutAuthFailureCharge(t *testing.T) {
	app := testHandler(t)
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	}()
	key := []byte("0123456789abcdef0123456789abcdef")
	app.SetOwnerTokenStore(store, key, 25)
	primary, err := store.CreateOwnerToken(context.Background(), key)
	if err != nil {
		t.Fatal(err)
	}
	linked, err := store.CreateLinkedOwnerToken(context.Background(), primary.OwnerID, "mcp-client", "read", nil, 25, key)
	if err != nil {
		t.Fatal(err)
	}
	app.SetRateLimitSettings(RateLimitSettings{AuthFailureRequests: 2, AuthFailureWindow: 15 * time.Minute}, "installation-secret")

	for _, credential := range []string{primary.Value, linked.Value} {
		request := httptest.NewRequest(http.MethodPost, "/mcp", nil)
		request.RemoteAddr = "192.0.2.10:43120"
		request.Header.Set("Authorization", "Bearer "+credential)
		called := false
		handler := app.rateLimitMiddleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true }))
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if !called {
			t.Fatalf("valid MCP token was rejected with status %d", response.Code)
		}
		if app.rateLimiter.atLimit("192.0.2.10", "auth_failures", 2, 15*time.Minute, time.Now()) {
			t.Fatal("valid MCP token was counted as a failed authentication")
		}
	}
}
