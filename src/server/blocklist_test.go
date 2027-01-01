package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/dict/src/blocklist"
)

func TestBlocklistDetailEndpointRequiresBearerAndSanitizesSourceState(t *testing.T) {
	directory := t.TempDir()
	manager, err := blocklist.New(directory, []blocklist.Source{{ID: "private_feed", Type: "ip", URL: "https://lists.example/feed?token=secret-value", Enabled: true}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "private_feed.txt"), []byte("8.8.8.8\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "private_feed.last_updated"), []byte(time.Now().UTC().Format(time.RFC3339)+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	manager.Load()
	app := &Server{}
	app.SetOperatorToken("adm_0123456789abcdefghijklmnopqrstuv", true)
	app.SetBlocklistManager(manager, true, "reject", "", true)
	handler := app.Handler()
	request := httptest.NewRequest(http.MethodGet, "/api/v1/security/blocklists/private_feed", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated detail status = %d, want 401", response.Code)
	}
	refreshRequest := httptest.NewRequest(http.MethodPost, "/api/v1/security/blocklists/private_feed/refresh", nil)
	refreshResponse := httptest.NewRecorder()
	handler.ServeHTTP(refreshResponse, refreshRequest)
	if refreshResponse.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated refresh status = %d, want 401", refreshResponse.Code)
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/security/blocklists/private_feed", nil)
	request.Header.Set("Authorization", "Bearer adm_0123456789abcdefghijklmnopqrstuv")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("authenticated detail status = %d, body %s", response.Code, response.Body.String())
	}
	var envelope blocklistDetailResponse
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	detail := envelope.Data
	if detail.ID != "private_feed" || detail.Status != "ok" || !strings.Contains(detail.URL, "token=xxxxx") || strings.Contains(detail.URL, "secret-value") {
		t.Fatalf("unexpected blocklist detail %#v", detail)
	}
	refreshRequest = httptest.NewRequest(http.MethodPost, "/api/v1/security/blocklists/unknown/refresh", nil)
	refreshRequest.Header.Set("Authorization", "Bearer adm_0123456789abcdefghijklmnopqrstuv")
	refreshResponse = httptest.NewRecorder()
	handler.ServeHTTP(refreshResponse, refreshRequest)
	if refreshResponse.Code != http.StatusNotFound {
		t.Fatalf("unknown refresh source status = %d, want 404", refreshResponse.Code)
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/server/swagger", nil)
	request.Header.Set("Authorization", "Bearer adm_0123456789abcdefghijklmnopqrstuv")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	for _, path := range []string{"/api/v1/security/blocklists/{id}", "/api/v1/security/blocklists/{id}/refresh"} {
		if strings.Contains(response.Body.String(), path) {
			t.Errorf("served OpenAPI document exposed operator-only blocklist route %s", path)
		}
	}
}

func TestBlocklistMiddlewareRejectsIPAndAllowlistHasPrecedence(t *testing.T) {
	directory := t.TempDir()
	manager, err := blocklist.New(directory, []blocklist.Source{{ID: "ip_feed", Type: "ip", URL: "https://lists.example/feed", Enabled: true}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "ip_feed.txt"), []byte("8.8.8.8\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "ip_feed.last_updated"), []byte("2026-12-30T00:00:00Z\n"), 0600); err != nil {
		t.Fatal(err)
	}
	manager.Load()
	app := &Server{}
	app.SetBlocklistManager(manager, true, "reject", "", true)
	app.SetSecurityIPEntries([]SecurityIPEntry{{Prefix: netip.MustParsePrefix("8.8.8.8/32")}}, nil)
	handler := app.ipBlockMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.RemoteAddr = "8.8.8.8:1234"
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent {
		t.Fatalf("allowlisted blocked IP returned %d", response.Code)
	}
	app.SetSecurityIPEntries(nil, nil)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("blocked IP returned %d, want 403", response.Code)
	}
}

func TestBlocklistMiddlewareMatchesSubmittedEmailDomainBeforeHandler(t *testing.T) {
	directory := t.TempDir()
	manager, err := blocklist.New(directory, []blocklist.Source{{ID: "domain_feed", Type: "domain", URL: "https://lists.example/feed", Enabled: true}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "domain_feed.txt"), []byte("example.com\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "domain_feed.last_updated"), []byte("2026-12-30T00:00:00Z\n"), 0600); err != nil {
		t.Fatal(err)
	}
	manager.Load()
	app := &Server{}
	app.SetBlocklistManager(manager, true, "reject", "", true)
	handler := app.ipBlockMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	request := httptest.NewRequest(http.MethodPost, "/server/contact", strings.NewReader("email=operator%40example.com"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("blocked submitted email domain returned %d, want 403", response.Code)
	}
}

func TestBlocklistMiddlewareMatchesEverySubmittedURLTargetBeforeHandler(t *testing.T) {
	directory := t.TempDir()
	manager, err := blocklist.New(directory, []blocklist.Source{{ID: "domain_feed", Type: "domain", URL: "https://lists.example/feed", Enabled: true}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "domain_feed.txt"), []byte("example.com\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "domain_feed.last_updated"), []byte(time.Now().UTC().Format(time.RFC3339)+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	manager.Load()
	app := &Server{}
	app.SetBlocklistManager(manager, true, "reject", "", true)
	handler := app.ipBlockMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	request := httptest.NewRequest(http.MethodPost, "/api/v1/hooks", strings.NewReader(`{"delivery":{"webhook_target":"https://example.com/hook"}}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("blocked submitted URL target returned %d, want 403", response.Code)
	}
}
