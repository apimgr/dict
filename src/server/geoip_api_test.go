package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/apimgr/dict/src/geoip"
)

func TestGeoIPDatabaseDetailRequiresOperatorToken(t *testing.T) {
	app := testHandler(t)
	manager, err := geoip.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	_ = manager.Load()
	app.SetGeoIPManager(manager)
	app.SetOperatorToken("adm_0123456789abcdefghijklmnopqrstuv", true)
	handler := app.Handler()

	request := httptest.NewRequest(http.MethodGet, "/api/v1/geoip/country", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated detail status = %d, want 401", response.Code)
	}

	request = httptest.NewRequest(http.MethodGet, "/api/v1/geoip/country", nil)
	request.Header.Set("Authorization", "Bearer adm_0123456789abcdefghijklmnopqrstuv")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("authenticated detail status = %d, body %s", response.Code, response.Body.String())
	}
	if response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("detail Cache-Control = %q, want no-store", response.Header().Get("Cache-Control"))
	}
	if !strings.Contains(response.Body.String(), `"database_type":"Country (compat=GeoLite2-Country)"`) || !strings.Contains(response.Body.String(), `"last_error"`) {
		t.Fatalf("database detail omitted source metadata or failure reason: %s", response.Body.String())
	}

	request = httptest.NewRequest(http.MethodGet, "/api/v1/geoip/not-a-database", nil)
	request.Header.Set("Authorization", "Bearer adm_0123456789abcdefghijklmnopqrstuv")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("unknown database detail status = %d, want 404", response.Code)
	}

	route, found := app.currentRouteRegistry().Find(http.MethodGet, "/api/v1/geoip/{database}")
	if !found || route.Auth != "token" {
		t.Fatalf("GeoIP detail route not registered with operator-token auth: %#v", route)
	}
}
