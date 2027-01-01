package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestTrackerForSupportedProviders(t *testing.T) {
	for _, test := range []struct {
		name string
		cfg  trackingConfig
		want string
	}{
		{"google", trackingConfig{Type: "google", ID: "G-AB12"}, "googletagmanager.com"},
		{"matomo", trackingConfig{Type: "matomo", ID: "1", URL: "https://stats.example.test"}, "matomo.js"},
		{"piwik", trackingConfig{Type: "piwik", ID: "2", URL: "https://stats.example.test"}, "matomo.php"},
		{"owa", trackingConfig{Type: "owa", ID: "site", URL: "https://stats.example.test"}, "owa.tracker-combined-min.js"},
		{"fathom", trackingConfig{Type: "fathom", ID: "ABCDEFGH"}, "cdn.usefathom.com"},
		{"plausible", trackingConfig{Type: "plausible", ID: "example.test"}, "plausible.io"},
		{"umami", trackingConfig{Type: "umami", ID: "123e4567-e89b-42d3-a456-426614174000", URL: "https://stats.example.test"}, "script.js"},
		{"simple", trackingConfig{Type: "simple"}, "simpleanalyticscdn.com"},
		{"cloudflare", trackingConfig{Type: "cloudflare", ID: "beacon-token"}, "cloudflareinsights.com"},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, ok := trackerFor(test.cfg)
			if !ok || !strings.Contains(got.tags+got.body+got.noscript, test.want) {
				t.Fatalf("tracker = %#v, ok=%t; want %q", got, ok, test.want)
			}
		})
	}
}

func TestTrackingRequiresAnalyticsConsentAndIsExcludedOnOverlayHosts(t *testing.T) {
	app := testHandler(t)
	app.Pages.TrackingType = "matomo"
	app.Pages.TrackingID = "1"
	app.Pages.TrackingURL = "https://stats.example.test"
	app.SetTorHealth(true, true, "healthy", "dict.example.onion", false)
	app.SetCORSSettings(CORSSettings{Policy: "*", CSPEnabled: true})
	handler := app.Handler()

	withoutConsent := httptest.NewRecorder()
	handler.ServeHTTP(withoutConsent, httptest.NewRequest(http.MethodGet, "/", nil))
	if strings.Contains(withoutConsent.Body.String(), "matomo.js") {
		t.Fatal("tracking was rendered without analytics consent")
	}
	if strings.Contains(withoutConsent.Header().Get("Content-Security-Policy"), "stats.example.test") {
		t.Fatal("provider CSP sources were exposed without analytics consent")
	}

	cookie := &http.Cookie{Name: "cookie_consent", Value: url.PathEscape(`{"essential":true,"preferences":false,"analytics":true,"timestamp":1704067200}`)}
	consented := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.AddCookie(cookie)
	handler.ServeHTTP(consented, request)
	if !strings.Contains(consented.Body.String(), `src="/server/tracking.js"`) {
		t.Fatalf("consented page did not render the configured analytics tags: %s", consented.Body.String())
	}
	policy := consented.Header().Get("Content-Security-Policy")
	if !strings.Contains(policy, "script-src 'self' https://stats.example.test") || !strings.Contains(policy, "connect-src 'self' https://stats.example.test") || strings.Contains(strings.Split(policy, ";")[1], "unsafe-inline") {
		t.Fatalf("analytics CSP sources are missing or unsafe: %q", policy)
	}
	api := httptest.NewRecorder()
	request = httptest.NewRequest(http.MethodGet, "/api/v1/server/health", nil)
	request.AddCookie(cookie)
	handler.ServeHTTP(api, request)
	if strings.Contains(api.Header().Get("Content-Security-Policy"), "stats.example.test") {
		t.Fatal("provider CSP sources were added to an API response")
	}

	javascript := httptest.NewRecorder()
	request = httptest.NewRequest(http.MethodGet, "/server/tracking.js", nil)
	request.AddCookie(cookie)
	handler.ServeHTTP(javascript, request)
	if javascript.Code != http.StatusOK || !strings.Contains(javascript.Body.String(), "matomo.php") || javascript.Header().Get("Cache-Control") != "no-cache" {
		t.Fatalf("tracking script response = %d %q", javascript.Code, javascript.Body.String())
	}

	overlay := httptest.NewRecorder()
	request = httptest.NewRequest(http.MethodGet, "/", nil)
	request.Host = "dict.example.onion"
	request.AddCookie(cookie)
	handler.ServeHTTP(overlay, request)
	if strings.Contains(overlay.Body.String(), "matomo.js") {
		t.Fatal("tracking was rendered on an onion host")
	}
	javascript = httptest.NewRecorder()
	request = httptest.NewRequest(http.MethodGet, "/server/tracking.js", nil)
	request.Host = "dict.example.b32.i2p"
	request.AddCookie(cookie)
	handler.ServeHTTP(javascript, request)
	if javascript.Code != http.StatusOK || !strings.Contains(javascript.Body.String(), "matomo.php") {
		t.Fatalf("unconfigured I2P script response = %d %q", javascript.Code, javascript.Body.String())
	}
}

func TestTrackingPageRequestHonorsConfiguredBaseURL(t *testing.T) {
	for _, test := range []struct {
		path string
		want bool
	}{
		{"/dict/", true},
		{"/dict/server/privacy", true},
		{"/dict/api/v1/server/health", false},
		{"/dict/static/common.css", false},
		{"/dict/server/tracking.js", false},
	} {
		request := httptest.NewRequest(http.MethodGet, test.path, nil)
		if got := trackingPageRequest(request, "/dict"); got != test.want {
			t.Errorf("trackingPageRequest(%q) = %t, want %t", test.path, got, test.want)
		}
	}
}

func TestTrackingConfigurationRejectsUnsafeURLsAndIDs(t *testing.T) {
	for _, cfg := range []trackingConfig{
		{Type: "matomo", ID: "1", URL: "http://stats.example.test"},
		{Type: "matomo", ID: "1;alert(1)", URL: "https://stats.example.test"},
		{Type: "google", ID: "G-<script>"},
		{Type: "unknown"},
	} {
		if _, ok := trackerFor(cfg); ok {
			t.Errorf("unsafe tracking config was accepted: %#v", cfg)
		}
	}
}
