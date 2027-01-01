package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	auditlog "github.com/apimgr/dict/src/audit"
)

func TestPrivacySignalsDisableOptionalCookiesAndTracking(t *testing.T) {
	auditPath := filepath.Join(t.TempDir(), "audit.log")
	logger, err := auditlog.Open(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	app := testHandler(t)
	app.SetAuditLogger(logger)
	app.SetPageSettings(PageSettings{
		Theme: "dark", PreferencesCookiesEnabled: true, AnalyticsCookiesEnabled: true,
		TrackingType: "simple",
	})
	handler := app.Handler()
	consent := url.PathEscape(`{"essential":true,"preferences":true,"analytics":true,"timestamp":1}`)

	makeRequest := func(signalHeader, signalValue string) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequest(http.MethodGet, "/server/preferences", nil)
		request.RemoteAddr = "203.0.113.9:1234"
		request.Header.Set("User-Agent", "privacy-signal-test")
		if signalHeader != "" {
			request.Header.Set(signalHeader, signalValue)
		}
		request.AddCookie(&http.Cookie{Name: "cookie_consent", Value: consent})
		request.AddCookie(&http.Cookie{Name: "theme", Value: "light"})
		request.AddCookie(&http.Cookie{Name: "lang", Value: "fr"})
		request.AddCookie(&http.Cookie{Name: preferenceCookiePrefix + "sample", Value: "private"})
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		return response
	}

	gpc := makeRequest("Sec-GPC", "1")
	if gpc.Code != http.StatusOK || gpc.Header().Get("Cache-Control") != "private, no-store" {
		t.Fatalf("GPC response = %d, cache policy %q", gpc.Code, gpc.Header().Get("Cache-Control"))
	}
	if !strings.Contains(gpc.Body.String(), `data-privacy-signal`) || !strings.Contains(gpc.Body.String(), `Sec-GPC: 1`) ||
		strings.Contains(gpc.Body.String(), `<option value="light" selected>`) || strings.Contains(gpc.Body.String(), "scripts.simpleanalyticscdn.com") {
		t.Fatalf("GPC request retained personalization or analytics: %s", gpc.Body.String())
	}
	for _, cookie := range gpc.Result().Cookies() {
		if cookie.Name == "theme" || cookie.Name == "lang" || strings.HasPrefix(cookie.Name, preferenceCookiePrefix) {
			t.Errorf("GPC response set non-essential cookie %q", cookie.Name)
		}
	}

	dntIgnored := makeRequest("DNT", "1")
	if !strings.Contains(dntIgnored.Body.String(), `<option value="light" selected>`) ||
		strings.Contains(dntIgnored.Body.String(), `data-privacy-signal`) || !strings.Contains(dntIgnored.Body.String(), "scripts.simpleanalyticscdn.com") {
		t.Fatalf("default DNT behavior changed the request: %s", dntIgnored.Body.String())
	}

	app.SetCORSSettings(CORSSettings{HonorDNT: true})
	dntHonored := makeRequest("DNT", "1")
	if dntHonored.Header().Get("Cache-Control") != "private, no-store" ||
		!strings.Contains(dntHonored.Body.String(), `data-privacy-signal`) || !strings.Contains(dntHonored.Body.String(), `DNT: 1`) ||
		strings.Contains(dntHonored.Body.String(), `<option value="light" selected>`) || strings.Contains(dntHonored.Body.String(), "scripts.simpleanalyticscdn.com") {
		t.Fatalf("honored DNT request retained optional behavior: %s", dntHonored.Body.String())
	}

	honorGPC := false
	app.SetCORSSettings(CORSSettings{HonorSecGPC: &honorGPC})
	gpcDisabled := makeRequest("Sec-GPC", "1")
	if strings.Contains(gpcDisabled.Body.String(), `data-privacy-signal`) || !strings.Contains(gpcDisabled.Body.String(), `<option value="light" selected>`) {
		t.Fatalf("disabled GPC setting still changed the request: %s", gpcDisabled.Body.String())
	}

	contents, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	var signals []string
	for _, line := range strings.Split(strings.TrimSpace(string(contents)), "\n") {
		var entry auditlog.Entry
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatal(err)
		}
		if entry.Event != "compliance.gpc_honored" {
			t.Fatalf("privacy signal event = %q", entry.Event)
		}
		signals = append(signals, entry.Details["signal"].(string))
	}
	if len(signals) != 2 || signals[0] != "gpc" || signals[1] != "dnt" {
		t.Fatalf("audited privacy signals = %v, want [gpc dnt]", signals)
	}
}

func TestPrivacySignalBlocksPreferenceImports(t *testing.T) {
	app := testHandler(t)
	request := httptest.NewRequest(http.MethodGet, "/server/preferences/sync/import?theme=light&lang=fr", nil)
	request.Header.Set("Sec-GPC", "1")
	request.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.PathEscape(`{"essential":true,"preferences":true,"analytics":true,"timestamp":1}`)})
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Cache-Control") != "private, no-store" {
		t.Fatalf("GPC preference import response = %d, cache policy %q", response.Code, response.Header().Get("Cache-Control"))
	}
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == "theme" || cookie.Name == "lang" || strings.HasPrefix(cookie.Name, preferenceCookiePrefix) {
			t.Errorf("GPC preference import set non-essential cookie %q", cookie.Name)
		}
	}
}
