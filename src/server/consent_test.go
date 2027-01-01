package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	auditlog "github.com/apimgr/dict/src/audit"
	"github.com/apimgr/dict/src/database"
)

func TestConsentAuditWritesAuthoritativeFileBeforeDatabaseMirror(t *testing.T) {
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	auditPath := filepath.Join(t.TempDir(), "audit.log")
	logger, err := auditlog.Open(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	app := testHandler(t)
	app.SetOwnerTokenStore(store, []byte("0123456789abcdef0123456789abcdef"), 25)
	app.SetAuditLogger(logger)
	request := httptest.NewRequest(http.MethodPost, "/server/consent", nil)
	request.RemoteAddr = "203.0.113.9:1234"
	request.Header.Set("User-Agent", "consent-test\nagent")
	response := httptest.NewRecorder()
	if !app.recordConsentAudit(response, request, cookieConsent{Essential: true, Preferences: true}) {
		t.Fatalf("recordConsentAudit() failed with status %d", response.Code)
	}
	contents, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	var entry auditlog.Entry
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(contents))), &entry); err != nil {
		t.Fatal(err)
	}
	if entry.Event != "compliance.consent_updated" || entry.Source != "web" || entry.Actor.Type != "anonymous" || entry.Actor.IP != "203.0.113.9" || entry.Actor.UserAgent != "consent-testagent" {
		t.Fatalf("consent audit entry is incomplete or unsanitized: %#v", entry)
	}
	if entry.Details["policy_version"] != "1" || entry.Details["consent_type"] != "cookie" {
		t.Fatalf("consent audit details are incomplete: %#v", entry.Details)
	}
	if err := store.Read(context.Background(), func(ctx context.Context, db *sql.DB) error {
		var count int
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_log WHERE action = 'compliance.consent_updated'`).Scan(&count); err != nil {
			return err
		}
		if count != 1 {
			t.Fatalf("consent audit mirror rows = %d, want 1", count)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func postConsent(t *testing.T, handler http.Handler, choice string, fields map[string]string, referer string) *httptest.ResponseRecorder {
	t.Helper()
	page := httptest.NewRecorder()
	handler.ServeHTTP(page, httptest.NewRequest(http.MethodGet, "/", nil))
	token := ""
	for _, cookie := range page.Result().Cookies() {
		if cookie.Name == csrfTokenCookieName {
			token = cookie.Value
		}
	}
	values := url.Values{"csrf_token": {token}, "choice": {choice}}
	for key, value := range fields {
		values.Set(key, value)
	}
	request := httptest.NewRequest(http.MethodPost, "/server/consent", strings.NewReader(values.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", "http://example.com")
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.AddCookie(&http.Cookie{Name: csrfTokenCookieName, Value: token})
	if referer != "" {
		request.Header.Set("Referer", referer)
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	return response
}

func TestConsentChoicesStoreGranularStateAndReturnToOriginatingPage(t *testing.T) {
	handler := testHandler(t).Handler()
	for _, test := range []struct {
		choice      string
		fields      map[string]string
		preferences bool
		analytics   bool
	}{
		{choice: "accept", preferences: true, analytics: true},
		{choice: "decline"},
		{choice: "save", fields: map[string]string{"consent_preferences": "on"}, preferences: true},
	} {
		response := postConsent(t, handler, test.choice, test.fields, "http://example.com/server/privacy?lang=en")
		if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/privacy?lang=en" {
			t.Fatalf("%s response = %d %q", test.choice, response.Code, response.Header().Get("Location"))
		}
		var stored cookieConsent
		found := false
		for _, cookie := range response.Result().Cookies() {
			if cookie.Name != "cookie_consent" {
				continue
			}
			found = true
			if cookie.Path != "/" || cookie.MaxAge != 86400*365 || cookie.SameSite != http.SameSiteLaxMode {
				t.Errorf("%s cookie attributes = %#v", test.choice, cookie)
			}
			value, err := url.PathUnescape(cookie.Value)
			if err != nil || json.Unmarshal([]byte(value), &stored) != nil {
				t.Fatalf("%s consent cookie is not encoded JSON", test.choice)
			}
		}
		if !found || !stored.Essential || stored.Preferences != test.preferences || stored.Analytics != test.analytics || stored.Timestamp <= 0 {
			t.Errorf("%s stored consent = %#v, found=%t", test.choice, stored, found)
		}
		if test.choice == "decline" && response.Header().Get("Clear-Site-Data") != `"cache", "storage"` {
			t.Errorf("decline Clear-Site-Data = %q", response.Header().Get("Clear-Site-Data"))
		}
	}
}

func TestConsentRejectsInvalidChoiceAndCSRF(t *testing.T) {
	app := testHandler(t)
	auditPath := filepath.Join(t.TempDir(), "audit.log")
	logger, err := auditlog.Open(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	app.SetAuditLogger(logger)
	handler := app.Handler()
	if response := postConsent(t, handler, "unknown", nil, ""); response.Code != http.StatusBadRequest {
		t.Errorf("invalid choice status = %d, want %d", response.Code, http.StatusBadRequest)
	}
	request := httptest.NewRequest(http.MethodPost, "/server/consent", strings.NewReader("choice=accept"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", "http://example.com")
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.RemoteAddr = "192.0.2.44:5000"
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("missing CSRF status = %d, want %d", response.Code, http.StatusForbidden)
	}
	contents, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	var entry auditlog.Entry
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(contents))), &entry); err != nil {
		t.Fatal(err)
	}
	if entry.Event != "security.csrf_failure" || entry.Actor.IP != "192.0.2.44" ||
		entry.Details["endpoint"] != "/server/consent" || entry.Details["reason"] != "no_cookie" {
		t.Fatalf("CSRF audit event is incomplete: %#v", entry)
	}
}

func TestConsentWithdrawalClearSiteDataCanBeDisabled(t *testing.T) {
	app := testHandler(t)
	settings := app.currentPageSettings()
	settings.ClearSiteDataOnConsentWithdrawal = false
	app.SetPageSettings(settings)
	response := postConsent(t, app.Handler(), "decline", nil, "http://example.com/server/privacy")
	if response.Code != http.StatusSeeOther || response.Header().Get("Clear-Site-Data") != "" {
		t.Fatalf("decline response = %d, Clear-Site-Data %q", response.Code, response.Header().Get("Clear-Site-Data"))
	}
}

func TestTokenRevocationClearSiteDataSettings(t *testing.T) {
	app := testHandler(t)
	settings := app.currentPageSettings()
	settings.ClearSiteDataOnTokenRevocation = true
	settings.ClearSiteDataExecutionContexts = true
	app.SetPageSettings(settings)
	response := httptest.NewRecorder()
	app.setTokenRevocationClearSiteData(response)
	if got := response.Header().Get("Clear-Site-Data"); got != `"cache", "storage", "executionContexts"` {
		t.Fatalf("token revocation Clear-Site-Data = %q", got)
	}
	settings.ClearSiteDataOnTokenRevocation = false
	app.SetPageSettings(settings)
	response = httptest.NewRecorder()
	app.setTokenRevocationClearSiteData(response)
	if got := response.Header().Get("Clear-Site-Data"); got != "" {
		t.Fatalf("disabled token revocation Clear-Site-Data = %q", got)
	}
}

func TestConsentRedirectRejectsExternalReferer(t *testing.T) {
	if got := consentRedirectTarget(httptest.NewRequest(http.MethodPost, "/server/consent", nil), ""); got != "/" {
		t.Fatalf("empty referer redirect = %q, want /", got)
	}
	request := httptest.NewRequest(http.MethodPost, "/server/consent", nil)
	request.Host = "example.com"
	request.Header.Set("Referer", "https://attacker.example/")
	if got := consentRedirectTarget(request, ""); got != "/" {
		t.Fatalf("external referer redirect = %q, want /", got)
	}
}

func TestCCPAOptOutIsConditionalAndCanBeSetOrCleared(t *testing.T) {
	app := testHandler(t)
	settings := app.Pages
	settings.DataSold = true
	app.SetPageSettings(settings)
	handler := app.Handler()
	page := httptest.NewRecorder()
	handler.ServeHTTP(page, httptest.NewRequest(http.MethodGet, "/server/privacy", nil))
	if !strings.Contains(page.Body.String(), `id="ccpa-opt-out"`) {
		t.Fatal("CCPA opt-out control is missing when data sales are enabled")
	}
	token := ""
	for _, cookie := range page.Result().Cookies() {
		if cookie.Name == csrfTokenCookieName {
			token = cookie.Value
		}
	}
	post := func(optOut bool) *httptest.ResponseRecorder {
		values := url.Values{"csrf_token": {token}}
		if optOut {
			values.Set("ccpa_opt_out", "on")
		}
		request := httptest.NewRequest(http.MethodPost, "/server/ccpa", strings.NewReader(values.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.Header.Set("Origin", "http://example.com")
		request.Header.Set("Sec-Fetch-Site", "same-origin")
		request.Header.Set("Referer", "http://example.com/server/privacy")
		request.AddCookie(&http.Cookie{Name: csrfTokenCookieName, Value: token})
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		return response
	}
	set := post(true)
	if set.Code != http.StatusSeeOther || set.Header().Get("Location") != "/server/privacy" {
		t.Fatalf("set response = %d %q", set.Code, set.Header().Get("Location"))
	}
	foundSet := false
	for _, cookie := range set.Result().Cookies() {
		if cookie.Name == "ccpa_opt_out" {
			foundSet = cookie.Value == "true" && cookie.HttpOnly && cookie.SameSite == http.SameSiteLaxMode
		}
	}
	if !foundSet {
		t.Fatal("CCPA opt-out cookie was not set with required attributes")
	}
	clear := post(false)
	foundClear := false
	for _, cookie := range clear.Result().Cookies() {
		if cookie.Name == "ccpa_opt_out" && cookie.MaxAge < 0 {
			foundClear = true
		}
	}
	if !foundClear {
		t.Fatal("unchecked CCPA opt-out did not clear the cookie")
	}
}

func TestCCPAOptOutControlIsAbsentWhenSalesAreDisabled(t *testing.T) {
	response := httptest.NewRecorder()
	testHandler(t).Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/server/privacy", nil))
	if strings.Contains(response.Body.String(), `id="ccpa-opt-out"`) {
		t.Fatal("CCPA opt-out control rendered while data sales are disabled")
	}
}
