package server

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	auditlog "github.com/apimgr/dict/src/audit"
	"github.com/apimgr/dict/src/common/i18n"
	"github.com/apimgr/dict/src/database"
	"github.com/apimgr/dict/src/securitylog"
)

func TestInvalidSecurityIDIsAuditedWithoutLoggingTheValue(t *testing.T) {
	app := testHandler(t)
	auditPath := filepath.Join(t.TempDir(), "audit.log")
	logger, err := auditlog.Open(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	app.SetAuditLogger(logger)
	request := httptest.NewRequest(http.MethodGet, "/server/contact?security_id=not-a-valid-id", nil)
	request.RemoteAddr = "203.0.113.9:443"
	request.Header.Set("User-Agent", "security-test-agent")
	if _, err := app.contactFormViewForRequest(request); err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	var entry auditlog.Entry
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(contents))), &entry); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("not-a-valid-id"))
	if entry.Event != "security.security_id_invalid" || entry.Actor.IP != "203.0.113.9" || entry.Actor.UserAgent != "security-test-agent" || entry.Details["security_id_sha256_prefix"] != hex.EncodeToString(digest[:])[:8] {
		t.Fatalf("invalid security ID audit event is incomplete: %#v", entry)
	}
	if strings.Contains(string(contents), "not-a-valid-id") {
		t.Fatal("audit log exposed the invalid security ID")
	}
}

func TestInvalidSecurityIDIsWrittenToSecurityLogWithoutRawValue(t *testing.T) {
	app := testHandler(t)
	path := filepath.Join(t.TempDir(), "security.log")
	logger, err := securitylog.Open(securitylog.Options{Path: path, Format: "json", Rotate: "never", Keep: "none"})
	if err != nil {
		t.Fatal(err)
	}
	app.SetSecurityLogger(logger)
	request := httptest.NewRequest(http.MethodGet, "/server/contact?security_id=not-a-valid-id", nil)
	request.RemoteAddr = "203.0.113.9:443"
	request.Header.Set("User-Agent", "security-test-agent")
	if _, err := app.contactFormViewForRequest(request); err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var entry map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(contents))), &entry); err != nil {
		t.Fatal(err)
	}
	details, _ := entry["details"].(map[string]any)
	digest := sha256.Sum256([]byte("not-a-valid-id"))
	if entry["event"] != "security.security_id_invalid" || details["ip"] != "203.0.113.9" || details["user_agent"] != "security-test-agent" || details["security_id_sha256_prefix"] != hex.EncodeToString(digest[:])[:8] {
		t.Fatalf("security log event is incomplete: %#v", entry)
	}
	if strings.Contains(string(contents), "not-a-valid-id") {
		t.Fatal("security log exposed the invalid security ID")
	}
}

func TestSecurityTextAndOverviewUseCurrentPublicOrigin(t *testing.T) {
	app := testHandler(t)
	app.PublicDomains = []string{"dict.example.test"}
	app.SetCORSSettings(CORSSettings{PublicDomains: []string{"dict.example.test"}, ListenPort: 80})
	app.SetRateLimitSettings(RateLimitSettings{}, "security-test-installation-secret")
	app.SetPageSettings(PageSettings{ContactSecurityEmail: "security@{fqdn}"})
	handler := app.Handler()

	textResponse := httptest.NewRecorder()
	handler.ServeHTTP(textResponse, httptest.NewRequest(http.MethodGet, "http://dict.example.test/.well-known/security.txt", nil))
	if textResponse.Code != http.StatusOK {
		t.Fatalf("security.txt status = %d, want %d", textResponse.Code, http.StatusOK)
	}
	if textResponse.Header().Get("Content-Type") != "text/plain; charset=utf-8" || textResponse.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("security.txt headers = %#v", textResponse.Header())
	}
	for _, expected := range []string{
		"Contact: https://github.com/apimgr/dict/security/advisories/new",
		"Contact: mailto:security@dict.example.test",
		"Preferred-Languages: en, ar, de, es, fr, it",
		"Policy: http://dict.example.test/server/security/policy",
		"Expires: ",
	} {
		if !strings.Contains(textResponse.Body.String(), expected) {
			t.Errorf("security.txt is missing %q: %s", expected, textResponse.Body.String())
		}
	}

	apiResponse := httptest.NewRecorder()
	handler.ServeHTTP(apiResponse, httptest.NewRequest(http.MethodGet, "http://dict.example.test/api/v1/server/security", nil))
	if apiResponse.Code != http.StatusOK || apiResponse.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("security overview status/headers = %d %#v", apiResponse.Code, apiResponse.Header())
	}
	var body securityOverviewResponse
	if err := json.Unmarshal(apiResponse.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if !body.OK || len(body.Data.Contacts) != 3 || body.Data.Contacts[0].Type != "github" || body.Data.Contacts[1].Type != "contact_form" || body.Data.Contacts[2].Value != "mailto:security@dict.example.test" {
		t.Fatalf("security overview contacts = %#v", body.Data.Contacts)
	}
	contactURL, err := url.Parse(body.Data.Contacts[1].Value)
	if err != nil {
		t.Fatal(err)
	}
	securityID := contactURL.Query().Get("security_id")
	if contactURL.Path != "/server/contact" || !app.validSecurityID(securityID, time.Now()) {
		t.Fatalf("security contact URL = %q", body.Data.Contacts[1].Value)
	}
	if !strings.Contains(textResponse.Body.String(), "security_id="+securityID) {
		t.Fatalf("security.txt did not publish the current contact security id: %s", textResponse.Body.String())
	}
	if body.Data.PolicyURL == nil || *body.Data.PolicyURL != "http://dict.example.test/server/security/policy" {
		t.Fatalf("policy URL = %#v", body.Data.PolicyURL)
	}
	if body.Data.ReportURL == nil || *body.Data.ReportURL == nil || **body.Data.ReportURL != "http://dict.example.test/server/contact" {
		t.Fatalf("report URL = %#v", body.Data.ReportURL)
	}
	pageResponse := httptest.NewRecorder()
	handler.ServeHTTP(pageResponse, httptest.NewRequest(http.MethodGet, "http://dict.example.test/server/security", nil))
	if pageResponse.Code != http.StatusOK || !strings.Contains(pageResponse.Body.String(), "/server/security/policy") || !strings.Contains(pageResponse.Body.String(), "security_id=") {
		t.Fatalf("security overview page = %d %s", pageResponse.Code, pageResponse.Body.String())
	}
}

func TestSecurityOverviewOmitsContactFormWhenDisabled(t *testing.T) {
	app := testHandler(t)
	app.PublicDomains = []string{"dict.example.test"}
	app.SetCORSSettings(CORSSettings{PublicDomains: []string{"dict.example.test"}, ListenPort: 80})
	app.SetRateLimitSettings(RateLimitSettings{}, "security-test-installation-secret")
	app.SetPageSettings(PageSettings{ContactDisabled: true, ContactSecurityEmail: "security@dict.example.test"})
	handler := app.Handler()

	textResponse := httptest.NewRecorder()
	handler.ServeHTTP(textResponse, httptest.NewRequest(http.MethodGet, "http://dict.example.test/.well-known/security.txt", nil))
	if strings.Contains(textResponse.Body.String(), "/server/contact") || strings.Contains(textResponse.Body.String(), "security_id=") || !strings.Contains(textResponse.Body.String(), "mailto:security@dict.example.test") {
		t.Fatalf("disabled contact channels remain in security.txt: %s", textResponse.Body.String())
	}

	apiResponse := httptest.NewRecorder()
	handler.ServeHTTP(apiResponse, httptest.NewRequest(http.MethodGet, "http://dict.example.test/api/v1/server/security", nil))
	if strings.Contains(apiResponse.Body.String(), "contact_form") || strings.Contains(apiResponse.Body.String(), "report_url") || strings.Contains(apiResponse.Body.String(), "security_id=") || !strings.Contains(apiResponse.Body.String(), "mailto:security@dict.example.test") {
		t.Fatalf("disabled contact channels remain in security overview: %s", apiResponse.Body.String())
	}
}

func TestSecurityIDRotatesAndAcceptsPreviousWindow(t *testing.T) {
	app := testHandler(t)
	app.SetRateLimitSettings(RateLimitSettings{}, "security-test-installation-secret")
	now := time.Unix(172800*1000+10, 0).UTC()
	current := app.securityID(now)
	previous := app.securityID(now.Add(-securityIDWindow))
	if current == "" || previous == "" || current == previous {
		t.Fatalf("security ids did not rotate: current=%q previous=%q", current, previous)
	}
	if !app.validSecurityID(current, now) || !app.validSecurityID(previous, now) {
		t.Fatal("current and previous security ids must both validate")
	}
	if app.validSecurityID("0000000000000000", now) || app.validSecurityID(current, now.Add(2*securityIDWindow)) {
		t.Fatal("unknown and expired security ids must not validate")
	}
}

func TestSecurityPolicyAPIReturnsConfiguredMarkdown(t *testing.T) {
	app := testHandler(t)
	app.SetCORSSettings(CORSSettings{PublicDomains: []string{"dict.example.test"}, ListenPort: 80})
	app.SetPageSettings(PageSettings{SecurityPolicy: "## Scope\n\nThe **{app_name}** service at {fqdn}.\n\n<script>alert(1)</script>"})
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "http://dict.example.test/api/v1/server/security/policy", nil))
	var body securityPolicyResponse
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusOK || !body.OK || body.Data.Policy != "## Scope\n\nThe **dict** service at dict.example.test.\n\n<script>alert(1)</script>" {
		t.Fatalf("security policy response = %d %s", response.Code, response.Body.String())
	}
	pageResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(pageResponse, httptest.NewRequest(http.MethodGet, "http://dict.example.test/server/security/policy", nil))
	if pageResponse.Code != http.StatusOK || !strings.Contains(pageResponse.Body.String(), "<h3>Scope</h3>") || !strings.Contains(pageResponse.Body.String(), "<strong>dict</strong> service at dict.example.test.") || strings.Contains(pageResponse.Body.String(), "<script>alert(1)</script>") {
		t.Fatalf("security policy page = %d %s", pageResponse.Code, pageResponse.Body.String())
	}
}

func TestSecurityPGPKeyIsNotFoundWithoutAConfiguredKeypair(t *testing.T) {
	response := httptest.NewRecorder()
	testHandler(t).Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/.well-known/pgp-key.asc", nil))
	if response.Code != http.StatusNotFound {
		t.Fatalf("PGP key route returned %d without a keypair, want 404", response.Code)
	}
}

func TestSecurityThanksPageAndAPIUseVisibleLocalizedDatabaseEntries(t *testing.T) {
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "security.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			t.Errorf("close security store: %v", err)
		}
	}()
	if err := store.AddSecurityThanks(t.Context(), "sec_0000000000000001", "Researcher", "high", "2026-03-12"); err != nil {
		t.Fatal(err)
	}
	app := testHandler(t)
	app.SetSecurityReportStore(store)
	handler := app.Handler()

	apiResponse := httptest.NewRecorder()
	handler.ServeHTTP(apiResponse, httptest.NewRequest(http.MethodGet, "/api/v1/server/security/thanks", nil))
	var body securityThanksResponse
	if err := json.Unmarshal(apiResponse.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if apiResponse.Code != http.StatusOK || !body.OK || len(body.Data.Entries) != 1 || body.Data.Entries[0] != (securityThanksEntry{Credit: "Researcher", Date: "2026-03-12", Severity: "high"}) {
		t.Fatalf("thanks API response = %d %s", apiResponse.Code, apiResponse.Body.String())
	}

	pageResponse := httptest.NewRecorder()
	handler.ServeHTTP(pageResponse, httptest.NewRequest(http.MethodGet, "/server/security/thanks", nil))
	if pageResponse.Code != http.StatusOK || !strings.Contains(pageResponse.Body.String(), "Researcher") || !strings.Contains(pageResponse.Body.String(), "2026-03-12") || !strings.Contains(pageResponse.Body.String(), i18n.Text("en", "security.severity.high")) {
		t.Fatalf("thanks page response = %d %s", pageResponse.Code, pageResponse.Body.String())
	}
	localizedPage := httptest.NewRecorder()
	handler.ServeHTTP(localizedPage, httptest.NewRequest(http.MethodGet, "/server/security/thanks?lang=es", nil))
	if localizedPage.Code != http.StatusOK || !strings.Contains(localizedPage.Body.String(), i18n.Text("es", "security.thanks.title")) || !strings.Contains(localizedPage.Body.String(), i18n.Text("es", "security.severity.high")) || strings.Contains(localizedPage.Body.String(), "Security acknowledgments") {
		t.Fatalf("Spanish security acknowledgments page was not localized: %d %s", localizedPage.Code, localizedPage.Body.String())
	}
}

func TestSecurityReportStatusPageUsesLocalizedMessagesAndConsumesTokenOncePerDay(t *testing.T) {
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "security.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	token := "0123456789abcdef0123456789abcdef"
	digest := sha256.Sum256([]byte(token))
	trackingID := "sec_0000000000000001"
	if err := store.Write(context.Background(), func(tx *sql.Tx) error {
		_, err := tx.Exec(`INSERT INTO security_reports(tracking_id, id_window, severity, component, body_enc, body_alg, contact_enc, token_hash) VALUES(?, 1, 'high', 'API', X'00', 'aes-256-gcm', X'00', ?)`, trackingID, hex.EncodeToString(digest[:]))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	app := testHandler(t)
	app.SetSecurityReportStore(store)
	handler := app.Handler()
	path := "/server/security/report/" + trackingID + "?token=" + token + "&lang=es"

	head := httptest.NewRecorder()
	handler.ServeHTTP(head, httptest.NewRequest(http.MethodHead, path, nil))
	if head.Code != http.StatusOK || head.Body.Len() != 0 {
		t.Fatalf("status HEAD = %d, body %q", head.Code, head.Body.String())
	}
	get := httptest.NewRecorder()
	handler.ServeHTTP(get, httptest.NewRequest(http.MethodGet, path, nil))
	if get.Code != http.StatusOK || !strings.Contains(get.Body.String(), i18n.Text("es", "security.report_status.title")) || !strings.Contains(get.Body.String(), i18n.Text("es", "security.report_status.received")) || strings.Contains(get.Body.String(), "Security report status") {
		t.Fatalf("first status GET = %d %s", get.Code, get.Body.String())
	}
	second := httptest.NewRecorder()
	handler.ServeHTTP(second, httptest.NewRequest(http.MethodGet, path, nil))
	if second.Code != http.StatusNotFound {
		t.Fatalf("second status GET = %d, want concealed rejection", second.Code)
	}
}
