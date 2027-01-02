package server

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	auditlog "github.com/apimgr/dict/src/audit"
	"github.com/apimgr/dict/src/cache"
	"github.com/apimgr/dict/src/common/i18n"
	"github.com/apimgr/dict/src/database"
	"github.com/apimgr/dict/src/dictd"
	"github.com/apimgr/dict/src/dictionary"
	"github.com/go-chi/chi/v5"
	"golang.org/x/net/html"
)

func testHandler(t *testing.T) *Server {
	t.Helper()
	catalog, err := dictionary.New()
	if err != nil {
		t.Fatal(err)
	}
	server := &Server{
		Catalog: catalog, DICT: catalog, LLMS: LLMSSettings{IncludeEndpoints: true},
		schedulerHealthProbe: func() bool { return true },
		Pages: PageSettings{
			SEOOpenGraphEnabled:              true,
			SEOTwitterEnabled:                true,
			SEOTwitterCard:                   "summary_large_image",
			SEOTitleSeparator:                " - ",
			ClearSiteDataOnTokenRevocation:   true,
			ClearSiteDataOnConsentWithdrawal: true,
			ConsentShowUntilAcknowledged:     true,
			ConsentShowPreferences:           true,
			PreferencesCookiesEnabled:        true,
			AnalyticsCookiesEnabled:          true,
		},
	}
	server.SetCSRFTokenSecret([]byte(strings.Repeat("k", 32)))
	return server
}

func testSignedCSRF(_ string) string {
	return signedCSRFToken([]byte(strings.Repeat("k", 32)), []byte(strings.Repeat("n", 32)))
}

func contactTestHandler(t *testing.T) *Server {
	t.Helper()
	app := testHandler(t)
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "contact.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("close contact test store: %v", err)
		}
	})
	app.SetRateLimitSettings(RateLimitSettings{}, "installation-secret")
	if err := app.SetRateLimitStore(store); err != nil {
		t.Fatal(err)
	}
	return app
}

func TestSchedulerHealthProbeControlsCachedHealthCheck(t *testing.T) {
	app := testHandler(t)
	request := httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
	app.SetSchedulerHealthProbe(func() bool { return false })
	if got := app.healthSnapshot(request); got.Checks["scheduler"] != "error" || got.Status != "unhealthy" {
		t.Fatalf("unhealthy scheduler check = %q, overall %q", got.Checks["scheduler"], got.Status)
	}
	app.SetSchedulerHealthProbe(func() bool { return true })
	if got := app.healthSnapshot(request); got.Checks["scheduler"] != "ok" || got.Status != "healthy" {
		t.Fatalf("healthy scheduler check = %q, overall %q", got.Checks["scheduler"], got.Status)
	}
}

type pagingTestDatabase struct{}

func (pagingTestDatabase) Name() string        { return "testdb" }
func (pagingTestDatabase) Description() string { return "Pagination test source" }
func (pagingTestDatabase) Info() string        { return "Pagination test source" }
func (pagingTestDatabase) Define(_ context.Context, word string) ([]dictd.Definition, error) {
	return []dictd.Definition{{Word: word, Text: "definition"}}, nil
}
func (pagingTestDatabase) Match(_ context.Context, strategy, term string) ([]string, error) {
	if strategy != "exact" || term != "all" {
		return nil, nil
	}
	words := make([]string, 251)
	for i := range words {
		words[i] = fmt.Sprintf("word-%03d", i)
	}
	return words, nil
}

type pagingTestCatalog struct{}

func (pagingTestCatalog) Databases() []dictd.Database { return []dictd.Database{pagingTestDatabase{}} }
func (pagingTestCatalog) ServerInfo() string          { return "Pagination test catalog" }

func TestSecurityHeadersUseConfiguredHSTS(t *testing.T) {
	server := &Server{AssetStamp: "1.2.3-abc123-1700000000"}
	server.SetCORSSettings(CORSSettings{Policy: "*", MinSamples: 3, HSTSEnabled: true, HSTSMaxAge: 31536000, HSTSSubdomains: true})
	handler := server.buildStampMiddleware(securityHeaders(server, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})))

	request := httptest.NewRequest(http.MethodGet, "https://dict.example/dict/", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if got := response.Header().Get("X-Build"); got != server.AssetStamp {
		t.Fatalf("X-Build = %q, want %q", got, server.AssetStamp)
	}
	if got, want := response.Header().Get("Strict-Transport-Security"), "max-age=31536000; includeSubDomains"; got != want {
		t.Fatalf("HSTS = %q, want %q", got, want)
	}

	server.SetCORSSettings(CORSSettings{Policy: "*", MinSamples: 3, HSTSEnabled: true, HSTSMaxAge: 31536000, HSTSPreload: true})
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if got, want := response.Header().Get("Strict-Transport-Security"), "max-age=31536000; preload"; got != want {
		t.Fatalf("HSTS = %q, want %q", got, want)
	}

	server.SetCORSSettings(CORSSettings{Policy: "*", MinSamples: 3, HSTSEnabled: false, HSTSMaxAge: 31536000})
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if got := response.Header().Get("Strict-Transport-Security"); got != "" {
		t.Fatalf("disabled HSTS = %q, want no header", got)
	}

	request = httptest.NewRequest(http.MethodGet, "http://dict.example/", nil)
	server.SetCORSSettings(CORSSettings{Policy: "*", MinSamples: 3, HSTSEnabled: true, HSTSMaxAge: 31536000})
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if got := response.Header().Get("Strict-Transport-Security"); got != "" {
		t.Fatalf("plain HTTP HSTS = %q, want no header", got)
	}
}

func TestBuildStampMiddlewareCoversErrorResponses(t *testing.T) {
	server := &Server{AssetStamp: "1.2.3-abc123-1700000000"}
	handler := server.buildStampMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		localizedHTTPError(w, r, "error.invalid_request", http.StatusForbidden)
	}))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/dictionaries", nil))
	if response.Code != http.StatusForbidden || response.Header().Get("X-Build") != server.AssetStamp {
		t.Fatalf("error response = status %d, X-Build %q", response.Code, response.Header().Get("X-Build"))
	}
}

func TestBuildStampMiddlewarePurgesOnlySuccessfulDocumentNavigations(t *testing.T) {
	server := &Server{AssetStamp: "1.2.3-abc123-1700000000"}
	page := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte("<!doctype html>ok"))
	})
	handler := server.buildStampMiddleware(page)

	tests := []struct {
		name       string
		method     string
		content    string
		fetchDest  string
		fetchMode  string
		cookie     string
		wantCookie bool
		wantPurge  bool
	}{
		{name: "first document", method: http.MethodGet, wantCookie: true},
		{name: "stale document", method: http.MethodGet, cookie: "old", wantCookie: true, wantPurge: true},
		{name: "matching document", method: http.MethodGet, cookie: "1.2.3-abc123-1700000000", wantCookie: true},
		{name: "subresource", method: http.MethodGet, fetchDest: "empty", fetchMode: "cors", cookie: "old"},
		{name: "iframe", method: http.MethodGet, fetchDest: "iframe", fetchMode: "navigate", cookie: "old"},
		{name: "head", method: http.MethodHead, cookie: "old"},
		{name: "json", method: http.MethodGet, content: "application/json", cookie: "old"},
		{name: "error", method: http.MethodGet, cookie: "old"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			currentHandler := handler
			if test.content != "" {
				currentHandler = server.buildStampMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Type", test.content)
					_, _ = w.Write([]byte("{}"))
				}))
			}
			if test.name == "error" {
				currentHandler = server.buildStampMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Type", "text/html; charset=utf-8")
					http.Error(w, "unavailable", http.StatusInternalServerError)
				}))
			}
			request := httptest.NewRequest(test.method, "/", nil)
			request.Header.Set("Sec-Fetch-Dest", test.fetchDest)
			request.Header.Set("Sec-Fetch-Mode", test.fetchMode)
			if test.cookie != "" {
				request.AddCookie(&http.Cookie{Name: "dict_build", Value: test.cookie})
			}
			response := httptest.NewRecorder()
			currentHandler.ServeHTTP(response, request)
			var buildCookie *http.Cookie
			for _, cookie := range response.Result().Cookies() {
				if cookie.Name == "dict_build" {
					buildCookie = cookie
				}
			}
			if (buildCookie != nil) != test.wantCookie {
				t.Fatalf("build cookie = %#v, want presence %t", buildCookie, test.wantCookie)
			}
			if buildCookie != nil && (buildCookie.Value != server.AssetStamp || buildCookie.Path != "/" || buildCookie.MaxAge != 31536000 || buildCookie.HttpOnly || buildCookie.SameSite != http.SameSiteLaxMode) {
				t.Errorf("build cookie attributes = %#v", buildCookie)
			}
			if got := response.Header().Get("Clear-Site-Data"); (got != "") != test.wantPurge {
				t.Errorf("Clear-Site-Data = %q, want purge %t", got, test.wantPurge)
			}
		})
	}
}

func TestLocalizedHTTPErrorUsesRequestLanguage(t *testing.T) {
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/?lang=fr", nil)
	localizedHTTPError(response, request, "error.invalid_request", http.StatusBadRequest)
	if response.Code != http.StatusBadRequest || response.Body.String() != "La requête est invalide.\n" {
		t.Fatalf("localized HTTP error = %d %q", response.Code, response.Body.String())
	}
}

func TestLocalizedFrontendErrorsUseTheSharedThemedPage(t *testing.T) {
	server := testHandler(t)
	statuses := []struct {
		status int
		key    string
	}{
		{http.StatusBadRequest, "error.invalid_request"},
		{http.StatusRequestTimeout, "error.invalid_request"},
		{http.StatusRequestEntityTooLarge, "error.invalid_request"},
		{http.StatusUnsupportedMediaType, "error.invalid_request"},
		{http.StatusUnprocessableEntity, "error.invalid_request"},
		{http.StatusUnauthorized, "error.authentication_required"},
		{http.StatusForbidden, "error.invalid_request"},
		{http.StatusNotFound, "error.not_found"},
		{http.StatusInternalServerError, "error.internal"},
		{http.StatusBadGateway, "error.unavailable"},
		{http.StatusServiceUnavailable, "error.unavailable"},
	}
	for _, test := range statuses {
		t.Run(strconv.Itoa(test.status), func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "/server/error", nil)
			request.Header.Set("Accept", "text/html")
			request.AddCookie(&http.Cookie{Name: "theme", Value: "light"})
			response := httptest.NewRecorder()
			server.serverContextMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				localizedHTTPError(w, r, test.key, test.status)
			})).ServeHTTP(response, request)
			body := response.Body.String()
			if response.Code != test.status || !strings.Contains(body, `class="theme-light"`) || !strings.Contains(body, `id="main-content"`) || !strings.Contains(body, `id="error-title">`+strconv.Itoa(test.status)) {
				t.Fatalf("frontend error %d did not use the shared themed page: status=%d body=%q", test.status, response.Code, body)
			}
		})
	}
}

func TestRecoverRequestsReturnsFallbackForHTMLAndJSON(t *testing.T) {
	for _, test := range []struct {
		name     string
		path     string
		accept   string
		want     string
		wantHome bool
	}{
		{name: "HTML fallback without server context", path: "/server/panic", accept: "text/html", want: "<!doctype html>", wantHome: true},
		{name: "JSON fallback without server context", path: "/server/panic?lang=fr", accept: "application/json", want: `"message":"Internal Server Error"`},
		{name: "API fallback", path: "/api/v1/panic", accept: "*/*", want: `"message":"Internal Server Error"`},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, test.path, nil)
			request.Header.Set("Accept", test.accept)
			response := httptest.NewRecorder()
			recoverRequests(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				panic("test panic")
			})).ServeHTTP(response, request)
			if response.Code != http.StatusInternalServerError || !strings.Contains(response.Body.String(), test.want) {
				t.Fatalf("panic fallback = %d %q", response.Code, response.Body.String())
			}
			if strings.Contains(response.Body.String(), "test panic") {
				t.Fatalf("panic details leaked into response: %q", response.Body.String())
			}
			if test.wantHome && !strings.Contains(response.Body.String(), `<a href="/">Home</a>`) {
				t.Fatalf("HTML fallback has no home link: %q", response.Body.String())
			}
		})
	}
}

func TestFrontendMethodErrorIncludesAllowedMethodsAndSharedShell(t *testing.T) {
	server := testHandler(t)
	request := httptest.NewRequest(http.MethodPost, "/server/docs/swagger", nil)
	request.Header.Set("Accept", "text/html")
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusMethodNotAllowed || response.Header().Get("Allow") != http.MethodGet+", "+http.MethodHead || !strings.Contains(response.Body.String(), `id="main-content"`) {
		t.Fatalf("frontend method error = %d allow=%q body=%q", response.Code, response.Header().Get("Allow"), response.Body.String())
	}
}

func TestBrowserReportRoutesValidateMediaTypeAndDiscardMalformedReports(t *testing.T) {
	server := testHandler(t)
	server.SetCORSSettings(CORSSettings{Policy: "*", MinSamples: 3, ReportsEnabled: true, ReportsSampleRate: 1, ReportsPerMinute: 60, ReportsBurst: 10})
	handler := server.Handler()
	tests := []struct {
		name        string
		contentType string
		body        string
		status      int
	}{
		{"legacy CSP", "application/csp-report", `{"csp-report":{"blocked-uri":"https://cdn.example/private?token=secret","violated-directive":"script-src-elem"}}`, http.StatusNoContent},
		{"modern CSP", "application/reports+json", `[{"type":"csp-violation","body":{"blockedURL":"data:text/html,secret","effectiveDirective":"script-src"}}]`, http.StatusNoContent},
		{"malformed supported body", "application/reports+json", "{", http.StatusNoContent},
		{"unsupported media", "application/json", `{}`, http.StatusUnsupportedMediaType},
		{"unknown route", "application/reports+json", `[]`, http.StatusNotFound},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			path := "/api/v1/server/reports/csp"
			if test.name == "unknown route" {
				path = "/api/v1/server/reports/unknown"
			}
			request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(test.body))
			request.Header.Set("Content-Type", test.contentType)
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != test.status {
				t.Fatalf("status = %d, want %d: %s", response.Code, test.status, response.Body.String())
			}
			if test.status == http.StatusNoContent && response.Body.Len() != 0 {
				t.Fatalf("report response body = %q, want empty", response.Body.String())
			}
		})
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/reports/default", strings.NewReader(`[{"type":"csp-violation","body":{"blockedURL":"https://attacker.example/private","effectiveDirective":"script-src"}}]`))
	request.Header.Set("Content-Type", "application/reports+json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent || response.Body.Len() != 0 {
		t.Fatalf("Reporting API CSP response = %d %q", response.Code, response.Body.String())
	}
}

func TestPrimaryOwnerTokenAPIIssuesOnceAndRejectsExistingBearer(t *testing.T) {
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
	handler := app.Handler()
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/preferences/tokens/primary", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusCreated || !strings.Contains(response.Body.String(), `"owner_token":"own_`) || response.Header().Get("Cache-Control") != "private, no-store" {
		t.Fatalf("issue response status=%d body=%s", response.Code, response.Body.String())
	}
	var envelope struct {
		Data ownerTokenIssueResponse `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	request = httptest.NewRequest(http.MethodPost, "/api/v1/server/preferences/tokens/primary", nil)
	request.Header.Set("Authorization", "Bearer "+envelope.Data.OwnerToken)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusConflict || !strings.Contains(response.Body.String(), `"error":"CONFLICT"`) {
		t.Fatalf("existing owner token issue status=%d body=%s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/server/preferences/tokens", nil)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized || response.Header().Get("WWW-Authenticate") != "Bearer" {
		t.Fatalf("missing token list status=%d header=%q", response.Code, response.Header().Get("WWW-Authenticate"))
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/server/preferences/tokens", nil)
	request.Header.Set("Authorization", "Bearer "+envelope.Data.OwnerToken)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"kind":"primary"`) || strings.Contains(response.Body.String(), envelope.Data.OwnerToken) {
		t.Fatalf("primary token list status=%d body=%s", response.Code, response.Body.String())
	}
	ownerToken, err := store.LookupOwnerToken(context.Background(), envelope.Data.OwnerToken)
	if err != nil {
		t.Fatal(err)
	}
	linked, err := store.CreateLinkedOwnerToken(context.Background(), ownerToken.OwnerID, "automation", "read", nil, 25, key)
	if err != nil {
		t.Fatal(err)
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/server/preferences/tokens", nil)
	request.Header.Set("Authorization", "Bearer "+linked.Value)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden || response.Header().Get("WWW-Authenticate") != `Bearer error="insufficient_scope"` {
		t.Fatalf("linked token list status=%d header=%q", response.Code, response.Header().Get("WWW-Authenticate"))
	}
}

func TestAuthCheckAcceptsOperatorAndOwnerTokensWithoutTouchingUsage(t *testing.T) {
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
	operatorToken := "adm_0123456789abcdefghijklmnopqrstuv"
	app.SetOperatorToken(operatorToken, true)
	primary, err := store.CreateOwnerToken(context.Background(), key)
	if err != nil {
		t.Fatal(err)
	}
	linked, err := store.CreateLinkedOwnerToken(context.Background(), primary.OwnerID, "cli", "read", nil, 25, key)
	if err != nil {
		t.Fatal(err)
	}
	handler := app.Handler()
	check := func(token string) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequest(http.MethodGet, "/api/v1/server/auth/check", nil)
		if token != "" {
			request.Header.Set("Authorization", "Bearer "+token)
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		return response
	}
	for _, test := range []struct {
		name  string
		token string
		kind  string
	}{{name: "operator", token: operatorToken, kind: "operator"}, {name: "primary owner", token: primary.Value, kind: "owner"}, {name: "linked owner", token: linked.Value, kind: "owner"}} {
		t.Run(test.name, func(t *testing.T) {
			response := check(test.token)
			if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"kind":"`+test.kind+`"`) || strings.Contains(response.Body.String(), test.token) || response.Header().Get("Cache-Control") != "private, no-store" {
				t.Fatalf("auth check status=%d headers=%v body=%s", response.Code, response.Header(), response.Body.String())
			}
		})
	}
	for _, token := range []string{"", "own_invalid"} {
		response := check(token)
		if response.Code != http.StatusUnauthorized || response.Header().Get("WWW-Authenticate") != "Bearer" {
			t.Fatalf("invalid auth check status=%d header=%q", response.Code, response.Header().Get("WWW-Authenticate"))
		}
	}
	validated, err := store.ValidateOwnerToken(context.Background(), primary.Value)
	if err != nil || validated.LastUsedAt.Valid {
		t.Fatalf("auth check updated token usage: %#v, %v", validated.LastUsedAt, err)
	}
	if _, exists := app.currentRouteRegistry().Find(http.MethodGet, "/api/v1/server/auth/check.txt"); exists {
		t.Fatal("machine-only token check received a text alias")
	}
	operation := app.openapiDocument()["paths"].(map[string]interface{})["/api/v1/server/auth/check"].(map[string]interface{})["get"].(map[string]interface{})
	if operation["security"] == nil {
		t.Fatal("OpenAPI token check is missing Bearer authentication")
	}
	responses := operation["responses"].(map[string]interface{})
	if responses["200"] == nil || responses["401"] == nil || responses["429"] == nil {
		t.Fatalf("OpenAPI token check has incomplete responses: %#v", responses)
	}
}

func TestCreateLinkedOwnerTokenAPI(t *testing.T) {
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
	app.SetOwnerTokenStore(store, key, 1)
	handler := app.Handler()
	issue := httptest.NewRecorder()
	handler.ServeHTTP(issue, httptest.NewRequest(http.MethodPost, "/api/v1/server/preferences/tokens/primary", nil))
	var primary struct {
		Data ownerTokenIssueResponse `json:"data"`
	}
	if issue.Code != http.StatusCreated || json.Unmarshal(issue.Body.Bytes(), &primary) != nil {
		t.Fatalf("primary issue status=%d", issue.Code)
	}
	create := func(body, token string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/server/preferences/tokens", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, req)
		return response
	}
	if response := create(`{"name":"ci","scope":"read","expires":"7d"}`, ""); response.Code != http.StatusUnauthorized {
		t.Fatalf("missing auth status=%d", response.Code)
	}
	created := create(`{"name":"ci","scope":"read","expires":"7d"}`, primary.Data.OwnerToken)
	if created.Code != http.StatusCreated || created.Header().Get("Cache-Control") != "private, no-store" || !strings.Contains(created.Body.String(), `"linked_token":"own_`) {
		t.Fatalf("create status=%d body=%s", created.Code, created.Body.String())
	}
	if strings.Contains(created.Body.String(), primary.Data.OwnerToken) {
		t.Fatal("linked response contains primary token")
	}
	var linkedEnvelope struct {
		Data linkedTokenCreateResponse `json:"data"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &linkedEnvelope); err != nil {
		t.Fatal(err)
	}
	if linkedEnvelope.Data.Scope != "read" || linkedEnvelope.Data.Kind != "linked" || linkedEnvelope.Data.ExpiresAt == nil {
		t.Fatalf("unexpected linked token response: %+v", linkedEnvelope.Data)
	}
	if response := create(`{"name":"ci"}`, primary.Data.OwnerToken); response.Code != http.StatusConflict {
		t.Fatalf("duplicate name status=%d", response.Code)
	}
	if response := create(`{"name":"second"}`, linkedEnvelope.Data.LinkedToken); response.Code != http.StatusForbidden {
		t.Fatalf("linked auth status=%d", response.Code)
	}
	if response := create(`{"name":"invalid","scope":"global"}`, primary.Data.OwnerToken); response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid scope status=%d", response.Code)
	}
	reveal := func(path, token string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, req)
		return response
	}
	primaryReveal := reveal("/api/v1/server/preferences/tokens/primary/reveal", primary.Data.OwnerToken)
	if primaryReveal.Code != http.StatusOK || !strings.Contains(primaryReveal.Body.String(), `"owner_token":"`+primary.Data.OwnerToken+`"`) || primaryReveal.Header().Get("Cache-Control") != "private, no-store" {
		t.Fatalf("primary reveal status=%d body=%s", primaryReveal.Code, primaryReveal.Body.String())
	}
	linkedReveal := reveal("/api/v1/server/preferences/tokens/"+linkedEnvelope.Data.ID+"/reveal", primary.Data.OwnerToken)
	if linkedReveal.Code != http.StatusOK || !strings.Contains(linkedReveal.Body.String(), `"linked_token":"`+linkedEnvelope.Data.LinkedToken+`"`) {
		t.Fatalf("linked reveal status=%d body=%s", linkedReveal.Code, linkedReveal.Body.String())
	}
	if response := reveal("/api/v1/server/preferences/tokens/"+linkedEnvelope.Data.ID+"/reveal", linkedEnvelope.Data.LinkedToken); response.Code != http.StatusForbidden {
		t.Fatalf("linked reveal authorization status=%d", response.Code)
	}
	rotate := func(path, token string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, req)
		return response
	}
	linkedRotate := rotate("/api/v1/server/preferences/tokens/"+linkedEnvelope.Data.ID+"/rotate", primary.Data.OwnerToken)
	var rotated struct {
		Data ownerTokenRevealResponse `json:"data"`
	}
	if linkedRotate.Code != http.StatusOK || json.Unmarshal(linkedRotate.Body.Bytes(), &rotated) != nil || rotated.Data.LinkedToken == "" || rotated.Data.ID != linkedEnvelope.Data.ID || rotated.Data.ExpiresAt == nil {
		t.Fatalf("linked rotate status=%d body=%s", linkedRotate.Code, linkedRotate.Body.String())
	}
	if _, err := store.LookupOwnerToken(context.Background(), linkedEnvelope.Data.LinkedToken); !errors.Is(err, database.ErrInvalidOwnerToken) {
		t.Fatalf("old linked token remained valid after rotation: %v", err)
	}
	if _, err := store.LookupOwnerToken(context.Background(), rotated.Data.LinkedToken); err != nil {
		t.Fatalf("new linked token is invalid: %v", err)
	}
	updateRequest := httptest.NewRequest(http.MethodPatch, "/api/v1/server/preferences/tokens/"+linkedEnvelope.Data.ID, strings.NewReader(`{"name":"automation","expires":"never"}`))
	updateRequest.Header.Set("Content-Type", "application/json")
	updateRequest.Header.Set("Authorization", "Bearer "+primary.Data.OwnerToken)
	updateResponse := httptest.NewRecorder()
	handler.ServeHTTP(updateResponse, updateRequest)
	if updateResponse.Code != http.StatusOK || !strings.Contains(updateResponse.Body.String(), `"name":"automation"`) || !strings.Contains(updateResponse.Body.String(), `"expires_at":null`) || strings.Contains(updateResponse.Body.String(), rotated.Data.LinkedToken) {
		t.Fatalf("linked update status=%d body=%s", updateResponse.Code, updateResponse.Body.String())
	}
	revokeRequest := httptest.NewRequest(http.MethodDelete, "/api/v1/server/preferences/tokens/"+linkedEnvelope.Data.ID, nil)
	revokeRequest.Header.Set("Authorization", "Bearer "+primary.Data.OwnerToken)
	revokeResponse := httptest.NewRecorder()
	handler.ServeHTTP(revokeResponse, revokeRequest)
	if revokeResponse.Code != http.StatusOK || !strings.Contains(revokeResponse.Body.String(), `"status":"revoked"`) {
		t.Fatalf("linked revoke status=%d body=%s", revokeResponse.Code, revokeResponse.Body.String())
	}
	if _, err := store.LookupOwnerToken(context.Background(), rotated.Data.LinkedToken); !errors.Is(err, database.ErrInvalidOwnerToken) {
		t.Fatalf("revoked linked token remained valid: %v", err)
	}
	primaryRotate := rotate("/api/v1/server/preferences/tokens/primary/rotate", primary.Data.OwnerToken)
	if primaryRotate.Code != http.StatusOK || !strings.Contains(primaryRotate.Body.String(), `"owner_token":"own_`) {
		t.Fatalf("primary rotate status=%d body=%s", primaryRotate.Code, primaryRotate.Body.String())
	}
	var rotatedPrimary struct {
		Data ownerTokenRevealResponse `json:"data"`
	}
	if err := json.Unmarshal(primaryRotate.Body.Bytes(), &rotatedPrimary); err != nil {
		t.Fatal(err)
	}
	if _, err := store.LookupOwnerToken(context.Background(), primary.Data.OwnerToken); !errors.Is(err, database.ErrInvalidOwnerToken) {
		t.Fatalf("old primary token remained valid: %v", err)
	}
	confirm := rotatedPrimary.Data.OwnerToken[len(rotatedPrimary.Data.OwnerToken)-4:]
	wrong := "0" + confirm[1:]
	if wrong == confirm {
		wrong = "1" + confirm[1:]
	}
	revokePrimary := func(value string) *httptest.ResponseRecorder {
		body, err := json.Marshal(ownerRevokeRequest{Confirm: value})
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodDelete, "/api/v1/server/preferences/tokens/primary", strings.NewReader(string(body)))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+rotatedPrimary.Data.OwnerToken)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, req)
		return response
	}
	if response := revokePrimary(wrong); response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("wrong primary revoke confirmation status=%d", response.Code)
	}
	if _, err := store.LookupOwnerToken(context.Background(), rotatedPrimary.Data.OwnerToken); err != nil {
		t.Fatalf("wrong confirmation deleted primary token: %v", err)
	}
	revoked := revokePrimary(confirm)
	if revoked.Code != http.StatusOK || !strings.Contains(revoked.Body.String(), `"tokens":2`) || !strings.Contains(revoked.Body.String(), `"resources":0`) {
		t.Fatalf("primary revoke status=%d body=%s", revoked.Code, revoked.Body.String())
	}
	if _, err := store.LookupOwnerToken(context.Background(), rotatedPrimary.Data.OwnerToken); !errors.Is(err, database.ErrInvalidOwnerToken) {
		t.Fatalf("primary token remained valid after owner deletion: %v", err)
	}
	var actions, auditDetails []string
	if err := store.Read(context.Background(), func(ctx context.Context, db *sql.DB) error {
		rows, err := db.QueryContext(ctx, `SELECT action, details FROM audit_log WHERE category = 'token' ORDER BY id`)
		if err != nil {
			return err
		}
		defer func() {
			if err := rows.Close(); err != nil {
				t.Errorf("close audit rows: %v", err)
			}
		}()
		for rows.Next() {
			var action, details string
			if err := rows.Scan(&action, &details); err != nil {
				return err
			}
			actions = append(actions, action)
			auditDetails = append(auditDetails, details)
		}
		return rows.Err()
	}); err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{"token.created", "token.revealed", "token.rotated", "token.updated", "token.revoked"} {
		if !slices.Contains(actions, action) {
			t.Errorf("token audit action %q was not recorded", action)
		}
	}
	for _, details := range auditDetails {
		for _, credential := range []string{primary.Data.OwnerToken, linkedEnvelope.Data.LinkedToken, rotated.Data.LinkedToken, rotatedPrimary.Data.OwnerToken} {
			if strings.Contains(details, credential) {
				t.Fatal("token audit details contain a raw credential")
			}
		}
	}
}

func TestOperatorTokenActsAsSystemOwnerForLinkedTokens(t *testing.T) {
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
	operatorToken := "adm_" + strings.Repeat("A", 32)
	app.SetOwnerTokenStore(store, key, 25)
	app.SetOperatorToken(operatorToken, true)
	handler := app.Handler()
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/preferences/tokens", nil)
	request.Header.Set("Authorization", "Bearer "+operatorToken)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"token_masked":"adm_...AAAA"`) || strings.Contains(response.Body.String(), operatorToken) {
		t.Fatalf("operator token list status=%d body=%s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodPost, "/api/v1/server/preferences/tokens", strings.NewReader(`{"name":"moderation","scope":"read-write"}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+operatorToken)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	var linked struct {
		Data linkedTokenCreateResponse `json:"data"`
	}
	if response.Code != http.StatusCreated || json.Unmarshal(response.Body.Bytes(), &linked) != nil {
		t.Fatalf("system owner token creation status=%d body=%s", response.Code, response.Body.String())
	}
	linkedRecord, err := store.LookupOwnerToken(context.Background(), linked.Data.LinkedToken)
	if err != nil || linkedRecord.OwnerID != "system" {
		t.Fatalf("linked moderation token owner=%q error=%v", linkedRecord.OwnerID, err)
	}
	var auditDetails string
	if err := store.Read(context.Background(), func(ctx context.Context, db *sql.DB) error {
		return db.QueryRowContext(ctx, `SELECT details FROM audit_log WHERE category = 'token' AND action = 'token.created' AND target_id = ?`, linkedRecord.ID).Scan(&auditDetails)
	}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(auditDetails, `"actor":"operator"`) || !strings.Contains(auditDetails, `"owner_id":"system"`) || !strings.Contains(auditDetails, `"token_prefix":"`+linkedRecord.Prefix+`"`) || strings.Contains(auditDetails, linked.Data.LinkedToken) {
		t.Fatal("system-owner token audit metadata is incomplete or contains a raw credential")
	}
	for _, route := range []struct {
		method string
		path   string
		body   string
	}{{http.MethodPost, "/api/v1/server/preferences/tokens/primary/reveal", ""}, {http.MethodPost, "/api/v1/server/preferences/tokens/primary/rotate", ""}, {http.MethodDelete, "/api/v1/server/preferences/tokens/primary", `{"confirm":"AAAA"}`}} {
		request = httptest.NewRequest(route.method, route.path, strings.NewReader(route.body))
		if route.body != "" {
			request.Header.Set("Content-Type", "application/json")
		}
		request.Header.Set("Authorization", "Bearer "+operatorToken)
		response = httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusForbidden {
			t.Errorf("operator token route %s %s status=%d body=%s", route.method, route.path, response.Code, response.Body.String())
		}
	}
}

func TestOwnerTokenCookieAndSignedViewCookie(t *testing.T) {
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
	app.SetOwnerTokenCookieMaxAge("2d")
	app.SetOwnerTokenCookieSigningKey([]byte("0123456789abcdef0123456789abcdef"))
	ownerResponse := httptest.NewRecorder()
	app.setOwnerTokenCookie(ownerResponse, httptest.NewRequest(http.MethodGet, "https://dict.example/server/preferences/tokens", nil), "own_0123456789ABCDEFGHIJKLMNOPQRSTUV")
	ownerCookies := ownerResponse.Result().Cookies()
	if len(ownerCookies) != 1 || ownerCookies[0].Name != ownerTokenCookieName || ownerCookies[0].MaxAge != 2*24*60*60 || !ownerCookies[0].HttpOnly || ownerCookies[0].SameSite != http.SameSiteStrictMode || !ownerCookies[0].Secure {
		t.Fatalf("owner cookie settings do not match the token contract: %#v", ownerCookies)
	}
	viewResponse := httptest.NewRecorder()
	viewRequest := httptest.NewRequest(http.MethodPost, "https://dict.example/server/preferences/token/create", nil)
	if !app.setOwnerTokenViewCookie(viewResponse, viewRequest, "primary") {
		t.Fatal("could not create signed token-view cookie")
	}
	viewCookies := viewResponse.Result().Cookies()
	if len(viewCookies) != 1 || viewCookies[0].Name != ownerTokenViewCookieName || viewCookies[0].Path != "/server/preferences/tokens" || viewCookies[0].MaxAge != 60 || !viewCookies[0].HttpOnly || viewCookies[0].SameSite != http.SameSiteStrictMode {
		t.Fatalf("token-view cookie settings do not match the contract: %#v", viewCookies)
	}
	consume := func() (string, bool) {
		request := httptest.NewRequest(http.MethodGet, "https://dict.example/server/preferences/tokens", nil)
		request.AddCookie(viewCookies[0])
		return app.consumeOwnerTokenViewCookie(httptest.NewRecorder(), request, store, time.Now().UTC())
	}
	if card, ok := consume(); !ok || card != "primary" {
		t.Fatalf("signed token-view cookie result = %q, %t", card, ok)
	}
	if card, ok := consume(); ok || card != "" {
		t.Fatalf("token-view cookie was accepted a second time: %q, %t", card, ok)
	}
}

func TestOwnerTokenViewCookieUsesVersionedMACAndPreviousKeyGrace(t *testing.T) {
	app := testHandler(t)
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	oldKey := []byte("0123456789abcdef0123456789abcdef")
	currentKey := []byte("abcdef0123456789abcdef0123456789")
	app.SetOwnerTokenCookieSigningKey(oldKey)
	createCookie := func() *http.Cookie {
		response := httptest.NewRecorder()
		if !app.setOwnerTokenViewCookie(response, httptest.NewRequest(http.MethodPost, "/server/preferences/token/create", nil), "primary") {
			t.Fatal("could not create signed token-view cookie")
		}
		return response.Result().Cookies()[0]
	}
	oldCookie := createCookie()
	separator := strings.LastIndexByte(oldCookie.Value, '.')
	if separator < 1 {
		t.Fatal("signed token-view cookie has no signature separator")
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(oldCookie.Value[:separator])
	if err != nil {
		t.Fatal("signed token-view cookie payload is not base64url")
	}
	signature, err := base64.RawURLEncoding.DecodeString(oldCookie.Value[separator+1:])
	if err != nil {
		t.Fatal("signed token-view cookie signature is not base64url")
	}
	mac := hmac.New(sha256.New, oldKey)
	_, _ = mac.Write(append([]byte("v1."), payloadBytes...))
	if !hmac.Equal(signature, mac.Sum(nil)) {
		t.Fatal("signed token-view cookie does not use the v1 domain-separated MAC")
	}
	app.SetOwnerTokenCookieSigningKeys(currentKey, oldKey, time.Now().UTC().Add(time.Hour))
	consume := func(cookie *http.Cookie) (string, bool) {
		request := httptest.NewRequest(http.MethodGet, "/server/preferences/tokens", nil)
		request.AddCookie(cookie)
		return app.consumeOwnerTokenViewCookie(httptest.NewRecorder(), request, store, time.Now().UTC())
	}
	if card, ok := consume(oldCookie); !ok || card != "primary" {
		t.Fatalf("previous signing key was not accepted during grace: %q, %t", card, ok)
	}
	currentCookie := createCookie()
	if card, ok := consume(currentCookie); !ok || card != "primary" {
		t.Fatalf("current signing key did not sign new values: %q, %t", card, ok)
	}
	app.SetOwnerTokenCookieSigningKey(oldKey)
	expiredCookie := createCookie()
	app.SetOwnerTokenCookieSigningKeys(currentKey, oldKey, time.Now().UTC().Add(-time.Second))
	if card, ok := consume(expiredCookie); ok || card != "" {
		t.Fatalf("expired previous signing key was accepted: %q, %t", card, ok)
	}
}

func TestOwnerTokensPageWithoutCookieIsReadOnly(t *testing.T) {
	app := testHandler(t)
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	key := []byte("0123456789abcdef0123456789abcdef")
	app.SetOwnerTokenStore(store, key, 25)
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/server/preferences/tokens", nil))
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "/server/preferences/token/create") || !strings.Contains(response.Body.String(), "/server/preferences/token/restore") {
		t.Fatalf("token page response = %d, body %q", response.Code, response.Body.String())
	}
	body := response.Body.String()
	formStart := strings.Index(body, `id="new-token-heading"`)
	if formStart < 0 {
		t.Fatal("the unauthenticated token form is missing")
	}
	csrfFields := strings.Split(body[formStart:], `name="csrf_token" value="`)
	if len(csrfFields) < 3 {
		t.Fatal("the unauthenticated token page did not render independent form CSRF fields")
	}
	firstCSRF := strings.SplitN(csrfFields[1], `"`, 2)[0]
	secondCSRF := strings.SplitN(csrfFields[2], `"`, 2)[0]
	if firstCSRF != secondCSRF {
		t.Fatal("forms on one page did not share the signed double-submit token")
	}
	var owners int
	if err := store.Read(context.Background(), func(ctx context.Context, db *sql.DB) error {
		return db.QueryRowContext(ctx, `SELECT COUNT(*) FROM owners`).Scan(&owners)
	}); err != nil {
		t.Fatal(err)
	}
	if owners != 1 {
		t.Fatalf("GET created an owner; owner count = %d", owners)
	}
	preferences := httptest.NewRecorder()
	app.Handler().ServeHTTP(preferences, httptest.NewRequest(http.MethodGet, "/server/preferences", nil))
	if preferences.Code != http.StatusOK || !strings.Contains(preferences.Body.String(), "/server/preferences/tokens") {
		t.Fatalf("preferences page does not link to owner tokens: %d", preferences.Code)
	}
}

func TestOwnerTokenCreateWebFormDeliversTokenOnce(t *testing.T) {
	app := testHandler(t)
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	app.SetOwnerTokenStore(store, []byte("0123456789abcdef0123456789abcdef"), 25)
	app.SetOwnerTokenCookieSigningKey([]byte("abcdef0123456789abcdef0123456789"))
	app.SetOwnerTokenCookieMaxAge("1y")
	csrf := signedCSRFToken([]byte(strings.Repeat("k", 32)), []byte(strings.Repeat("n", 32)))
	form := url.Values{"csrf_token": {csrf}}
	request := httptest.NewRequest(http.MethodPost, "http://dict.example/server/preferences/token/create", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", "http://dict.example")
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.AddCookie(&http.Cookie{Name: csrfCookieName(request), Value: csrf})
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("create status = %d; body = %s", response.Code, response.Body.String())
	}
	var ownerCookie, viewCookie *http.Cookie
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == ownerTokenCookieName {
			ownerCookie = cookie
		}
		if cookie.Name == ownerTokenViewCookieName {
			viewCookie = cookie
		}
	}
	if ownerCookie == nil || viewCookie == nil {
		t.Fatalf("create response omitted owner or view cookie: %#v", response.Result().Cookies())
	}
	token := ownerCookie.Value
	if !strings.HasPrefix(token, "own_") {
		t.Fatal("create response did not set an owner token")
	}
	viewRequest := httptest.NewRequest(http.MethodGet, "http://dict.example/server/preferences/tokens", nil)
	viewRequest.AddCookie(ownerCookie)
	viewRequest.AddCookie(viewCookie)
	viewResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(viewResponse, viewRequest)
	if viewResponse.Code != http.StatusOK || !strings.Contains(viewResponse.Body.String(), token) || viewResponse.Header().Get("Cache-Control") != "private, no-store" {
		t.Fatalf("one-use token page response did not reveal the new token safely: status=%d token_present=%t cache=%q", viewResponse.Code, strings.Contains(viewResponse.Body.String(), token), viewResponse.Header().Get("Cache-Control"))
	}
	reloadRequest := httptest.NewRequest(http.MethodGet, "http://dict.example/server/preferences/tokens", nil)
	reloadRequest.AddCookie(ownerCookie)
	reloadResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(reloadResponse, reloadRequest)
	if strings.Contains(reloadResponse.Body.String(), token) {
		t.Fatal("ordinary token page reload revealed the primary token")
	}
	if err := store.Read(context.Background(), func(ctx context.Context, db *sql.DB) error {
		var details string
		if err := db.QueryRowContext(ctx, `SELECT details FROM audit_log WHERE action = 'token.created' ORDER BY id DESC LIMIT 1`).Scan(&details); err != nil {
			return err
		}
		if !strings.Contains(details, `"source":"issue"`) || strings.Contains(details, token) {
			return errors.New("owner issuance audit source or credential contents are invalid")
		}
		return nil
	}); err != nil {
		t.Fatalf("owner issuance audit failed: %v", err)
	}
}

func TestOwnerTokenLinkedWebCreateUpdateRevealAndRevoke(t *testing.T) {
	app := testHandler(t)
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	key := []byte("0123456789abcdef0123456789abcdef")
	app.SetOwnerTokenStore(store, key, 25)
	app.TimeZone = time.UTC
	app.SetOwnerTokenCookieSigningKey([]byte("abcdef0123456789abcdef0123456789"))
	primary, err := store.CreateOwnerToken(context.Background(), key)
	if err != nil {
		t.Fatal(err)
	}
	ownerResponse := httptest.NewRecorder()
	app.setOwnerTokenCookie(ownerResponse, httptest.NewRequest(http.MethodGet, "http://dict.example/", nil), primary.Value)
	ownerCookie := ownerResponse.Result().Cookies()[0]
	submit := func(path string, fields url.Values) *httptest.ResponseRecorder {
		csrf := signedCSRFToken([]byte(strings.Repeat("k", 32)), []byte(strings.Repeat("n", 32)))
		fields.Set("csrf_token", csrf)
		request := httptest.NewRequest(http.MethodPost, "http://dict.example"+path, strings.NewReader(fields.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.Header.Set("Origin", "http://dict.example")
		request.Header.Set("Sec-Fetch-Site", "same-origin")
		request.AddCookie(ownerCookie)
		request.AddCookie(&http.Cookie{Name: csrfCookieName(request), Value: csrf})
		response := httptest.NewRecorder()
		app.Handler().ServeHTTP(response, request)
		return response
	}
	created := submit("/server/preferences/tokens", url.Values{"name": {"MCP client"}, "scope": {"read"}, "expires": {"never"}})
	if created.Code != http.StatusSeeOther {
		t.Fatalf("linked token create status = %d", created.Code)
	}
	tokens, err := store.ListOwnerTokens(context.Background(), primary.OwnerID)
	if err != nil {
		t.Fatal(err)
	}
	var linked database.OwnerToken
	for _, token := range tokens {
		if token.Kind == "linked" {
			linked = token
		}
	}
	if linked.ID == "" || linked.Name != "MCP client" || linked.Scope != "read" {
		t.Fatalf("linked token was not created: %#v", linked)
	}
	revealPath := "/server/preferences/tokens/" + linked.ID + "/reveal"
	revealed := submit(revealPath, url.Values{})
	var viewCookie *http.Cookie
	for _, cookie := range revealed.Result().Cookies() {
		if cookie.Name == ownerTokenViewCookieName {
			viewCookie = cookie
		}
	}
	if revealed.Code != http.StatusSeeOther || viewCookie == nil {
		t.Fatalf("linked reveal did not redirect with one-use cookie: status %d", revealed.Code)
	}
	value, err := store.RevealOwnerToken(context.Background(), primary.OwnerID, linked.ID, key)
	if err != nil {
		t.Fatal(err)
	}
	pageRequest := httptest.NewRequest(http.MethodGet, "http://dict.example/server/preferences/tokens", nil)
	pageRequest.Header.Set("Accept-Language", "ar")
	pageRequest.AddCookie(ownerCookie)
	pageRequest.AddCookie(viewCookie)
	pageResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(pageResponse, pageRequest)
	if !strings.Contains(pageResponse.Body.String(), value) {
		t.Fatal("linked reveal page did not show the selected token")
	}
	createdAt := i18n.FormatTimeInZone(time.Unix(linked.CreatedAt, 0), "ar", app.requestTimeZone(pageRequest))
	if !strings.Contains(pageResponse.Body.String(), createdAt) || strings.Contains(pageResponse.Body.String(), createdAt+" UTC") {
		t.Fatalf("linked token timestamp did not use localized request formatting: %q", createdAt)
	}
	updated := submit("/server/preferences/tokens/"+linked.ID+"/update", url.Values{"name": {"automation"}, "expires": {"30d"}})
	if updated.Code != http.StatusSeeOther {
		t.Fatalf("linked token update status = %d", updated.Code)
	}
	tokens, err = store.ListOwnerTokens(context.Background(), primary.OwnerID)
	if err != nil {
		t.Fatal(err)
	}
	for _, token := range tokens {
		if token.ID == linked.ID && token.Name == "automation" && token.ExpiresAt.Valid {
			linked = token
		}
	}
	if linked.Name != "automation" || !linked.ExpiresAt.Valid {
		t.Fatalf("linked token update was not stored: %#v", linked)
	}
	revoked := submit("/server/preferences/tokens/"+linked.ID+"/revoke", url.Values{})
	if revoked.Code != http.StatusSeeOther {
		t.Fatalf("linked token revoke status = %d", revoked.Code)
	}
	tokens, err = store.ListOwnerTokens(context.Background(), primary.OwnerID)
	if err != nil {
		t.Fatal(err)
	}
	for _, token := range tokens {
		if token.ID == linked.ID && token.Status != "revoked" {
			t.Fatalf("linked token status after revoke = %q", token.Status)
		}
	}
}

func TestOwnerTokenRestoreMergesSavedOwnerIntoPastedPrimary(t *testing.T) {
	app := testHandler(t)
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	key := []byte("0123456789abcdef0123456789abcdef")
	app.SetOwnerTokenStore(store, key, 25)
	app.SetOwnerTokenCookieMaxAge("1y")
	source, err := store.CreateOwnerToken(context.Background(), key)
	if err != nil {
		t.Fatal(err)
	}
	destination, err := store.CreateOwnerToken(context.Background(), key)
	if err != nil {
		t.Fatal(err)
	}
	ownerResponse := httptest.NewRecorder()
	app.setOwnerTokenCookie(ownerResponse, httptest.NewRequest(http.MethodGet, "http://dict.example/", nil), source.Value)
	ownerCookie := ownerResponse.Result().Cookies()[0]
	csrf := signedCSRFToken([]byte(strings.Repeat("k", 32)), []byte(strings.Repeat("n", 32)))
	form := url.Values{"csrf_token": {csrf}, "token": {destination.Value}}
	request := httptest.NewRequest(http.MethodPost, "http://dict.example/server/preferences/token/restore", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", "http://dict.example")
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.AddCookie(ownerCookie)
	request.AddCookie(&http.Cookie{Name: csrfCookieName(request), Value: csrf})
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || !strings.Contains(response.Header().Get("Location"), "merged=1") {
		t.Fatalf("restore response = %d, location %q", response.Code, response.Header().Get("Location"))
	}
	var restoredCookie *http.Cookie
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == ownerTokenCookieName {
			restoredCookie = cookie
		}
	}
	if restoredCookie == nil || restoredCookie.Value != destination.Value {
		t.Fatal("restore did not persist the destination primary token")
	}
	moved, err := store.LookupOwnerToken(context.Background(), source.Value)
	if err != nil {
		t.Fatal(err)
	}
	if moved.OwnerID != destination.OwnerID || moved.Kind != "linked" {
		t.Fatalf("previous browser token was not linked: %#v", moved)
	}
	if err := store.Read(context.Background(), func(ctx context.Context, db *sql.DB) error {
		var details string
		if err := db.QueryRowContext(ctx, `SELECT details FROM audit_log WHERE action = 'token.merged' ORDER BY id DESC LIMIT 1`).Scan(&details); err != nil {
			return err
		}
		if !strings.Contains(details, source.OwnerID) || !strings.Contains(details, destination.OwnerID) || strings.Contains(details, source.Value) {
			return errors.New("merge audit is missing owner IDs or contains a token")
		}
		return nil
	}); err != nil {
		t.Fatalf("merge audit verification failed: %v", err)
	}
}

func TestOwnerTokenPrimaryRotateRevokeAndForgetWebForms(t *testing.T) {
	app := testHandler(t)
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	key := []byte("0123456789abcdef0123456789abcdef")
	app.SetOwnerTokenStore(store, key, 25)
	app.SetOwnerTokenCookieSigningKey([]byte("abcdef0123456789abcdef0123456789"))
	app.SetOwnerTokenCookieMaxAge("1y")
	primary, err := store.CreateOwnerToken(context.Background(), key)
	if err != nil {
		t.Fatal(err)
	}
	ownerResponse := httptest.NewRecorder()
	app.setOwnerTokenCookie(ownerResponse, httptest.NewRequest(http.MethodGet, "http://dict.example/", nil), primary.Value)
	ownerCookie := ownerResponse.Result().Cookies()[0]
	post := func(path string, fields url.Values) *httptest.ResponseRecorder {
		csrf := signedCSRFToken([]byte(strings.Repeat("k", 32)), []byte(strings.Repeat("n", 32)))
		fields.Set("csrf_token", csrf)
		request := httptest.NewRequest(http.MethodPost, "http://dict.example"+path, strings.NewReader(fields.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.Header.Set("Origin", "http://dict.example")
		request.Header.Set("Sec-Fetch-Site", "same-origin")
		request.AddCookie(ownerCookie)
		request.AddCookie(&http.Cookie{Name: csrfCookieName(request), Value: csrf})
		response := httptest.NewRecorder()
		app.Handler().ServeHTTP(response, request)
		return response
	}
	rotated := post("/server/preferences/token/rotate", url.Values{})
	if rotated.Code != http.StatusSeeOther {
		t.Fatalf("primary rotate status = %d", rotated.Code)
	}
	oldToken := ownerCookie.Value
	for _, cookie := range rotated.Result().Cookies() {
		if cookie.Name == ownerTokenCookieName {
			ownerCookie = cookie
		}
	}
	if ownerCookie.Value == oldToken {
		t.Fatal("primary rotation did not replace the browser cookie")
	}
	if _, err := store.LookupOwnerToken(context.Background(), oldToken); !errors.Is(err, database.ErrInvalidOwnerToken) {
		t.Fatalf("old primary remains valid: %v", err)
	}
	current, err := store.LookupOwnerToken(context.Background(), ownerCookie.Value)
	if err != nil {
		t.Fatal(err)
	}
	revoked := post("/server/preferences/token/revoke", url.Values{"confirm": {current.Last4}})
	if revoked.Code != http.StatusSeeOther || revoked.Header().Get("Clear-Site-Data") != `"cache", "storage"` {
		t.Fatalf("primary revoke response = %d, clear-site-data %q", revoked.Code, revoked.Header().Get("Clear-Site-Data"))
	}
	if _, err := store.LookupOwnerToken(context.Background(), ownerCookie.Value); !errors.Is(err, database.ErrInvalidOwnerToken) {
		t.Fatalf("revoked primary remains valid: %v", err)
	}
	forgottenOwner, err := store.CreateOwnerToken(context.Background(), key)
	if err != nil {
		t.Fatal(err)
	}
	ownerResponse = httptest.NewRecorder()
	app.setOwnerTokenCookie(ownerResponse, httptest.NewRequest(http.MethodGet, "http://dict.example/", nil), forgottenOwner.Value)
	ownerCookie = ownerResponse.Result().Cookies()[0]
	forgotten := post("/server/preferences/token/forget", url.Values{})
	if forgotten.Code != http.StatusSeeOther || forgotten.Header().Get("Clear-Site-Data") != `"storage"` {
		t.Fatalf("forget response = %d, clear-site-data %q", forgotten.Code, forgotten.Header().Get("Clear-Site-Data"))
	}
	if _, err := store.LookupOwnerToken(context.Background(), forgottenOwner.Value); err != nil {
		t.Fatalf("forget invalidated the owner token: %v", err)
	}
}

func TestBrowserReportRateLimitIsSharedAcrossReportNames(t *testing.T) {
	server := testHandler(t)
	auditPath := filepath.Join(t.TempDir(), "audit.log")
	auditLogger, err := auditlog.Open(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	server.SetAuditLogger(auditLogger)
	server.SetCORSSettings(CORSSettings{Policy: "*", MinSamples: 3, ReportsEnabled: true, ReportsSampleRate: 1, ReportsPerMinute: 60, ReportsBurst: 1})
	handler := server.Handler()
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/reports/csp", strings.NewReader(`{}`))
	request.Header.Set("Content-Type", "application/csp-report")
	request.RemoteAddr = "198.51.100.2:5000"
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent {
		t.Fatalf("first report status = %d", response.Code)
	}
	request = httptest.NewRequest(http.MethodPost, "/api/v1/server/reports/default", strings.NewReader(`[]`))
	request.Header.Set("Content-Type", "application/reports+json")
	request.RemoteAddr = "198.51.100.2:5001"
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusTooManyRequests || response.Header().Get("Retry-After") == "" || response.Body.Len() != 0 {
		t.Fatalf("rate-limited response = %d %q %q", response.Code, response.Header().Get("Retry-After"), response.Body.String())
	}
	contents, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	var entry auditlog.Entry
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(contents))), &entry); err != nil {
		t.Fatal(err)
	}
	if entry.Event != "security.rate_limit_exceeded" || entry.Actor.IP != "198.51.100.2" ||
		entry.Details["endpoint"] != "/api/v1/server/reports/default" || entry.Details["limit"] != float64(1) {
		t.Fatalf("browser-report rate-limit audit event is incomplete: %#v", entry)
	}
}

func TestBrowserReportsWriteSanitizedSecurityAuditEvents(t *testing.T) {
	app := testHandler(t)
	auditPath := filepath.Join(t.TempDir(), "audit.log")
	logger, err := auditlog.Open(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	app.SetAuditLogger(logger)
	app.SetCORSSettings(CORSSettings{Policy: "*", ReportsEnabled: true, ReportsSampleRate: 1, ReportsPerMinute: 60, ReportsBurst: 10})
	handler := app.Handler()
	for _, test := range []struct {
		path      string
		mediaType string
		body      string
	}{
		{
			path: "/api/v1/server/reports/csp", mediaType: "application/csp-report",
			body: `{"csp-report":{"blocked-uri":"https://evil.example/path?secret=hidden","violated-directive":"script-src 'self'"}}`,
		},
		{
			path: "/api/v1/server/reports/nel", mediaType: "application/reports+json",
			body: `[{"type":"network-error","url":"https://example.test/private-path"}]`,
		},
	} {
		request := httptest.NewRequest(http.MethodPost, test.path, strings.NewReader(test.body))
		request.RemoteAddr = "198.51.100.3:5000"
		request.Header.Set("Content-Type", test.mediaType)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusNoContent {
			t.Fatalf("%s report status = %d, body %s", test.path, response.Code, response.Body.String())
		}
	}
	contents, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(contents)), "\n")
	if len(lines) != 2 {
		t.Fatalf("browser report audit line count = %d, want 2: %s", len(lines), contents)
	}
	for index, test := range []struct {
		event string
		field string
		want  any
	}{
		{"security.csp_violation", "blocked_uri", "https://evil.example"},
		{"security.browser_report", "report_count", float64(1)},
	} {
		var entry auditlog.Entry
		if err := json.Unmarshal([]byte(lines[index]), &entry); err != nil {
			t.Fatal(err)
		}
		if entry.Event != test.event || entry.Actor.IP != "198.51.100.3" || entry.Details[test.field] != test.want {
			t.Fatalf("browser report event = %#v, expected %s %s=%v", entry, test.event, test.field, test.want)
		}
	}
	if strings.Contains(string(contents), "private-path") || strings.Contains(string(contents), "secret=hidden") {
		t.Fatalf("browser report audit captured raw paths or query data: %s", contents)
	}
}

func TestPublicAPIReadRateLimitReturnsCanonicalRetryResponse(t *testing.T) {
	app := testHandler(t)
	auditPath := filepath.Join(t.TempDir(), "audit.log")
	auditLogger, err := auditlog.Open(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	app.SetAuditLogger(auditLogger)
	app.SetRateLimitSettings(RateLimitSettings{ReadRequests: 1, ReadWindow: time.Minute, WriteRequests: 1, WriteWindow: time.Minute, HealthRequests: 1, HealthWindow: time.Minute, GlobalBurst: 10}, "test-installation-secret")
	handler := app.Handler()
	request := httptest.NewRequest(http.MethodGet, "/api/v1/dictionaries", nil)
	request.RemoteAddr = "192.0.2.10:5000"
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("first read status = %d: %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/dictionaries", nil)
	request.RemoteAddr = "192.0.2.10:5001"
	request.Header.Set("User-Agent", "rate-limit-test")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusTooManyRequests || response.Header().Get("Retry-After") == "" || !strings.Contains(response.Body.String(), `"error":"RATE_LIMITED"`) {
		t.Fatalf("rate-limit response = %d, headers %v, body %s", response.Code, response.Header(), response.Body.String())
	}
	if response.Header().Get("X-Request-ID") == "" || response.Header().Get("X-Frame-Options") != "SAMEORIGIN" {
		t.Fatalf("rate-limit response missed request/security headers: %v", response.Header())
	}
	contents, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	var entry auditlog.Entry
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(contents))), &entry); err != nil {
		t.Fatal(err)
	}
	if entry.Event != "security.rate_limit_exceeded" || entry.Category != "security" || entry.Source != "api" ||
		entry.Actor.Type != "anonymous" || entry.Actor.IP != "192.0.2.10" || entry.Actor.UserAgent != "rate-limit-test" ||
		entry.Details["endpoint"] != "/api/v1/dictionaries" || entry.Details["limit"] != float64(1) {
		t.Fatalf("rate-limit audit event is incomplete: %#v", entry)
	}
}

func TestAPIResponseCacheStoresOnlyPublicVariants(t *testing.T) {
	app := testHandler(t)
	app.SetMetricsSettings(MetricsSettings{Enabled: true, AllowUnauthenticated: true})
	backend, err := cache.New(cache.Settings{Type: "memory"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := backend.Close(); err != nil {
			t.Errorf("close response cache: %v", err)
		}
	}()
	app.SetResponseCache(backend, "test:")
	handler := app.Handler()
	if app.responseCacheEligible(httptest.NewRequest(http.MethodGet, "/api/v1/server/contact", nil)) {
		t.Fatal("stateful contact descriptor was marked cacheable")
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/homepage?lang=en", nil)
	cacheKey := responseCacheKey("test:", request, app.responseCacheGeneration.Load())
	if err := backend.Set(context.Background(), cacheKey, "invalid cached response", time.Minute); err != nil {
		t.Fatal(err)
	}
	first := httptest.NewRecorder()
	handler.ServeHTTP(first, request)
	if first.Code != http.StatusOK || first.Header().Get("Cache-Control") != "public, max-age=30" {
		t.Fatalf("first public API response = %d, headers %v", first.Code, first.Header())
	}
	if _, err := backend.Get(context.Background(), cacheKey); err != nil {
		t.Fatal("eligible API response was not stored")
	}
	secondRequest := httptest.NewRequest(http.MethodGet, "/api/v1/homepage?lang=en", nil)
	second := httptest.NewRecorder()
	handler.ServeHTTP(second, secondRequest)
	if second.Code != first.Code || second.Body.String() != first.Body.String() || first.Header().Get("X-Request-ID") == second.Header().Get("X-Request-ID") {
		t.Fatal("cache hit changed the representation or reused the prior request ID")
	}
	_, metricsService := app.metricsSnapshot()
	if metricsService == nil {
		t.Fatal("metrics service was not initialized")
	}
	metricsResponse := httptest.NewRecorder()
	metricsService.Handler().ServeHTTP(metricsResponse, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	for _, want := range []string{
		`dict_cache_hits_total{cache="items"} 1`,
		`dict_cache_misses_total{cache="items"} 1`,
		`dict_cache_evictions_total{cache="items"} 1`,
		`dict_cache_size{cache="items"} 1`,
	} {
		if !strings.Contains(metricsResponse.Body.String(), want) {
			t.Errorf("integrated cache metrics omitted %q", want)
		}
	}
	if !strings.Contains(metricsResponse.Body.String(), `dict_cache_bytes{cache="items"} `) {
		t.Error("integrated cache metrics omitted payload byte count")
	}
	head := httptest.NewRecorder()
	handler.ServeHTTP(head, httptest.NewRequest(http.MethodHead, "/api/v1/homepage?lang=en", nil))
	if head.Code != first.Code || head.Body.Len() != 0 || head.Header().Get("Content-Length") != strconv.Itoa(first.Body.Len()) {
		t.Fatalf("cached HEAD response = %d, body length %d, headers %v", head.Code, head.Body.Len(), head.Header())
	}
	languageRequest := httptest.NewRequest(http.MethodGet, "/api/v1/homepage?lang=fr", nil)
	if responseCacheKey("test:", languageRequest, app.responseCacheGeneration.Load()) == cacheKey {
		t.Fatal("cache key did not vary by language")
	}
	orderedQuery := httptest.NewRequest(http.MethodGet, "/api/v1/homepage?a=1&b=2", nil)
	swappedQuery := httptest.NewRequest(http.MethodGet, "/api/v1/homepage?b=2&a=1", nil)
	if responseCacheKey("test:", orderedQuery, app.responseCacheGeneration.Load()) != responseCacheKey("test:", swappedQuery, app.responseCacheGeneration.Load()) {
		t.Fatal("cache key changed when query parameter order changed")
	}
	firstRepeatedValue := httptest.NewRequest(http.MethodGet, "/api/v1/homepage?q=a&q=b", nil)
	secondRepeatedValue := httptest.NewRequest(http.MethodGet, "/api/v1/homepage?q=b&q=a", nil)
	if responseCacheKey("test:", firstRepeatedValue, app.responseCacheGeneration.Load()) == responseCacheKey("test:", secondRepeatedValue, app.responseCacheGeneration.Load()) {
		t.Fatal("cache key collapsed repeated query values with different order")
	}
	textRequest := httptest.NewRequest(http.MethodGet, "/api/v1/homepage?lang=en", nil)
	textRequest.Header.Set("Accept", "text/plain")
	if responseCacheKey("test:", textRequest, app.responseCacheGeneration.Load()) == cacheKey {
		t.Fatal("cache key did not vary by negotiated response format")
	}
	privateRequest := httptest.NewRequest(http.MethodGet, "/api/v1/homepage?lang=en&private=1", nil)
	privateRequest.Header.Set("Authorization", "Bearer test")
	private := httptest.NewRecorder()
	handler.ServeHTTP(private, privateRequest)
	if private.Header().Get("Cache-Control") != "" {
		t.Fatal("authenticated request received a cacheable response")
	}
	if _, err := backend.Get(context.Background(), responseCacheKey("test:", privateRequest, app.responseCacheGeneration.Load())); err == nil {
		t.Fatal("authenticated response was stored")
	}
	ownerRequest := httptest.NewRequest(http.MethodGet, "/api/v1/homepage?lang=en&owner=1", nil)
	ownerRequest.AddCookie(&http.Cookie{Name: "dict_owner_token_example", Value: "sensitive"})
	owner := httptest.NewRecorder()
	handler.ServeHTTP(owner, ownerRequest)
	if owner.Header().Get("Cache-Control") != "" {
		t.Fatal("owner-cookie request received a cacheable response")
	}
	if _, err := backend.Get(context.Background(), responseCacheKey("test:", ownerRequest, app.responseCacheGeneration.Load())); err == nil {
		t.Fatal("owner-cookie response was stored")
	}
	healthRequest := httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz", nil)
	health := httptest.NewRecorder()
	handler.ServeHTTP(health, healthRequest)
	if health.Header().Get("Cache-Control") != "private, no-store" {
		t.Fatal("health response lost its private cache policy")
	}
	if _, err := backend.Get(context.Background(), responseCacheKey("test:", healthRequest, app.responseCacheGeneration.Load())); err == nil {
		t.Fatal("health response was stored")
	}
	beforeReload := responseCacheKey("test:", request, app.responseCacheGeneration.Load())
	app.SetPageSettings(PageSettings{OperatorContent: map[string]OperatorContent{"privacy": {Format: "txt", Body: "updated"}}})
	if responseCacheKey("test:", request, app.responseCacheGeneration.Load()) == beforeReload {
		t.Fatal("configuration reload did not invalidate cached API responses")
	}
}

type cacheStatsTestBackend struct {
	cache.Backend
	statistics cache.Statistics
}

func (backend *cacheStatsTestBackend) Statistics(context.Context, string) (cache.Statistics, error) {
	return backend.statistics, nil
}

func (*cacheStatsTestBackend) StatisticsRefreshInterval() time.Duration { return time.Minute }

func TestRedisCacheEvictionCounterUsesObservedDelta(t *testing.T) {
	base, err := cache.New(cache.Settings{Type: "memory"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = base.Close() }()
	backend := &cacheStatsTestBackend{Backend: base, statistics: cache.Statistics{Items: 1, Bytes: 32, Evictions: 12, EvictionsKnown: true}}
	app := &Server{}
	app.SetMetricsSettings(MetricsSettings{Enabled: true, RootEnabled: true, AllowUnauthenticated: true})
	app.recordCacheStats(backend, "test:")
	backend.statistics.Evictions = 15
	app.cacheStatsRefresh.Store(time.Now().Add(-2 * time.Minute).UnixNano())
	app.recordCacheStats(backend, "test:")
	backend.statistics.Evictions = 2
	app.cacheStatsRefresh.Store(time.Now().Add(-2 * time.Minute).UnixNano())
	app.recordCacheStats(backend, "test:")
	backend.statistics.Evictions = 4
	app.cacheStatsRefresh.Store(time.Now().Add(-2 * time.Minute).UnixNano())
	app.recordCacheStats(backend, "test:")
	_, service := app.metricsSnapshot()
	response := httptest.NewRecorder()
	service.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if !strings.Contains(response.Body.String(), `dict_cache_evictions_total{cache="redis"} 5`) {
		t.Fatalf("Redis eviction delta was not recorded correctly: %s", response.Body.String())
	}
}

func TestPublicAPIResponseKeepsThirtySecondPolicyWithoutServerCache(t *testing.T) {
	app := testHandler(t)
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/homepage", nil))
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "public, max-age=30" {
		t.Fatalf("public API cache policy = %d %q", response.Code, response.Header().Get("Cache-Control"))
	}
}

func TestWeightedRateWindowDecaysPreviousWindow(t *testing.T) {
	limiter := &rateLimiter{counters: make(map[string]rateWindow)}
	start := time.Unix(120, 0)
	for _, offset := range []time.Duration{0, time.Second} {
		allowed, _ := limiter.allow("192.0.2.1", "read", 2, time.Minute, 20, start.Add(offset))
		if !allowed {
			t.Fatal("request within configured limit was rejected")
		}
	}
	if allowed, _ := limiter.allow("192.0.2.1", "read", 2, time.Minute, 20, start.Add(2*time.Second)); allowed {
		t.Fatal("request over configured limit was allowed")
	}
	if allowed, _ := limiter.allow("192.0.2.1", "read", 2, time.Minute, 20, start.Add(90*time.Second)); !allowed {
		t.Fatal("request was rejected after previous-window weight decayed")
	}
}

type testRateLimitCache struct {
	allow  bool
	err    error
	counts map[string]int
}

func (backend *testRateLimitCache) AllowRateLimit(context.Context, string, string, time.Duration, int, int, time.Time) (bool, int, error) {
	return backend.allow, 0, backend.err
}

func (backend *testRateLimitCache) RateLimitAtLimit(_ context.Context, key string, _ time.Duration, limit int, _ time.Time) (bool, error) {
	return backend.counts[key] >= limit, backend.err
}

func (backend *testRateLimitCache) RecordRateLimit(_ context.Context, key string, _ time.Duration, limit int, _ time.Time) (bool, error) {
	if backend.err != nil {
		return false, backend.err
	}
	if backend.counts[key] >= limit {
		return false, nil
	}
	backend.counts[key]++
	return true, nil
}

func TestExternalRateLimitFailureFallsBackToMirroredLocalCounters(t *testing.T) {
	limiter := &rateLimiter{counters: make(map[string]rateWindow)}
	backend := &testRateLimitCache{allow: true, counts: make(map[string]int)}
	limiter.cache = backend
	limiter.key = sha256.Sum256([]byte("test secret"))
	now := time.Unix(120, 0)
	if allowed, _ := limiter.allow("client", "read", 2, time.Minute, 20, now); !allowed {
		t.Fatal("external cache rejected an allowed request")
	}
	backend.err = errors.New("cache unavailable")
	if allowed, _ := limiter.allow("client", "read", 2, time.Minute, 20, now.Add(time.Second)); !allowed {
		t.Fatal("local fallback rejected a request within the limit")
	}
	if !limiter.cacheFallback.Load() {
		t.Fatal("cache outage did not activate the local fallback")
	}
	if allowed, _ := limiter.allow("client", "read", 2, time.Minute, 20, now.Add(2*time.Second)); allowed {
		t.Fatal("local fallback did not include requests mirrored from the cache")
	}
}

func TestFailedAuthenticationCountersAreSharedThroughRateLimitCache(t *testing.T) {
	backend := &testRateLimitCache{counts: make(map[string]int)}
	first := &rateLimiter{counters: make(map[string]rateWindow), cache: backend}
	second := &rateLimiter{counters: make(map[string]rateWindow), cache: backend}
	secret := sha256.Sum256([]byte("shared-auth-secret"))
	first.key, second.key = secret, secret
	now := time.Unix(240, 0)
	if first.atLimit("192.0.2.99", "auth_failures", 1, time.Minute, now) {
		t.Fatal("first limiter reported a fresh identity at its limit")
	}
	if !first.record("192.0.2.99", "auth_failures", time.Minute, 1, now) {
		t.Fatal("first limiter did not record the failed authentication")
	}
	if !second.atLimit("192.0.2.99", "auth_failures", 1, time.Minute, now) {
		t.Fatal("second limiter did not see the shared failed-authentication counter")
	}
}

func TestRateLimitCountersSurviveStoreRestart(t *testing.T) {
	path := t.TempDir() + "/server.db"
	store, err := database.OpenSQLite(path, 2)
	if err != nil {
		t.Fatal(err)
	}
	settings := RateLimitSettings{ReadRequests: 1, ReadWindow: time.Minute, WriteRequests: 10, WriteWindow: time.Minute, HealthRequests: 10, HealthWindow: time.Minute, GlobalBurst: 20}
	first := &Server{}
	first.SetRateLimitSettings(settings, "persistent-installation-secret")
	if err := first.SetRateLimitStore(store); err != nil {
		t.Fatal(err)
	}
	currentHour := nowHour(time.Now())
	first.statsMu.Lock()
	first.requestsTotal = 5
	first.requestBuckets[currentHour%24] = requestBucket{hour: currentHour, count: 3}
	first.statsMu.Unlock()
	now := time.Now()
	if allowed, _ := first.rateLimiter.allow("192.0.2.88", "read", 1, time.Minute, 20, now); !allowed {
		t.Fatal("initial request was rejected")
	}
	if err := first.FlushRateLimits(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = database.OpenSQLite(path, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	}()
	second := &Server{}
	second.SetRateLimitSettings(settings, "persistent-installation-secret")
	if err := second.SetRateLimitStore(store); err != nil {
		t.Fatal(err)
	}
	if !second.rateLimiter.atLimit("192.0.2.88", "read", 1, time.Minute, now) {
		t.Fatal("persisted request counter did not restore after reopening SQLite")
	}
	stats := second.healthStatsSnapshot(time.Now())
	if stats.RequestsTotal != 5 || stats.Requests24h != 3 {
		t.Fatalf("persisted health request stats = %+v, want total 5 and 24h 3", stats)
	}
}

func nowHour(now time.Time) int64 {
	return now.UTC().Unix() / 3600
}

func TestMCPAuthenticationFailuresLockOutTheSourceIP(t *testing.T) {
	app := testHandler(t)
	app.SetOperatorToken("adm_0123456789abcdefghijklmnopqrstuv", true)
	app.SetRateLimitSettings(RateLimitSettings{ReadRequests: 120, ReadWindow: time.Minute, WriteRequests: 120, WriteWindow: time.Minute, HealthRequests: 120, HealthWindow: time.Minute, GlobalBurst: 240, AuthFailureRequests: 1, AuthFailureWindow: time.Minute, AuthPrefixRequests: 20, AuthGlobalRequests: 1000}, "test-installation-secret")
	handler := app.Handler()
	request := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{}`))
	request.RemoteAddr = "198.51.100.4:4400"
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("first missing-token response = %d, want unauthorized", response.Code)
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/dictionaries", nil)
	request.RemoteAddr = "198.51.100.4:4401"
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusTooManyRequests || response.Header().Get("Retry-After") == "" {
		t.Fatalf("locked IP response = %d, headers %v", response.Code, response.Header())
	}
}

func TestMCPTokenPrefixBudgetLimitsRepeatedFailedComparisons(t *testing.T) {
	app := testHandler(t)
	app.SetOperatorToken("adm_0123456789abcdefghijklmnopqrstuv", true)
	app.SetRateLimitSettings(RateLimitSettings{ReadRequests: 120, ReadWindow: time.Minute, WriteRequests: 120, WriteWindow: time.Minute, HealthRequests: 120, HealthWindow: time.Minute, GlobalBurst: 240, AuthFailureRequests: 10, AuthFailureWindow: time.Minute, AuthPrefixRequests: 1, AuthGlobalRequests: 1000}, "test-installation-secret")
	handler := app.Handler()
	for attempt := 0; attempt < 2; attempt++ {
		request := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{}`))
		request.RemoteAddr = "198.51.100.5:4400"
		request.Header.Set("Authorization", "Bearer adm_0123-invalid")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		want := http.StatusUnauthorized
		if attempt == 1 {
			want = http.StatusTooManyRequests
		}
		if response.Code != want {
			t.Fatalf("prefix attempt %d status = %d, want %d: %s", attempt+1, response.Code, want, response.Body.String())
		}
	}
}

func TestMCPTokenPrefixBudgetCoversExistingOwnerTokenPrefixes(t *testing.T) {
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
	issued, err := store.CreateOwnerToken(context.Background(), key)
	if err != nil {
		t.Fatal(err)
	}
	app.SetOwnerTokenStore(store, key, 25)
	app.SetRateLimitSettings(RateLimitSettings{
		ReadRequests: 120, ReadWindow: time.Minute, WriteRequests: 120, WriteWindow: time.Minute,
		HealthRequests: 120, HealthWindow: time.Minute, GlobalBurst: 240, AuthFailureRequests: 10,
		AuthFailureWindow: time.Minute, AuthPrefixRequests: 1, AuthGlobalRequests: 1000,
	}, "test-installation-secret")
	handler := app.Handler()
	for attempt := 0; attempt < 2; attempt++ {
		request := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{}`))
		request.RemoteAddr = []string{"198.51.100.5:4400", "198.51.100.6:4400"}[attempt]
		request.Header.Set("Authorization", "Bearer "+issued.Prefix+"fabricated")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		want := http.StatusUnauthorized
		if attempt == 1 {
			want = http.StatusTooManyRequests
		}
		if response.Code != want {
			t.Fatalf("owner-prefix attempt %d status = %d, want %d: %s", attempt+1, response.Code, want, response.Body.String())
		}
	}
}

func TestPageUsesNegotiatedLocaleAndDirection(t *testing.T) {
	server := testHandler(t)
	request := httptest.NewRequest("GET", "/?lang=ar", nil)
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != 200 {
		t.Fatalf("status = %d", response.Code)
	}
	if !strings.Contains(response.Body.String(), `lang="ar" dir="rtl"`) {
		t.Fatal("Arabic response is missing RTL metadata")
	}
	if !strings.Contains(response.Body.String(), "قاموس دون اتصال") {
		t.Fatal("Arabic translation was not rendered")
	}
}

func TestPublicNavigationMarksOnlyTheCurrentSection(t *testing.T) {
	handler := testHandler(t).Handler()
	for _, test := range []struct {
		path string
		href string
	}{
		{path: "/", href: `href="/?lang=en"`},
		{path: "/search", href: `href="/search?lang=en"`},
		{path: "/dictionaries", href: `href="/dictionaries?lang=en"`},
	} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, test.path, nil))
		if response.Code != http.StatusOK {
			t.Fatalf("%s status = %d, want %d", test.path, response.Code, http.StatusOK)
		}
		if count := strings.Count(response.Body.String(), test.href+` aria-current="page"`); count != 2 {
			t.Errorf("%s has %d current navigation copies, want the header and drawer links", test.path, count)
		}
		if count := strings.Count(response.Body.String(), `aria-current="page"`); count != 2 {
			t.Errorf("%s has %d current navigation markers, want one per responsive navigation copy", test.path, count)
		}
	}
}

func TestPublicAndHealthPagesRenderNavigationDrawerStructure(t *testing.T) {
	app := testHandler(t)
	for _, test := range []struct {
		name string
		path string
	}{
		{name: "public", path: "/"},
		{name: "health", path: "/server/healthz"},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, test.path, nil)
			if test.name == "health" {
				request.Header.Set("Accept", "text/html")
			}
			response := httptest.NewRecorder()
			app.Handler().ServeHTTP(response, request)
			if response.Code != http.StatusOK {
				t.Fatalf("status = %d, want %d", response.Code, http.StatusOK)
			}
			body := response.Body.String()
			for _, marker := range []string{
				`<input type="checkbox" id="nav-toggle" class="nav-checkbox" aria-label=`,
				`<label for="nav-toggle" class="nav-toggle">☰</label>`,
				`<div class="nav-panel" id="nav-panel">`,
				`<label for="nav-toggle" class="nav-close" tabindex="0">✕</label>`,
				`<label for="nav-toggle" class="nav-overlay"></label>`,
			} {
				if !strings.Contains(body, marker) {
					t.Errorf("response is missing drawer markup %q", marker)
				}
			}
			for _, marker := range []string{
				`class="nav-link" href="/?lang=en"`,
				`class="nav-link" href="/search?lang=en"`,
				`class="nav-link" href="/dictionaries?lang=en"`,
			} {
				if count := strings.Count(body, marker); count != 2 {
					t.Errorf("navigation link %q rendered %d times, want desktop and drawer copies", marker, count)
				}
			}
			positions := []int{
				strings.Index(body, `href="#main-content"`),
				strings.Index(body, `href="#navigation"`),
				strings.Index(body, `class="nav-checkbox"`),
				strings.Index(body, `class="site-header"`),
				strings.Index(body, `class="site-main`),
				strings.Index(body, `class="site-footer"`),
				strings.Index(body, `class="nav-panel"`),
				strings.Index(body, `class="nav-overlay"`),
			}
			for i := 1; i < len(positions); i++ {
				if positions[i-1] < 0 || positions[i] <= positions[i-1] {
					t.Errorf("body chrome is out of order at position %d: %v", i, positions)
					break
				}
			}
		})
	}
}

func TestRequestIDMiddlewareUsesValidIDsOrGeneratesUUIDv4(t *testing.T) {
	handler := testHandler(t).Handler()
	for _, test := range []struct {
		name       string
		headers    map[string]string
		want       string
		mustChange bool
	}{
		{name: "request ID takes precedence", headers: map[string]string{"X-Request-ID": "550e8400-e29b-41d4-a716-446655440000", "X-Correlation-ID": "650e8400-e29b-41d4-a716-446655440000"}, want: "550e8400-e29b-41d4-a716-446655440000"},
		{name: "correlation ID fallback", headers: map[string]string{"X-Correlation-ID": "650e8400-e29b-41d4-a716-446655440000"}, want: "650e8400-e29b-41d4-a716-446655440000"},
		{name: "trace ID fallback", headers: map[string]string{"X-Trace-ID": "750e8400-e29b-41d4-a716-446655440000"}, want: "750e8400-e29b-41d4-a716-446655440000"},
		{name: "invalid first ID is replaced", headers: map[string]string{"X-Request-ID": "invalid", "X-Correlation-ID": "650e8400-e29b-41d4-a716-446655440000"}, mustChange: true},
		{name: "missing ID is generated", mustChange: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
			for name, value := range test.headers {
				request.Header.Set(name, value)
			}
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			got := response.Header().Get("X-Request-ID")
			if test.mustChange {
				if !validRequestID(got) || got == test.headers["X-Request-ID"] {
					t.Fatalf("generated X-Request-ID = %q", got)
				}
			} else if got != test.want {
				t.Fatalf("X-Request-ID = %q, want %q", got, test.want)
			}
		})
	}
}

func TestHeadUsesGetStatusHeadersAndNoBody(t *testing.T) {
	handler := testHandler(t).Handler()
	for _, path := range []string{"/server/healthz", "/api/v1/dictionaries", "/api/v1/definitions"} {
		getRequest := httptest.NewRequest(http.MethodGet, path, nil)
		getRequest.Header.Set("X-Request-ID", "550e8400-e29b-41d4-a716-446655440000")
		getResponse := httptest.NewRecorder()
		handler.ServeHTTP(getResponse, getRequest)

		headRequest := httptest.NewRequest(http.MethodHead, path, nil)
		headRequest.Header.Set("X-Request-ID", "550e8400-e29b-41d4-a716-446655440000")
		headResponse := httptest.NewRecorder()
		handler.ServeHTTP(headResponse, headRequest)

		if headResponse.Code != getResponse.Code {
			t.Errorf("HEAD %s status = %d, GET status = %d", path, headResponse.Code, getResponse.Code)
		}
		for _, header := range []string{"Content-Type", "Content-Length", "X-Request-ID", "X-Content-Type-Options", "X-Frame-Options"} {
			if got, want := headResponse.Header().Get(header), getResponse.Header().Get(header); got != want {
				if header == "Content-Length" && want == "" && got == strconv.Itoa(getResponse.Body.Len()) {
					continue
				}
				t.Errorf("HEAD %s %s = %q, GET = %q", path, header, got, want)
			}
		}
		for header, want := range map[string]string{
			"X-Frame-Options": "SAMEORIGIN", "X-XSS-Protection": "1; mode=block",
			"X-Permitted-Cross-Domain-Policies": "none", "Origin-Agent-Cluster": "?1",
			"Cross-Origin-Opener-Policy": "unsafe-none", "Cross-Origin-Embedder-Policy": "unsafe-none",
			"Cross-Origin-Resource-Policy": "cross-origin",
		} {
			if got := getResponse.Header().Get(header); got != want {
				t.Errorf("GET %s %s = %q, want %q", path, header, got, want)
			}
		}
		if headResponse.Body.Len() != 0 {
			t.Errorf("HEAD %s returned %d body bytes", path, headResponse.Body.Len())
		}
		if headResponse.Header().Get("Set-Cookie") != "" {
			t.Errorf("HEAD %s set a cookie", path)
		}
	}
}

func TestAPIErrorCodeUsesCanonicalStatusTaxonomy(t *testing.T) {
	for _, test := range []struct {
		status int
		key    string
		want   string
	}{
		{http.StatusBadRequest, "", "BAD_REQUEST"},
		{http.StatusBadRequest, "error.term_required", "BAD_REQUEST"},
		{http.StatusUnprocessableEntity, "error.term_required", "VALIDATION_FAILED"},
		{http.StatusUnauthorized, "", "UNAUTHORIZED"},
		{http.StatusForbidden, "", "FORBIDDEN"},
		{http.StatusNotFound, "", "NOT_FOUND"},
		{http.StatusMethodNotAllowed, "", "METHOD_NOT_ALLOWED"},
		{http.StatusNotAcceptable, "", "NOT_ACCEPTABLE"},
		{http.StatusRequestTimeout, "", "REQUEST_TIMEOUT"},
		{http.StatusConflict, "", "CONFLICT"},
		{http.StatusRequestEntityTooLarge, "", "CONTENT_TOO_LARGE"},
		{http.StatusUnsupportedMediaType, "", "UNSUPPORTED_MEDIA_TYPE"},
		{http.StatusTooManyRequests, "", "RATE_LIMITED"},
		{http.StatusServiceUnavailable, "", "MAINTENANCE"},
		{http.StatusInternalServerError, "", "SERVER_ERROR"},
	} {
		if got := apiErrorCode(test.status, test.key); got != test.want {
			t.Errorf("apiErrorCode(%d, %q) = %q, want %q", test.status, test.key, got, test.want)
		}
	}
}

func TestPathSecurityMiddlewareNormalizesAndRejectsTraversal(t *testing.T) {
	calledPath := ""
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calledPath = r.URL.Path
		w.WriteHeader(http.StatusNoContent)
	})
	handler := pathSecurity(next)
	request := httptest.NewRequest(http.MethodGet, "//api///v1//items/", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent || calledPath != "/api/v1/items/" {
		t.Fatalf("normalized request status/path = %d/%q", response.Code, calledPath)
	}

	for _, target := range []string{"/static/../secret", "/static/%2e%2e/secret", "/static/%00/secret"} {
		request := httptest.NewRequest(http.MethodGet, target, nil)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusBadRequest {
			t.Errorf("path %q status = %d, want 400", target, response.Code)
		}
	}
}

func TestSharedFooterAndConsentBannerRespectMobileTouchAndSafeAreas(t *testing.T) {
	response := httptest.NewRecorder()
	testHandler(t).Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/server/privacy", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("privacy page status = %d", response.Code)
	}
	body := response.Body.String()
	for _, link := range []string{`href="/server/about"`, `href="/server/privacy"`, `href="/server/terms"`, `href="/server/help"`, `href="https://github.com/apimgr/dict/tree/main/docs"`, `href="/server/preferences"`} {
		if !strings.Contains(body, `class="footer-links">`) || !strings.Contains(body, link) {
			t.Errorf("shared footer is missing expected link %q", link)
		}
	}
	if !strings.Contains(body, `href="https://github.com/apimgr/dict/tree/main/docs">`+i18n.Text("en", "nav.docs")+`</a>`) {
		t.Error("shared footer documentation link is missing its localized label")
	}

	css, err := readProjectStylesheetsForTest(t)
	if err != nil {
		t.Fatal(err)
	}
	stylesheet := string(css)
	for _, rule := range []string{
		`.site-footer a { display: inline-flex; min-width: var(--size-md); min-block-size: var(--size-md);`,
		`padding-inline-start: env(safe-area-inset-left); padding-inline-end: env(safe-area-inset-right);`,
	} {
		if !strings.Contains(stylesheet, rule) {
			t.Errorf("mobile accessibility stylesheet is missing %q", rule)
		}
	}
	if !strings.Contains(stylesheet, "/* md */\n@media (min-width: 768px)") || !strings.Contains(stylesheet, "/* lg */\n@media (min-width: 1024px)") {
		t.Error("viewport queries must have their named breakpoint markers")
	}
}

func TestHomepageAPIAndHTMLShareLocalizedContent(t *testing.T) {
	handler := testHandler(t).Handler()
	request := httptest.NewRequest("GET", "/api/v1/homepage?lang=fr", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != 200 {
		t.Fatalf("homepage API status = %d", response.Code)
	}
	var result struct {
		OK   bool `json:"ok"`
		Data struct {
			Title         string          `json:"title"`
			Description   string          `json:"description"`
			Badge         json.RawMessage `json:"badge"`
			LeadComponent json.RawMessage `json:"lead_component"`
			Actions       []struct {
				ID      string `json:"id"`
				Label   string `json:"label"`
				URL     string `json:"url"`
				Primary bool   `json:"primary"`
			} `json:"actions"`
			Stats    []json.RawMessage `json:"stats"`
			Sections []json.RawMessage `json:"sections"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if !result.OK || result.Data.Title == "" || result.Data.Description == "" || result.Data.Badge == nil || string(result.Data.Badge) != "null" || result.Data.LeadComponent == nil || string(result.Data.LeadComponent) != "null" || result.Data.Stats == nil || result.Data.Sections == nil || len(result.Data.Actions) != 1 {
		t.Fatalf("homepage response is incomplete: %s", response.Body.String())
	}
	action := result.Data.Actions[0]
	if action.ID != "search" || action.URL != "/search?lang=fr" || action.Label != "Rechercher dans les dictionnaires" || !action.Primary {
		t.Fatalf("homepage action is incorrect: %#v", action)
	}
	request = httptest.NewRequest("GET", "/?lang=fr", nil)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	for _, markup := range []string{`class="site-main page-home"`, `class="page-header page-header--hero text-center stack"`, `class="page-title page-header--hero-title">` + result.Data.Title, `class="page-lead">` + result.Data.Description, `class="search-form search-form--lead" role="search" method="get" action="/search"`, `class="input input-lg search-form-input" id="homepage-search-q"`, `name="q" type="search"`, `class="btn btn-primary btn-lg" id="homepage-action-search" href="/search?lang=fr">` + action.Label + `</a>`} {
		if !strings.Contains(response.Body.String(), markup) {
			t.Errorf("localized homepage is missing %q", markup)
		}
	}
	if strings.Contains(response.Body.String(), `class="result-list"`) {
		t.Fatal("homepage unexpectedly rendered the dictionary result list")
	}
}

func TestHomepageLocaleKeysExistInEveryShippedLanguage(t *testing.T) {
	for _, language := range i18n.Supported() {
		request := httptest.NewRequest("GET", "/?lang="+language.Language, nil)
		messages := i18n.Resolve(request).Messages
		for _, key := range []string{"homepage.title", "homepage.description", "homepage.actions.search.label", "search.reset", "access.skip_main", "access.skip_navigation", "offline.title", "offline.heading", "offline.message", "offline.unavailable_title", "offline.unavailable_heading", "offline.unavailable_message", "offline.back", "offline.retry", "update.available", "update.now", "update.later"} {
			if messages[key] == "" {
				t.Errorf("homepage or offline translation %q is missing for %s", key, language.Language)
			}
		}
		if len(i18n.PluralForms(language.Language, "plurals.search.results_count")) == 0 {
			t.Errorf("search result plural is missing for %s", language.Language)
		}
		if messages["homepage.title"] != messages["home.title"] || messages["homepage.description"] != messages["home.tagline"] {
			t.Errorf("homepage translation changed existing localized meaning for %s", language.Language)
		}
	}
}

func TestHomepageGraphQLMatchesLocalizedRESTContent(t *testing.T) {
	handler := testHandler(t).Handler()
	request := httptest.NewRequest(http.MethodGet, "/api/v1/homepage?lang=fr", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	var rest struct {
		Data homepageData `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &rest); err != nil {
		t.Fatal(err)
	}
	request = httptest.NewRequest(http.MethodPost, "/api/v1/server/graphql", strings.NewReader(`{"query":"{ homepage(lang: \"fr\") { title description badge { label status } leadComponent actions { id label url primary } stats { id label value } sections { id title description items { id label url description } } } }"}`))
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	var graph struct {
		Data struct {
			Homepage map[string]json.RawMessage `json:"homepage"`
		} `json:"data"`
		Errors []json.RawMessage `json:"errors"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &graph); err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "private, no-store" || len(graph.Errors) != 0 || string(graph.Data.Homepage["title"]) != `"`+rest.Data.Title+`"` {
		t.Fatalf("homepage GraphQL response = %d %s", response.Code, response.Body.String())
	}
	if string(graph.Data.Homepage["description"]) != `"`+rest.Data.Description+`"` {
		t.Fatalf("homepage GraphQL description does not match REST: %s", response.Body.String())
	}
}

func TestSecurityGraphQLReadsMatchRequestScopedPublicAPI(t *testing.T) {
	app := testHandler(t)
	app.PublicDomains = []string{"dict.example.test"}
	app.SetCORSSettings(CORSSettings{PublicDomains: []string{"dict.example.test"}, ListenPort: 80})
	app.SetPageSettings(PageSettings{SecurityPolicy: "## Scope\n\nThe {fqdn} service."})
	request := httptest.NewRequest(http.MethodPost, "http://dict.example.test/api/v1/server/graphql", strings.NewReader(`{"query":"{ securityOverview { expires policyUrl thanksUrl pgp { available } } securityPolicy { policy } }"}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "private, no-store" || strings.Contains(response.Body.String(), `"errors"`) {
		t.Fatalf("security GraphQL response = %d %#v %s", response.Code, response.Header(), response.Body.String())
	}
	for _, expected := range []string{`"securityOverview"`, `"securityPolicy"`, `"policyUrl":"http://dict.example.test/server/security/policy"`, `"policy":"## Scope\n\nThe dict.example.test service."`} {
		if !strings.Contains(response.Body.String(), expected) {
			t.Errorf("security GraphQL response is missing %q: %s", expected, response.Body.String())
		}
	}
}

func TestGraphQLErrorsIncludeCanonicalCodeAndStatus(t *testing.T) {
	handler := testHandler(t).Handler()
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/graphql", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnprocessableEntity || response.Header().Get("Content-Type") != "application/graphql-response+json; charset=utf-8" || !strings.Contains(response.Body.String(), `"code":"VALIDATION_FAILED","status":422`) {
		t.Fatalf("missing-query GraphQL response = %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodPost, "/api/v1/server/graphql", strings.NewReader(`{"query":"{ definitions(term: \"to\", database: \"missing\") { headword } }"}`))
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"code":"NOT_FOUND","status":404`) {
		t.Fatalf("GraphQL resolver error response = %d %s", response.Code, response.Body.String())
	}
}

func TestGraphQLTransportErrorsUseRequestedLocale(t *testing.T) {
	handler := testHandler(t).Handler()
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/graphql?lang=fr", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnprocessableEntity || !strings.Contains(response.Body.String(), "La requête est invalide.") {
		t.Fatalf("localized GraphQL response = %d %s", response.Code, response.Body.String())
	}
}

func TestGraphQLOpenAPIDocumentsWireContracts(t *testing.T) {
	document := testHandler(t).openapiDocument()
	paths := document["paths"].(map[string]interface{})
	schemas := document["components"].(map[string]interface{})["schemas"].(map[string]interface{})
	for _, path := range []string{"/api/graphql", "/api/v1/server/graphql"} {
		operations := paths[path].(map[string]interface{})
		for _, method := range []string{"get", "post"} {
			operation := operations[method].(map[string]interface{})
			responses := operation["responses"].(map[string]interface{})
			statuses := []string{"200", "400", "413"}
			if method == "get" {
				statuses = append(statuses, "422")
			} else {
				statuses = append(statuses, "415")
			}
			for _, status := range statuses {
				response, ok := responses[status].(map[string]interface{})
				if !ok {
					t.Errorf("%s %s is missing response %s", method, path, status)
					continue
				}
				content := response["content"].(map[string]interface{})
				media := content["application/graphql-response+json"].(map[string]interface{})
				if media["schema"].(map[string]interface{})["$ref"] != "#/components/schemas/GraphQLResponse" {
					t.Errorf("%s %s response %s does not use GraphQLResponse", method, path, status)
				}
			}
			for _, status := range []string{"401", "429"} {
				response := responses[status].(map[string]interface{})
				content := response["content"].(map[string]interface{})
				media := content["application/json"].(map[string]interface{})
				if media["schema"].(map[string]interface{})["$ref"] != "#/components/schemas/Error" {
					t.Errorf("%s %s response %s does not use canonical Error", method, path, status)
				}
			}
			if method == "get" {
				parameters := operation["parameters"].([]map[string]interface{})
				query := parameters[0]
				if query["name"] != "query" || query["required"] != true || query["schema"].(map[string]interface{})["maxLength"] != 65536 {
					t.Errorf("GET %s query parameter does not match the runtime contract: %#v", path, query)
				}
			} else {
				body := operation["requestBody"].(map[string]interface{})
				media := body["content"].(map[string]interface{})["application/json"].(map[string]interface{})
				requestSchema := media["schema"].(map[string]interface{})
				if requestSchema["properties"].(map[string]interface{})["query"].(map[string]interface{})["maxLength"] != 65536 {
					t.Errorf("POST %s request schema does not match the runtime contract: %#v", path, requestSchema)
				}
			}
		}
	}
	errorSchema := schemas["GraphQLError"].(map[string]interface{})
	extensions := errorSchema["properties"].(map[string]interface{})["extensions"].(map[string]interface{})
	if !reflect.DeepEqual(extensions["required"], []string{"code", "status"}) {
		t.Fatalf("GraphQL error extensions do not require code and status: %#v", extensions)
	}
	responseSchema := schemas["GraphQLResponse"].(map[string]interface{})
	responseProperties := responseSchema["properties"].(map[string]interface{})
	if responseProperties["data"] == nil || responseProperties["errors"] == nil || responseProperties["extensions"] == nil || len(responseSchema["anyOf"].([]map[string]interface{})) != 2 {
		t.Fatalf("GraphQL response schema does not describe data, errors, and extensions: %#v", responseSchema)
	}
}

func TestOpenAPISourceArchiveDocumentsSourceMediaTypes(t *testing.T) {
	document := testHandler(t).openapiDocument()
	archivePath, ok := document["paths"].(map[string]interface{})["/api/v1/sources/{source}/archive"].(map[string]interface{})
	if !ok {
		t.Fatal("OpenAPI is missing the source archive route")
	}
	responses := archivePath["get"].(map[string]interface{})["responses"].(map[string]interface{})
	content := responses["200"].(map[string]interface{})["content"].(map[string]interface{})
	for _, mediaType := range []string{"application/x-xz", "application/gzip"} {
		media, exists := content[mediaType].(map[string]interface{})
		if !exists {
			t.Errorf("OpenAPI source archive response does not document %s", mediaType)
			continue
		}
		schema, exists := media["schema"].(map[string]interface{})
		if !exists || schema["type"] != "string" || schema["format"] != "binary" {
			t.Errorf("OpenAPI source archive %s is not documented as binary: %#v", mediaType, media["schema"])
		}
	}
}

func TestOpenAPIDescriptionsUseLocalizedKeysForEveryOperation(t *testing.T) {
	server := testHandler(t)
	for _, language := range i18n.Supported() {
		request := httptest.NewRequest(http.MethodGet, "/?lang="+url.QueryEscape(language.Language), nil)
		locale := i18n.ResolveWithDefault(request, "en")
		for _, key := range []string{"swagger.document.description", "swagger.operation.description", "swagger.operation.x_description"} {
			if locale.Messages[key] == "" {
				t.Errorf("locale %s is missing OpenAPI translation %s", language.Language, key)
			}
		}
		document := server.openapiDocument(language.Language)
		info := document["info"].(map[string]interface{})
		if info["description"] != locale.Messages["swagger.document.description"] {
			t.Errorf("OpenAPI document description is not localized for %s", language.Language)
		}
		for path, rawPath := range document["paths"].(map[string]interface{}) {
			for method, rawOperation := range rawPath.(map[string]interface{}) {
				operation := rawOperation.(map[string]interface{})
				operationID, _ := operation["operationId"].(string)
				summaryKey := "swagger.operation." + operationID + ".summary"
				if locale.Messages[summaryKey] == "" || operation["summary"] != locale.Messages[summaryKey] || operation["description"] != locale.Messages["swagger.operation.description"] || operation["x-description"] != locale.Messages["swagger.operation.x_description"] {
					t.Errorf("OpenAPI operation %s %s is missing localized summary/description fields", method, path)
				}
			}
		}
	}
	english := server.openapiDocument("en")["info"].(map[string]interface{})["description"]
	unknown := server.openapiDocument("unsupported")["info"].(map[string]interface{})["description"]
	if unknown != english {
		t.Fatalf("unsupported OpenAPI locale did not fall back to English: %q, want %q", unknown, english)
	}
}

func TestOfflineHeadersOnlyMarkPublicPagesAndIncludeVariant(t *testing.T) {
	if offlineEligible("future-page") || offlineEligible("search") || offlineEligible("dictionaries") {
		t.Fatal("unknown or form pages were eligible for public offline caching")
	}
	if !offlineEligible("home") || !offlineEligible("entry") {
		t.Fatal("known public pages were not eligible for offline caching")
	}
	handler := testHandler(t).Handler()
	request := httptest.NewRequest("GET", "/?lang=fr", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Header().Get("X-Offline-Cache") != "public" {
		t.Fatal("public homepage was not marked for offline caching")
	}
	vary := strings.Join(response.Header().Values("Vary"), ", ")
	if !strings.Contains(vary, "Origin") || !strings.Contains(vary, "Cookie") || !strings.Contains(vary, "Accept-Language") || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("unexpected offline cache headers: %v", response.Header())
	}
	variant := response.Header().Get("X-Offline-Variant")
	if !strings.HasPrefix(variant, "dark.fr.") || !strings.Contains(response.Body.String(), `name="offline-variant" content="`+variant+`"`) {
		t.Fatalf("offline variant missing from header or page: %q", variant)
	}
	request = httptest.NewRequest("GET", "/?lang=fr", nil)
	request.AddCookie(&http.Cookie{Name: "dict_owner_token_example", Value: "sensitive"})
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Header().Get("X-Offline-Cache") != "" {
		t.Fatal("page with owner cookie was marked for offline caching")
	}
	request = httptest.NewRequest("GET", "/search", nil)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Header().Get("X-Offline-Cache") != "" {
		t.Fatal("page with its own form was marked for offline caching")
	}
}

func TestServiceWorkerRetriesNavigationAndBuildsOfflinePage(t *testing.T) {
	request := httptest.NewRequest("GET", "/sw.js", nil)
	response := httptest.NewRecorder()
	server := testHandler(t)
	server.AssetStamp = "1.2.3-abcdef12-1733270400"
	handler := server.Handler()
	handler.ServeHTTP(response, request)
	if response.Code != 200 {
		t.Fatalf("service worker status = %d", response.Code)
	}
	if response.Header().Get("Cache-Control") != "no-cache" || response.Header().Get("ETag") != `"1.2.3-abcdef12-1733270400"` {
		t.Fatalf("service worker cache headers = %#v", response.Header())
	}
	for _, marker := range []string{"dict-cache-", "const CACHE_VERSION = '1.2.3-abcdef12-1733270400';", "cache.addAll(PRECACHE_ASSETS)", "OFFLINE_VARIANT", "clientMetadataKey(clientId, 'variant')", "clientMetadataKey(clientId, 'strings')", "event.clientId", "__offline/", "rest.slice(slash) + storedURL.search", "X-Offline-Cache", "async function fetchNavigation(request)", "const deadline = Date.now() + NAV_TIMEOUT_MS;", "const remaining = deadline - Date.now();", "return withTimeout(fetch(request), remaining);", "async function fetchGeneratedCSS(request)", "if (url.pathname.startsWith(appPath('/static/css/')))", "const response = await fetch(request);", "if (cached) return cached;", "self.navigator.onLine === false", "color-scheme", "data-offline-fallback", "appPath('/static/app.js?v=' + CACHE_VERSION)", "Back to the requested page", "escapeHTML(strings.retry)", "SKIP_WAITING"} {
		if !strings.Contains(response.Body.String(), marker) {
			t.Errorf("service worker is missing %q", marker)
		}
	}
	legacy := httptest.NewRecorder()
	handler.ServeHTTP(legacy, httptest.NewRequest("GET", "/service-worker.js", nil))
	if legacy.Code != http.StatusNotFound {
		t.Fatalf("legacy service worker path status = %d, want 404", legacy.Code)
	}
	conditionalRequest := httptest.NewRequest("GET", "/sw.js", nil)
	conditionalRequest.Header.Set("If-None-Match", response.Header().Get("ETag"))
	conditional := httptest.NewRecorder()
	handler.ServeHTTP(conditional, conditionalRequest)
	if conditional.Code != http.StatusNotModified || conditional.Body.Len() != 0 {
		t.Fatalf("matching service worker ETag response = %d with %d bytes", conditional.Code, conditional.Body.Len())
	}

	request = httptest.NewRequest("GET", "/static/app.js", nil)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	for _, marker := range []string{
		"updateAccepted = true", "hasDirtyForm()", "status-banner status-info", "controllerchange",
		"const recoveryFlagKey = 'dict_recovered';", "const bootWatchdog = window.setTimeout(recoverStalledPage, 10 * 1000);",
		"navigator.serviceWorker.getRegistrations()", "window.caches.delete(name)", "showRecoveryFailure(storedRecoveryStrings())",
	} {
		if !strings.Contains(response.Body.String(), marker) {
			t.Errorf("application script is missing %q", marker)
		}
	}

	request = httptest.NewRequest("GET", "/?lang=en", nil)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if !strings.Contains(response.Body.String(), `src="/static/app.js?v=1.2.3-abcdef12-1733270400"`) {
		t.Fatal("homepage did not use the configured asset stamp")
	}

	for _, page := range []struct{ path, asset string }{
		{"/server/docs/swagger", "/static/swagger-ui/swagger-ui-bundle.js?v=1.2.3-abcdef12-1733270400"},
		{"/server/docs/graphql", "/static/graphiql/graphiql.min.js?v=1.2.3-abcdef12-1733270400"},
	} {
		request = httptest.NewRequest("GET", page.path, nil)
		response = httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if !strings.Contains(response.Body.String(), page.asset) {
			t.Errorf("%s did not use its configured asset stamp", page.path)
		}
	}
}

func TestWebManifestUsesBuildStampBasePathAndIcons(t *testing.T) {
	server := testHandler(t)
	server.AssetStamp = "1.2.3-abcdef12-1733270400"
	server.AppName = "Dictionary"
	server.AppDescription = "Self-hosted lexical references."
	server.SetCORSSettings(CORSSettings{BaseURL: "/dict"})
	handler := server.Handler()
	request := httptest.NewRequest(http.MethodGet, "/dict/manifest.json", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("manifest status = %d, want %d", response.Code, http.StatusOK)
	}
	if response.Header().Get("Cache-Control") != "no-cache" || response.Header().Get("ETag") != `"1.2.3-abcdef12-1733270400"` {
		t.Fatalf("manifest cache headers = %#v", response.Header())
	}
	if response.Header().Get("Content-Type") != "application/manifest+json; charset=utf-8" {
		t.Fatalf("manifest content type = %q", response.Header().Get("Content-Type"))
	}
	var manifest appManifest
	if err := json.Unmarshal(response.Body.Bytes(), &manifest); err != nil {
		t.Fatalf("decode manifest: %v", err)
	}
	if manifest.Name != "Dictionary" || manifest.ShortName != "Dictionary" || manifest.Description != "Self-hosted lexical references." || manifest.StartURL != "/dict/?source=pwa" || manifest.Scope != "/dict/" || manifest.Display != "standalone" {
		t.Fatalf("manifest metadata = %#v", manifest)
	}
	if len(manifest.Icons) != 11 || manifest.Icons[0].Src != "/dict/static/icons/icon-72.png" || manifest.Icons[0].Sizes != "72x72" || manifest.Icons[0].Purpose != "any" || manifest.Icons[8].Src != "/dict/static/branding/favicon/512" || manifest.Icons[9].Src != "/dict/static/icons/icon-maskable-192.png" || manifest.Icons[9].Purpose != "maskable" || manifest.Icons[10].Src != "/dict/static/icons/icon-maskable-512.png" {
		t.Fatalf("manifest icons = %#v", manifest.Icons)
	}
	for _, icon := range manifest.Icons {
		iconResponse := httptest.NewRecorder()
		handler.ServeHTTP(iconResponse, httptest.NewRequest(http.MethodGet, icon.Src, nil))
		if iconResponse.Code != http.StatusOK || !strings.HasPrefix(iconResponse.Header().Get("Content-Type"), "image/png") || iconResponse.Body.Len() == 0 {
			t.Errorf("icon %s response = status %d, content type %q, bytes %d", icon.Src, iconResponse.Code, iconResponse.Header().Get("Content-Type"), iconResponse.Body.Len())
		}
	}
	for _, path := range []string{`/dict/static/splash/iphone-1179x2556.png`, `/dict/static/splash/iphone-1284x2778.png`} {
		assetResponse := httptest.NewRecorder()
		handler.ServeHTTP(assetResponse, httptest.NewRequest(http.MethodGet, path, nil))
		if assetResponse.Code != http.StatusOK || !strings.HasPrefix(assetResponse.Header().Get("Content-Type"), "image/png") || assetResponse.Body.Len() == 0 {
			t.Errorf("splash %s response = status %d, content type %q, bytes %d", path, assetResponse.Code, assetResponse.Header().Get("Content-Type"), assetResponse.Body.Len())
		}
	}
	home := httptest.NewRecorder()
	handler.ServeHTTP(home, httptest.NewRequest(http.MethodGet, "/dict/?lang=en", nil))
	for _, fragment := range []string{
		`<link rel="manifest" href="/dict/manifest.json">`,
		`<meta name="apple-mobile-web-app-title" content="Dictionary">`,
		`href="/dict/static/splash/iphone-1179x2556.png" media="(device-width: 393px) and (device-height: 852px) and (-webkit-device-pixel-ratio: 3)"`,
		`href="/dict/static/splash/iphone-1284x2778.png" media="(device-width: 428px) and (device-height: 926px) and (-webkit-device-pixel-ratio: 3)"`,
		`class="site-brand" href="/dict/?lang=en">Dictionary</a>`,
	} {
		if !strings.Contains(home.Body.String(), fragment) {
			t.Errorf("homepage is missing configured PWA fragment %q", fragment)
		}
	}
	conditionalRequest := httptest.NewRequest(http.MethodGet, "/dict/manifest.json", nil)
	conditionalRequest.Header.Set("If-None-Match", response.Header().Get("ETag"))
	conditional := httptest.NewRecorder()
	handler.ServeHTTP(conditional, conditionalRequest)
	if conditional.Code != http.StatusNotModified || conditional.Body.Len() != 0 {
		t.Fatalf("conditional manifest response = %d with %d bytes", conditional.Code, conditional.Body.Len())
	}
}

func TestPWAStartupLinksAppearOnApplicationPages(t *testing.T) {
	server := testHandler(t)
	server.PublicDomains = []string{"dict.example.test"}
	server.SetCORSSettings(CORSSettings{BaseURL: "/dict"})
	handler := server.Handler()
	for _, page := range []struct {
		path   string
		accept string
	}{{path: "/dict/?lang=en"}, {path: "/dict/server/healthz", accept: "text/html"}, {path: "/dict/server/docs/swagger"}, {path: "/dict/server/docs/graphql"}} {
		request := httptest.NewRequest(http.MethodGet, page.path, nil)
		request.Host = "dict.example.test"
		if page.accept != "" {
			request.Header.Set("Accept", page.accept)
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("GET %s status = %d", page.path, response.Code)
		}
		for _, asset := range []string{"iphone-1179x2556.png", "iphone-1284x2778.png"} {
			if !strings.Contains(response.Body.String(), "/dict/static/splash/"+asset) {
				t.Errorf("%s head is missing startup image %s", page.path, asset)
			}
		}
		if !strings.Contains(response.Body.String(), `<meta property="og:image" content="http://dict.example.test/dict/static/branding/og/1200x630">`) || !strings.Contains(response.Body.String(), `<meta name="twitter:image" content="http://dict.example.test/dict/static/branding/og/1200x630">`) {
			t.Errorf("%s head is missing absolute social image metadata", page.path)
		}
		robots := `<meta name="robots" content="index,follow">`
		if page.path == "/dict/server/healthz" {
			robots = `<meta name="robots" content="noindex, nofollow">`
		}
		if !strings.Contains(response.Body.String(), `<link rel="canonical" href="http://dict.example.test/dict`) || !strings.Contains(response.Body.String(), robots) {
			t.Errorf("%s head is missing public canonical and robots metadata", page.path)
		}
	}
}

func TestGeneratedSEOMetadataUsesCanonicalConfigurationAndEscapesContent(t *testing.T) {
	app := testHandler(t)
	app.AppName = "Custom Lexicon"
	app.PublicDomains = []string{"dict.example.test"}
	app.SetCORSSettings(CORSSettings{PublicDomains: app.PublicDomains, BaseURL: "/dict"})
	app.SetPageSettings(PageSettings{
		SEODescription: "Reference <dictionary>", SEOKeywords: []string{"lexical", "offline"}, SEOAuthor: "Dict project",
		BrandingTaglineByLanguage: map[string]string{"en": "Lexical Library", "fr": "Bibliothèque lexicale"},
		SEOImage:                  "https://images.example.test/brand.png",
		SEOExtraMeta:              map[string]string{"x-project": "offline", "description": "ignored", "BAD NAME": "ignored", "x-danger": `quoted " value`},
		SEOVerification:           map[string]string{"google": "Google_123", "bing": "not-hex", "yandex": "a1b2", "facebook": "dictproject"},
		SEOVerificationCustom:     []SEOVerificationTag{{Name: "norton-safeweb-site-verification", Content: "abc123"}, {Property: "fb:app_id", Content: "123456789"}, {Name: "bad name", Content: "ignored"}, {Name: "x-empty", Content: " "}},
		SEOCanonical:              "https://canonical.example", SEOForceNoIndex: true, SEOOpenGraphEnabled: true,
		SEOOpenGraphType: "website", SEOOpenGraphSiteName: "Lexical Library", SEOTwitterEnabled: true,
		SEOTwitterCard: "summary", SEOTwitterHandle: "@dict", SEOTwitterCreator: "@maintainer", SEOTitleSeparator: " · ",
	})
	request := httptest.NewRequest(http.MethodGet, "/dict/server/docs/swagger?private=ignored", nil)
	request.URL.RawQuery = "private=ignored&lang=fr"
	request.Host = "dict.example.test"
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("Swagger status = %d", response.Code)
	}
	for _, expected := range []string{
		`<title>Documentation de l’API · Bibliothèque lexicale</title>`,
		`<meta name="apple-mobile-web-app-title" content="Custom Lexicon">`,
		`<a class="site-brand" href="/dict/?lang=fr">`,
		`<meta name="description" content="Reference &lt;dictionary&gt;">`,
		`<meta name="keywords" content="lexical, offline">`,
		`<meta name="author" content="Dict project">`,
		`<meta name="x-project" content="offline">`,
		`<meta name="x-danger" content="quoted &#34; value">`,
		`<meta name="google-site-verification" content="Google_123">`,
		`<meta name="yandex-verification" content="a1b2">`,
		`<meta property="fb:domain_verification" content="dictproject">`,
		`<meta name="norton-safeweb-site-verification" content="abc123">`,
		`<meta property="fb:app_id" content="123456789">`,
		`<meta name="robots" content="noindex,nofollow">`,
		`<link rel="canonical" href="https://canonical.example/dict/server/docs/swagger">`,
		`<meta property="og:url" content="https://canonical.example/dict/server/docs/swagger">`,
		`<meta property="og:site_name" content="Lexical Library">`,
		`<meta property="og:image" content="http://dict.example.test/dict/static/branding/og/1200x630">`,
		`<meta name="twitter:card" content="summary">`,
		`<meta name="twitter:site" content="@dict">`,
		`<meta name="twitter:creator" content="@maintainer">`,
		`"@context":"https://schema.org"`,
		`"url":"https://canonical.example/dict/server/docs/swagger"`,
	} {
		if !strings.Contains(response.Body.String(), expected) {
			t.Errorf("generated SEO metadata is missing %q", expected)
		}
	}
	if !strings.Contains(response.Body.String(), `alt="Custom Lexicon"`) && !strings.Contains(response.Body.String(), `>Custom Lexicon</a>`) {
		t.Error("brand link does not expose the configured application name")
	}
	for _, omitted := range []string{`content="not-hex"`, `content="ignored"`, `name="BAD NAME"`} {
		if strings.Contains(response.Body.String(), omitted) {
			t.Errorf("invalid or reserved SEO metadata was rendered: %q", omitted)
		}
	}
	if count := strings.Count(response.Body.String(), `<meta name="description"`); count != 1 {
		t.Errorf("description meta tag count = %d, want 1", count)
	}
	if got := response.Header().Get("X-Robots-Tag"); got != "noindex, nofollow" {
		t.Errorf("X-Robots-Tag = %q", got)
	}
	apiResponse := httptest.NewRecorder()
	apiRequest := httptest.NewRequest(http.MethodGet, "/dict/api/v1/server/about", nil)
	apiRequest.Host = "dict.example.test"
	app.Handler().ServeHTTP(apiResponse, apiRequest)
	if got := apiResponse.Header().Get("X-Robots-Tag"); got != "noindex, nofollow" {
		t.Errorf("API status %d X-Robots-Tag = %q", apiResponse.Code, got)
	}
}

func TestLocalizedBrandingValueUsesConfiguredDefaultLanguage(t *testing.T) {
	translations := map[string]string{"en": "English", "de": "Deutsch"}
	if got := localizedBrandingValue("Scalar", translations, "fr", "de"); got != "Deutsch" {
		t.Fatalf("localized branding fallback = %q, want configured default language", got)
	}
	if got := localizedBrandingValue("Scalar", translations, "fr", "it"); got != "English" {
		t.Fatalf("localized branding English fallback = %q, want English", got)
	}
}

func TestSEOTitleSeparatorLimitCountsCharacters(t *testing.T) {
	app := testHandler(t)
	separator := "·····"
	app.SetPageSettings(PageSettings{SEOTitleSeparator: separator})
	if got := app.currentPageSettings().SEOTitleSeparator; got != separator {
		t.Fatalf("five-character separator = %q, want %q", got, separator)
	}
}

func TestOverlayPagesDoNotLoadClearnetSocialImages(t *testing.T) {
	app := testHandler(t)
	app.PublicDomains = []string{"dictionary-example.onion"}
	app.SetTorHealth(true, true, "healthy", "dictionary-example.onion", false)
	app.SetCORSSettings(CORSSettings{PublicDomains: app.PublicDomains})
	app.SetPageSettings(PageSettings{
		SEOImage: "https://images.example.test/brand.png", SEOOpenGraphEnabled: true,
		SEOTwitterEnabled: true, SEOTwitterCard: "summary_large_image",
	})
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.Host = "dictionary-example.onion"
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("overlay homepage status = %d", response.Code)
	}
	if strings.Contains(response.Body.String(), "images.example.test") {
		t.Fatal("overlay page exposes a clearnet social image URL")
	}
	if !strings.Contains(response.Body.String(), `content="http://dictionary-example.onion/static/branding/og/1200x630"`) {
		t.Fatal("overlay page does not use the same-origin fallback image")
	}
}

func TestStylesUseSharedFontTokens(t *testing.T) {
	for _, stylesheet := range []struct {
		path    string
		markers []string
	}{
		{path: "/static/common.css", markers: []string{"--font-sans:", "--font-mono:", "--font-serif:", "font-family: var(--font-mono)"}},
		{path: "/static/components.css", markers: []string{".search-form-input { flex: 1 1 var(--grid-min); min-inline-size: 0; }"}},
	} {
		response := httptest.NewRecorder()
		testHandler(t).Handler().ServeHTTP(response, httptest.NewRequest("GET", stylesheet.path, nil))
		if response.Code != http.StatusOK {
			t.Fatalf("GET %s = %d", stylesheet.path, response.Code)
		}
		for _, marker := range stylesheet.markers {
			if !strings.Contains(response.Body.String(), marker) {
				t.Errorf("%s is missing shared style marker %q", stylesheet.path, marker)
			}
		}
	}
}

func TestAboutAndHelpPagesUseProductContentAndLiveRoutes(t *testing.T) {
	handler := testHandler(t).Handler()
	request := httptest.NewRequest("GET", "/server/about", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != 200 {
		t.Fatalf("about status = %d", response.Code)
	}
	for _, content := range []string{"self-hosted replacement", "RFC 2229", "/server/help", "/dictionaries/eng-fra/source", "IP Geolocation by DB-IP", "https://db-ip.com/"} {
		if !strings.Contains(response.Body.String(), content) {
			t.Errorf("about page missing %q", content)
		}
	}
	request = httptest.NewRequest("GET", "/server/help?lang=fr", nil)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != 200 {
		t.Fatalf("help status = %d", response.Code)
	}
	for _, content := range []string{"GET /api/v1/dictionaries?language=en", "GET /api/v1/definitions?term=hello", "GET /api/v1/matches?term=hello&amp;strategy=prefix", "GET /api/v1/entries?database=eng-fra&amp;headword=hello", "DEFINE ! &#34;hello&#34;", "/server/docs/swagger", "service de dictionnaire externe"} {
		if !strings.Contains(response.Body.String(), content) {
			t.Errorf("help page missing %q", content)
		}
	}
}

func TestConfiguredDefaultLanguageDoesNotOverrideRequestPreferences(t *testing.T) {
	server := testHandler(t)
	server.Language = "de"
	handler := server.Handler()
	request := httptest.NewRequest("GET", "/", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if !strings.Contains(response.Body.String(), `lang="de"`) {
		t.Fatal("configured default language was not rendered")
	}
	request = httptest.NewRequest("GET", "/", nil)
	request.Header.Set("Accept-Language", "fr")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if !strings.Contains(response.Body.String(), `lang="fr"`) {
		t.Fatal("configured default language overrode Accept-Language")
	}
}

func TestUnsupportedRequestLanguagesUseConfiguredDefault(t *testing.T) {
	server := testHandler(t)
	server.Language = "de"
	handler := server.Handler()
	for _, target := range []string{"/?lang=unsupported", "/?lang=", "/"} {
		request := httptest.NewRequest("GET", target, nil)
		if target == "/" || target == "/?lang=" {
			request.Header.Set("Accept-Language", "xx-ZZ")
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if !strings.Contains(response.Body.String(), `lang="de"`) {
			t.Errorf("%s resolved without configured default locale", target)
		}
	}
}

func TestDefaultLanguageCanChangeAfterHandlerCreation(t *testing.T) {
	server := testHandler(t)
	handler := server.Handler()
	server.SetDefaultLanguage("es")
	request := httptest.NewRequest("GET", "/", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if !strings.Contains(response.Body.String(), `lang="es"`) {
		t.Fatal("existing handler did not use the reloaded default language")
	}
}

func TestDictionaryPageFiltersByLanguageAndContentType(t *testing.T) {
	handler := testHandler(t).Handler()
	request := httptest.NewRequest("GET", "/dictionaries?language=cs&content_type=dictionary", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != 200 {
		t.Fatalf("dictionary page status = %d", response.Code)
	}
	for _, content := range []string{`name="language" value="cs"`, `name="content_type" value="dictionary"`, "eng-ces"} {
		if !strings.Contains(response.Body.String(), content) {
			t.Errorf("filtered dictionary page missing %q", content)
		}
	}
	if strings.Contains(response.Body.String(), "eng-fra") {
		t.Fatal("language filter included an unrelated dictionary")
	}
	request = httptest.NewRequest("GET", "/dictionaries?language=cs&content_type=unknown", nil)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if strings.Contains(response.Body.String(), "eng-ces") {
		t.Fatal("content type filter included a nonmatching source")
	}
	if !strings.Contains(response.Body.String(), `class="empty-state"`) || !strings.Contains(response.Body.String(), "No dictionaries match these filters.") {
		t.Fatal("empty dictionary filter did not render its localized empty state")
	}
}

func TestLanguageSelectorKeepsCurrentPathAndFilters(t *testing.T) {
	handler := testHandler(t).Handler()
	request := httptest.NewRequest("GET", "/dictionaries?language=cs&content_type=dictionary&lang=es", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	for _, content := range []string{`href="/search?lang=es"`, `href="/dictionaries?lang=es"`, `aria-label="Navegación principal"`} {
		if !strings.Contains(response.Body.String(), content) {
			t.Errorf("localized navigation missing %q", content)
		}
	}
}

func TestGraphQLAndOpenAPIAgreeOnPublicFields(t *testing.T) {
	server := testHandler(t)
	handler := server.Handler()
	request := httptest.NewRequest("GET", "/api/v1/server/graphql?query="+url.QueryEscape(`{ dictionaries(language: "en") { name license attribution archiveUrl } }`), nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != 200 {
		t.Fatalf("GraphQL status = %d: %s", response.Code, response.Body.String())
	}
	var result struct {
		Data   map[string]json.RawMessage `json:"data"`
		Errors []json.RawMessage          `json:"errors"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	var dictionaries []map[string]string
	if err := json.Unmarshal(result.Data["dictionaries"], &dictionaries); err != nil {
		t.Fatal(err)
	}
	if len(result.Errors) != 0 || len(dictionaries) == 0 {
		t.Fatalf("unexpected GraphQL result: %s", response.Body.String())
	}
	if dictionaries[0]["attribution"] == "" || dictionaries[0]["archiveUrl"] == "" {
		t.Fatalf("GraphQL dictionary omits public provenance fields: %s", response.Body.String())
	}
	request = httptest.NewRequest("POST", "/api/v1/server/graphql", strings.NewReader(`{"query":"{ definitions(term: \"to\", database: \"eng-fra\") { database headword source } }"}`))
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != 200 || !strings.Contains(response.Body.String(), `"headword":"to"`) {
		t.Fatalf("GraphQL definition lookup failed: %d %s", response.Code, response.Body.String())
	}
	query := url.QueryEscape(`{ mcpHelp { enabled url aliases auth { scheme } tools { name } project } }`)
	request = httptest.NewRequest("GET", "/api/v1/server/graphql?query="+query, nil)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"mcpHelp"`) || !strings.Contains(response.Body.String(), `"getHomepage"`) {
		t.Fatalf("GraphQL MCP help failed: %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest("GET", "/api/v1/server/swagger", nil)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	var document struct {
		Paths      map[string]map[string]map[string]interface{} `json:"paths"`
		Components struct {
			Schemas map[string]struct {
				Required   []string `json:"required"`
				Properties map[string]struct {
					Enum []string `json:"enum"`
				} `json:"properties"`
			} `json:"schemas"`
		} `json:"components"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &document); err != nil {
		t.Fatal(err)
	}
	errorCodes := document.Components.Schemas["Error"].Properties["error"].Enum
	wantErrorCodes := []string{"BAD_REQUEST", "VALIDATION_FAILED", "UNAUTHORIZED", "TOKEN_EXPIRED", "TOKEN_INVALID", "FORBIDDEN", "ACCOUNT_LOCKED", "CSRF_FAILED", "NOT_FOUND", "METHOD_NOT_ALLOWED", "NOT_ACCEPTABLE", "UNSUPPORTED_MEDIA_TYPE", "CONFLICT", "REQUEST_TIMEOUT", "CONTENT_TOO_LARGE", "RATE_LIMITED", "SERVER_ERROR", "MAINTENANCE"}
	if len(errorCodes) != len(wantErrorCodes) {
		t.Fatalf("OpenAPI error codes = %v, want %v", errorCodes, wantErrorCodes)
	}
	for _, want := range wantErrorCodes {
		found := false
		for _, got := range errorCodes {
			if got == want {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("OpenAPI error schema is missing %s", want)
		}
	}
	for _, contract := range []struct{ path, field string }{
		{"/api/autodiscover", "autodiscover"},
		{"/api/v1", "versionedAPIRoot"},
		{"/api/healthz", "health"},
		{"/api/swagger", "-"},
		{"/api/graphql", "-"},
		{"/api/v1/server/graphql", "-"},
		{"/api/v1/server/swagger", "-"},
		{"/api/v1/homepage", "homepage"},
		{"/api/v1/server/about", "aboutPage"},
		{"/api/v1/server/help", "helpPage"},
		{"/api/v1/server/help/mcp", "mcpHelp"},
		{"/api/v1/server/privacy", "privacyPage"},
		{"/api/v1/server/terms", "termsPage"},
		{"/api/v1/server/dpo", "dpo"},
		{"/api/v1/server/security", "securityOverview"},
		{"/api/v1/server/security/policy", "securityPolicy"},
		{"/api/v1/server/security/thanks", "securityThanks"},
		{"/api/v1/server/contact", "-"},
		{"/api/v1/server/healthz", "health"},
		{"/api/v1/server/healthz.txt", "-"},
		{"/api/v1/dictionaries", "dictionaries"},
		{"/api/v1/definitions", "definitions"},
		{"/api/v1/matches", "matches"},
		{"/api/v1/entries", "entries"},
	} {
		get := document.Paths[contract.path]["get"]
		if get["x-graphql-field"] != contract.field {
			t.Errorf("%s GraphQL field = %v, want %s", contract.path, get["x-graphql-field"], contract.field)
		}
		if get["operationId"] == "" {
			t.Errorf("%s has no OpenAPI operationId", contract.path)
		}
		responses, ok := get["responses"].(map[string]interface{})
		if !ok || responses["405"] == nil || responses["422"] == nil || responses["429"] == nil || responses["500"] == nil {
			t.Errorf("%s does not document canonical validation, method, rate-limit, and server errors", contract.path)
		}
	}
	for _, path := range []string{"/api/v1/dictionaries", "/api/v1/definitions", "/api/v1/matches", "/api/v1/entries"} {
		operation := document.Paths[path]["get"]
		parameters, _ := operation["parameters"].([]interface{})
		foundPage, foundLimit, foundSort, foundOrder := false, false, false, false
		for _, raw := range parameters {
			parameter, _ := raw.(map[string]interface{})
			switch parameter["name"] {
			case "page":
				foundPage = true
			case "limit":
				foundLimit = true
			case "sort":
				foundSort = true
			case "order":
				foundOrder = true
			}
		}
		response, _ := operation["responses"].(map[string]interface{})
		okResponse, _ := response["200"].(map[string]interface{})
		content, _ := okResponse["content"].(map[string]interface{})
		jsonContent, _ := content["application/json"].(map[string]interface{})
		schema, _ := jsonContent["schema"].(map[string]interface{})
		properties, _ := schema["properties"].(map[string]interface{})
		if !foundPage || !foundLimit || !foundSort || !foundOrder || properties["pagination"] == nil {
			t.Errorf("%s does not document standard list parameters and response metadata", path)
		}
	}
	for _, path := range []string{"/api/healthz", "/api/v1/server/healthz", "/api/v1/server/healthz.txt"} {
		responses, ok := document.Paths[path]["get"]["responses"].(map[string]interface{})
		if !ok || responses["200"] == nil || responses["503"] == nil {
			t.Errorf("OpenAPI %s does not document both healthy and unavailable status codes", path)
		}
	}
	for _, endpoint := range []string{"/api/v1/server/mcp", "/api/mcp", "/mcp"} {
		if document.Paths[endpoint]["post"]["operationId"] == "" {
			t.Errorf("OpenAPI has no MCP operation for %s", endpoint)
		}
	}
	for _, field := range []string{"title", "description", "badge", "lead_component", "actions", "stats", "sections"} {
		if !contains(document.Components.Schemas["Homepage"].Required, field) {
			t.Errorf("OpenAPI Homepage schema does not require %q", field)
		}
	}
	for _, field := range []string{"id", "label", "url", "primary"} {
		if !contains(document.Components.Schemas["HomepageAction"].Required, field) {
			t.Errorf("OpenAPI HomepageAction schema does not require %q", field)
		}
	}
	for schema, fields := range map[string][]string{
		"Dictionary":   {"key", "name", "description", "languages", "content_types", "publisher", "attribution", "version", "license", "license_url", "origin", "retrieved", "modifications", "archive_url"},
		"LexicalEntry": {"database", "headword", "text", "source", "license", "attribution"},
		"MatchGroup":   {"database", "matches"},
		"PageSection":  {"paragraphs", "items", "examples", "links"},
	} {
		for _, field := range fields {
			if !contains(document.Components.Schemas[schema].Required, field) {
				t.Errorf("OpenAPI %s schema does not require %q", schema, field)
			}
		}
	}
}

func TestGraphQLFieldNamesFollowOperationIDsAndCollisionRules(t *testing.T) {
	for operationID, want := range map[string]string{
		"getHealth":   "health",
		"listItems":   "items",
		"readEntry":   "entry",
		"fetchSource": "source",
		"getMCPHelp":  "mcpHelp",
		"get":         "get",
		"lookupEntry": "lookupEntry",
	} {
		if got := graphQLFieldFromOperationID(operationID); got != want {
			t.Errorf("GraphQL field for operationId %q = %q, want %q", operationID, got, want)
		}
	}
	document := map[string]interface{}{"paths": map[string]interface{}{
		"/first":                 map[string]interface{}{"get": map[string]interface{}{"operationId": "getEntry", "x-graphql-field": "entry"}},
		"/second":                map[string]interface{}{"get": map[string]interface{}{"operationId": "entry", "x-graphql-field": "entry"}},
		"/api/v1/server/healthz": map[string]interface{}{"get": map[string]interface{}{"operationId": "getHealthAlias", "x-graphql-field": "healthAlias"}},
		"/excluded":              map[string]interface{}{"get": map[string]interface{}{"operationId": "getExcluded", "x-graphql-field": "-"}},
	}}
	normalizeOpenAPIGraphQLFields(document)
	paths := document["paths"].(map[string]interface{})
	for path, want := range map[string]string{"/first": "getEntry", "/second": "entry", "/api/v1/server/healthz": "health", "/excluded": "-"} {
		operation := paths[path].(map[string]interface{})["get"].(map[string]interface{})
		if got := operation["x-graphql-field"]; got != want {
			t.Errorf("%s GraphQL field = %v, want %q", path, got, want)
		}
	}
}

func TestGraphQLFieldInventoryMatchesOpenAPI(t *testing.T) {
	for input, want := range map[string]string{"lang": "lang", "content_type": "contentType", "contentType": "contentType", "security_id": "securityId"} {
		if got := graphQLArgumentName(input); got != want {
			t.Errorf("GraphQL argument name for %q = %q, want %q", input, got, want)
		}
	}
	server := testHandler(t)
	openAPI, _, err := server.apiSnapshotDocuments()
	if err != nil {
		t.Fatal(err)
	}
	var document struct {
		Paths map[string]map[string]map[string]any `json:"paths"`
	}
	if err := json.Unmarshal(openAPI, &document); err != nil {
		t.Fatal(err)
	}
	fieldCounts := make(map[string]int)
	for path, methods := range document.Paths {
		operation, exists := methods["get"]
		if !exists {
			continue
		}
		field, ok := operation["x-graphql-field"].(string)
		if !ok || field == "" {
			t.Errorf("OpenAPI GET %s has no GraphQL field or exclusion marker", path)
			continue
		}
		if field != "-" && !isGraphQLHealthRoute(path) {
			operationID, _ := operation["operationId"].(string)
			fieldCounts[graphQLFieldFromOperationID(operationID)]++
		}
	}
	schema, err := server.graphqlSchema("en")
	if err != nil {
		t.Fatal(err)
	}
	declared := make(map[string]struct{})
	for path, methods := range document.Paths {
		for method, operation := range methods {
			if method != "get" {
				continue
			}
			field, ok := operation["x-graphql-field"].(string)
			if !ok || field == "" || field == "-" {
				continue
			}
			operationID, _ := operation["operationId"].(string)
			wantField := graphQLFieldFromOperationID(operationID)
			if isGraphQLHealthRoute(path) {
				wantField = "health"
			} else if fieldCounts[wantField] > 1 {
				wantField = lowerCamelGraphQLName(operationID)
			}
			if field != wantField {
				t.Errorf("OpenAPI GET %s GraphQL field = %q, want operationId-derived field %q", path, field, wantField)
			}
			if _, exists := schema.QueryType().Fields()[field]; !exists {
				t.Errorf("OpenAPI GET %s declares missing GraphQL field %q", path, field)
				continue
			}
			arguments := make(map[string]bool)
			for _, argument := range schema.QueryType().Fields()[field].Args {
				arguments[argument.Name()] = strings.HasSuffix(argument.Type.String(), "!")
			}
			parameters, _ := operation["parameters"].([]any)
			for _, rawParameter := range parameters {
				parameter, _ := rawParameter.(map[string]any)
				location, _ := parameter["in"].(string)
				if location != "path" && location != "query" {
					continue
				}
				name, _ := parameter["name"].(string)
				argumentName := graphQLArgumentName(name)
				required, _ := parameter["required"].(bool)
				if actualRequired, exists := arguments[argumentName]; !exists || actualRequired != required {
					t.Errorf("OpenAPI GET %s parameter %q is not represented with matching requiredness by GraphQL field %q", path, name, field)
				}
				delete(arguments, argumentName)
			}
			for argumentName := range arguments {
				t.Errorf("GraphQL field %q has argument %q without an OpenAPI path or query parameter", field, argumentName)
			}
			declared[field] = struct{}{}
		}
	}
	for field := range schema.QueryType().Fields() {
		if _, exists := declared[field]; !exists {
			t.Errorf("GraphQL field %q has no public OpenAPI GET contract", field)
		}
	}
}

func TestGraphQLDescriptionsAreLocalizedAndComplete(t *testing.T) {
	keys := []string{
		"graphql.type_descriptions.query", "graphql.field_descriptions.versionedAPIRoot",
		"graphql.field_descriptions.health", "graphql.field_descriptions.homepage",
		"graphql.field_descriptions.aboutPage", "graphql.field_descriptions.helpPage",
		"graphql.field_descriptions.privacyPage", "graphql.field_descriptions.termsPage",
		"graphql.field_descriptions.dpo", "graphql.field_descriptions.securityOverview",
		"graphql.field_descriptions.securityPolicy", "graphql.field_descriptions.securityThanks",
		"graphql.field_descriptions.mcpHelp", "graphql.field_descriptions.dictionaries",
		"graphql.field_descriptions.definitions", "graphql.field_descriptions.matches",
		"graphql.field_descriptions.entries", "graphql.type_descriptions.response_object",
		"graphql.field_descriptions.response_value",
	}
	for _, language := range i18n.Supported() {
		request := httptest.NewRequest(http.MethodGet, "/?lang="+url.QueryEscape(language.Language), nil)
		locale := i18n.ResolveWithDefault(request, "en")
		for _, key := range keys {
			if locale.Messages[key] == "" {
				t.Errorf("locale %s is missing GraphQL description %s", language.Language, key)
			}
		}
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/graphql", nil)
	query := url.Values{"lang": []string{"es"}, "query": []string{`{ queryType: __type(name: "Query") { description fields { name description } } dictionaryType: __type(name: "DictionarySourceResult") { description fields { name description } } }`}}
	request.URL.RawQuery = query.Encode()
	response := httptest.NewRecorder()
	testHandler(t).Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("GraphQL introspection status = %d: %s", response.Code, response.Body.String())
	}
	var result struct {
		Data struct {
			QueryType struct {
				Description string `json:"description"`
				Fields      []struct {
					Name        string `json:"name"`
					Description string `json:"description"`
				} `json:"fields"`
			} `json:"queryType"`
			DictionaryType struct {
				Description string `json:"description"`
				Fields      []struct {
					Name        string `json:"name"`
					Description string `json:"description"`
				} `json:"fields"`
			} `json:"dictionaryType"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	locale := i18n.ResolveWithDefault(request, "en")
	if result.Data.QueryType.Description != locale.Messages["graphql.type_descriptions.query"] {
		t.Fatalf("localized GraphQL Query description = %q", result.Data.QueryType.Description)
	}
	if result.Data.DictionaryType.Description != locale.Messages["graphql.type_descriptions.response_object"] {
		t.Fatalf("localized GraphQL Dictionary description = %q", result.Data.DictionaryType.Description)
	}
	for _, field := range result.Data.QueryType.Fields {
		if field.Description == "" {
			t.Errorf("GraphQL field %s has no description", field.Name)
		}
	}
	for _, field := range result.Data.DictionaryType.Fields {
		if field.Description != locale.Messages["graphql.field_descriptions.response_value"] {
			t.Errorf("localized GraphQL Dictionary.%s description = %q", field.Name, field.Description)
		}
	}
}

func TestGraphQLListFieldsExposeAndHonorRESTParameters(t *testing.T) {
	server := testHandler(t)
	schema, err := server.graphqlSchema("en")
	if err != nil {
		t.Fatal(err)
	}
	fields := schema.QueryType().Fields()
	for fieldName, expectedArguments := range map[string][]string{
		"dictionaries": {"language", "contentType", "page", "limit", "sort", "order"},
		"definitions":  {"term", "database", "page", "limit", "sort", "order"},
		"matches":      {"term", "database", "strategy", "page", "limit", "sort", "order"},
		"entries":      {"database", "headword", "page", "limit", "sort", "order"},
	} {
		field, ok := fields[fieldName]
		if !ok {
			t.Fatalf("GraphQL Query is missing %s", fieldName)
		}
		for _, name := range expectedArguments {
			found := false
			for _, argument := range field.Args {
				if argument.Name() == name {
					found = true
					break
				}
			}
			if !found {
				t.Errorf("GraphQL %s is missing API argument %s", fieldName, name)
			}
		}
	}

	query := `{ dictionaries(language: "en", page: 2, limit: 1, sort: "name", order: "desc") { key name } }`
	graphRequest := httptest.NewRequest(http.MethodGet, "/api/v1/server/graphql?query="+url.QueryEscape(query), nil)
	graphResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(graphResponse, graphRequest)
	if graphResponse.Code != http.StatusOK || strings.Contains(graphResponse.Body.String(), `"errors"`) {
		t.Fatalf("paginated GraphQL dictionary query = %d %s", graphResponse.Code, graphResponse.Body.String())
	}
	var graphResult struct {
		Data struct {
			Dictionaries []struct {
				Key  string `json:"key"`
				Name string `json:"name"`
			} `json:"dictionaries"`
		} `json:"data"`
	}
	if err := json.Unmarshal(graphResponse.Body.Bytes(), &graphResult); err != nil {
		t.Fatal(err)
	}
	restRequest := httptest.NewRequest(http.MethodGet, "/api/v1/dictionaries?language=en&page=2&limit=1&sort=name&order=desc", nil)
	restResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(restResponse, restRequest)
	var restResult dictionaryListResponse
	if err := json.Unmarshal(restResponse.Body.Bytes(), &restResult); err != nil {
		t.Fatal(err)
	}
	if len(graphResult.Data.Dictionaries) != 1 || len(restResult.Data) != 1 || graphResult.Data.Dictionaries[0].Key != restResult.Data[0].Key || graphResult.Data.Dictionaries[0].Name != restResult.Data[0].Name {
		t.Fatalf("GraphQL list result does not match REST filtering: GraphQL=%#v REST=%#v", graphResult.Data.Dictionaries, restResult)
	}
	for _, listQuery := range []struct{ field, query string }{
		{"definitions", `{ definitions(term: "to", database: "eng-fra", page: 1, limit: 1, sort: "headword", order: "desc") { database headword source } }`},
		{"matches", `{ matches(term: "to", database: "eng-fra", page: 1, limit: 1, sort: "database", order: "desc") { database matches } }`},
		{"entries", `{ entries(database: "eng-fra", headword: "to", page: 1, limit: 1, sort: "license", order: "asc") { database headword source } }`},
	} {
		request := httptest.NewRequest(http.MethodGet, "/api/v1/server/graphql?query="+url.QueryEscape(listQuery.query), nil)
		response := httptest.NewRecorder()
		server.Handler().ServeHTTP(response, request)
		if response.Code != http.StatusOK || strings.Contains(response.Body.String(), `"errors"`) || !strings.Contains(response.Body.String(), `"data"`) {
			t.Errorf("GraphQL list query did not honor the route contract: %s => %d %s", listQuery.query, response.Code, response.Body.String())
			continue
		}
		var result struct {
			Data map[string][]json.RawMessage `json:"data"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
			t.Errorf("decode GraphQL %s list: %v", listQuery.field, err)
			continue
		}
		if len(result.Data[listQuery.field]) != 1 {
			t.Errorf("GraphQL %s returned %d rows with limit=1, want 1", listQuery.field, len(result.Data[listQuery.field]))
		}
	}
	invalidQuery := `{ dictionaries(page: 0) { key } }`
	invalidRequest := httptest.NewRequest(http.MethodGet, "/api/v1/server/graphql?query="+url.QueryEscape(invalidQuery), nil)
	invalidResponse := httptest.NewRecorder()
	server.Handler().ServeHTTP(invalidResponse, invalidRequest)
	if invalidResponse.Code != http.StatusOK || !strings.Contains(invalidResponse.Body.String(), `"code":"VALIDATION_FAILED","status":422`) {
		t.Fatalf("invalid GraphQL page should use REST validation code: %d %s", invalidResponse.Code, invalidResponse.Body.String())
	}
}

func TestGraphQLVersionedAPIRootMatchesRESTDiscovery(t *testing.T) {
	server := testHandler(t)
	handler := server.Handler()
	restResponse := httptest.NewRecorder()
	handler.ServeHTTP(restResponse, httptest.NewRequest(http.MethodGet, "/api/v1", nil))
	if restResponse.Code != http.StatusOK {
		t.Fatalf("versioned API root = %d %s", restResponse.Code, restResponse.Body.String())
	}
	var rest autodiscoverResponse
	if err := json.Unmarshal(restResponse.Body.Bytes(), &rest); err != nil {
		t.Fatal(err)
	}
	query := `{ versionedAPIRoot { name version api { currentVersion } urls cliVersions { key value { key value } } } }`
	graphResponse := httptest.NewRecorder()
	handler.ServeHTTP(graphResponse, httptest.NewRequest(http.MethodGet, "/api/v1/server/graphql?query="+url.QueryEscape(query), nil))
	if graphResponse.Code != http.StatusOK || graphResponse.Header().Get("Cache-Control") != "private, no-store" {
		t.Fatalf("versioned API root GraphQL response = %d %#v %s", graphResponse.Code, graphResponse.Header(), graphResponse.Body.String())
	}
	var graph struct {
		Data struct {
			Root struct {
				Name    string `json:"name"`
				Version string `json:"version"`
				API     struct {
					CurrentVersion string `json:"currentVersion"`
				} `json:"api"`
				URLs        []string `json:"urls"`
				CLIVersions []struct {
					Key   string `json:"key"`
					Value []struct {
						Key   string `json:"key"`
						Value string `json:"value"`
					} `json:"value"`
				} `json:"cliVersions"`
			} `json:"versionedAPIRoot"`
		} `json:"data"`
		Errors []json.RawMessage `json:"errors"`
	}
	if err := json.Unmarshal(graphResponse.Body.Bytes(), &graph); err != nil {
		t.Fatal(err)
	}
	if len(graph.Errors) > 0 || graph.Data.Root.Name != rest.Data.Name || graph.Data.Root.Version != rest.Data.Version || graph.Data.Root.API.CurrentVersion != rest.Data.API.CurrentVersion || !reflect.DeepEqual(graph.Data.Root.URLs, rest.Data.URLs) {
		t.Fatalf("GraphQL versioned API root differs from REST discovery: GraphQL=%#v REST=%#v", graph.Data.Root, rest.Data)
	}
	wantVersions := make(map[string]map[string]string, len(rest.Data.CLIVersions))
	for _, platform := range graph.Data.Root.CLIVersions {
		wantVersions[platform.Key] = make(map[string]string, len(platform.Value))
		for _, value := range platform.Value {
			wantVersions[platform.Key][value.Key] = value.Value
		}
	}
	if !reflect.DeepEqual(wantVersions, rest.Data.CLIVersions) {
		t.Fatalf("GraphQL CLI version map differs from REST discovery: GraphQL=%#v REST=%#v", wantVersions, rest.Data.CLIVersions)
	}
}

func TestMCPTransportProtocolAndHelp(t *testing.T) {
	server := testHandler(t)
	server.SetOperatorToken("adm_test_token", true)
	handler := server.Handler()
	requestBody := `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}`
	for _, endpoint := range []string{"/api/v1/server/mcp", "/api/mcp", "/mcp"} {
		request := httptest.NewRequest(http.MethodPost, endpoint, strings.NewReader(requestBody))
		request.Header.Set("Authorization", "Bearer adm_test_token")
		request.Header.Set("MCP-Protocol-Version", "2026-07-28")
		request.Header.Set("Mcp-Method", "tools/list")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"getHomepage"`) || strings.Contains(response.Body.String(), `"getHealthAlias"`) {
			t.Errorf("MCP tools/list at %s = %d %s", endpoint, response.Code, response.Body.String())
		}
	}
	call := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"getHomepage","arguments":{"lang":"fr"},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}`
	callRequest := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(call))
	callRequest.Header.Set("Authorization", "Bearer adm_test_token")
	callRequest.Header.Set("MCP-Protocol-Version", "2026-07-28")
	callRequest.Header.Set("Mcp-Method", "tools/call")
	callRequest.Header.Set("Mcp-Name", "getHomepage")
	callResponse := httptest.NewRecorder()
	handler.ServeHTTP(callResponse, callRequest)
	if callResponse.Code != http.StatusOK || !strings.Contains(callResponse.Body.String(), "Rechercher dans les dictionnaires") {
		t.Fatalf("MCP tools/call failed: %d %s", callResponse.Code, callResponse.Body.String())
	}
	for _, test := range []struct {
		body, protocol string
		status, code   int
	}{
		{`{"jsonrpc":"2.0","id":1,"method":"initialize"}`, "", http.StatusBadRequest, -32000},
		{`{"jsonrpc":"2.0","method":"tools/list"}`, "2026-07-28", http.StatusBadRequest, -32600},
		{`{"jsonrpc":"2.0","id":1,"method":"unknown","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}`, "2026-07-28", http.StatusNotFound, -32601},
	} {
		request := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(test.body))
		request.Header.Set("Authorization", "Bearer adm_test_token")
		request.Header.Set("MCP-Protocol-Version", test.protocol)
		request.Header.Set("Mcp-Method", "unknown")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != test.status || !strings.Contains(response.Body.String(), `"code":`+strconv.Itoa(test.code)) {
			t.Errorf("MCP validation = %d %s, want status/code %d/%d", response.Code, response.Body.String(), test.status, test.code)
		}
	}
	request := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(requestBody))
	request.Header.Set("MCP-Protocol-Version", "2026-07-28")
	request.Header.Set("Mcp-Method", "tools/list")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized || response.Header().Get("WWW-Authenticate") != "Bearer" {
		t.Fatalf("MCP without bearer token = %d", response.Code)
	}
	request = httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(requestBody))
	request.Header.Set("Authorization", "Bearer adm_test_token")
	request.Header.Set("MCP-Protocol-Version", "2026-07-28")
	request.Header.Set("Mcp-Method", "tools/list")
	request.Header.Set("Origin", "https://untrusted.example")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("MCP untrusted Origin = %d", response.Code)
	}
	request = httptest.NewRequest(http.MethodGet, "/mcp", nil)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusMethodNotAllowed {
		t.Fatalf("MCP GET status = %d", response.Code)
	}
	request = httptest.NewRequest(http.MethodGet, "/server/help/mcp", nil)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "getHomepage") {
		t.Fatalf("MCP help page = %d", response.Code)
	}
	for _, anchor := range []string{"overview", "endpoint", "authentication", "connect", "tools", "limits", "troubleshooting", "project"} {
		if !strings.Contains(response.Body.String(), `id="`+anchor+`"`) {
			t.Errorf("MCP help page is missing #%s", anchor)
		}
	}
	if !strings.Contains(response.Body.String(), `data-copy-target="mcp-endpoint"`) || !strings.Contains(response.Body.String(), `<code id="mcp-endpoint"`) || !strings.Contains(response.Body.String(), "getHomepage") {
		t.Fatal("MCP help page is missing the selectable endpoint, copy control, or live tool list")
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/server/help/mcp", nil)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"enabled":true`) {
		t.Fatalf("MCP help API = %d %s", response.Code, response.Body.String())
	}
	publicServer := testHandler(t)
	publicServer.PublicDomains = []string{"https://dict.example"}
	request = httptest.NewRequest(http.MethodGet, "https://dict.example/api/v1/server/help/mcp", nil)
	response = httptest.NewRecorder()
	publicServer.Handler().ServeHTTP(response, request)
	if !strings.Contains(response.Body.String(), `"url":"https://dict.example/api/v1/server/mcp"`) || !strings.Contains(response.Body.String(), `"aliases":["https://dict.example/api/mcp","https://dict.example/mcp"]`) {
		t.Fatalf("MCP help did not resolve configured public origins: %s", response.Body.String())
	}
}

func TestMCPToolDispatchDoesNotDoubleCountInternalRequest(t *testing.T) {
	server := testHandler(t)
	server.SetOperatorToken("adm_test_token", true)
	handler := server.Handler()
	body := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"getHomepage","arguments":{"lang":"fr"},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}`
	request := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
	request.Header.Set("Authorization", "Bearer adm_test_token")
	request.Header.Set("MCP-Protocol-Version", "2026-07-28")
	request.Header.Set("Mcp-Method", "tools/call")
	request.Header.Set("Mcp-Name", "getHomepage")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("MCP call = %d %s", response.Code, response.Body.String())
	}
	health := httptest.NewRecorder()
	handler.ServeHTTP(health, httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz", nil))
	var snapshot healthResponse
	if err := json.Unmarshal(health.Body.Bytes(), &snapshot); err != nil {
		t.Fatal(err)
	}
	if snapshot.Stats.RequestsTotal != 1 {
		t.Fatalf("requests_total = %d after one MCP HTTP request", snapshot.Stats.RequestsTotal)
	}
}

func TestFrontendHealthRouteNegotiatesHTMLTextAndJSON(t *testing.T) {
	server := testHandler(t)
	handler := server.Handler()
	for _, test := range []struct {
		accept, contentType, body string
	}{
		{"text/html", "text/html", "<h1 class=\"page-title\">dict</h1>"},
		{"text/plain", "text/plain", "Healthy"},
		{"application/json", "application/json", `"status":"healthy"`},
	} {
		request := httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
		request.Header.Set("Accept", test.accept)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusOK || !strings.Contains(response.Header().Get("Content-Type"), test.contentType) || !strings.Contains(response.Body.String(), test.body) {
			t.Errorf("health Accept %q = %d %q %s", test.accept, response.Code, response.Header().Get("Content-Type"), response.Body.String())
		}
	}
	curlResponse := httptest.NewRecorder()
	curlRequest := httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
	curlRequest.Header.Set("User-Agent", "curl/8.0.0")
	curlRequest.Header.Set("Accept", "*/*")
	handler.ServeHTTP(curlResponse, curlRequest)
	if curlResponse.Header().Get("Content-Type") != "text/plain; charset=utf-8" || !strings.Contains(curlResponse.Body.String(), "Healthy") {
		t.Fatalf("curl health negotiation = %d %q %s", curlResponse.Code, curlResponse.Header().Get("Content-Type"), curlResponse.Body.String())
	}
	healthHTML := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
	request.Header.Set("Accept", "text/html")
	handler.ServeHTTP(healthHTML, request)
	for _, marker := range []string{"id=\"health-auto-refresh\"", "data-health-pause", "id=\"countdown\"", "Refresh"} {
		if !strings.Contains(healthHTML.Body.String(), marker) {
			t.Errorf("health page is missing refresh behavior marker %q", marker)
		}
	}
	if !strings.Contains(healthHTML.Body.String(), `id="cookie-consent"`) {
		t.Error("health page is missing the configured consent banner")
	}
	var csrfCookie *http.Cookie
	for _, cookie := range healthHTML.Result().Cookies() {
		if cookie.Name == csrfTokenCookieName {
			csrfCookie = cookie
			break
		}
	}
	if csrfCookie == nil || !strings.Contains(healthHTML.Body.String(), `name="csrf_token" value="`+csrfCookie.Value+`"`) {
		t.Error("health page forms do not contain the issued CSRF cookie token")
	}
	request = httptest.NewRequest(http.MethodGet, "/server/healthz?lang=fr", nil)
	request.Header.Set("Accept", "text/html")
	server.SetHealthDegradedReasons([]string{"server_token_invalid"})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "État du système") || !strings.Contains(response.Body.String(), "Un jeton opérateur mal formé est configuré.") {
		t.Fatalf("localized health page omitted translated status or reason: %d %s", response.Code, response.Body.String())
	}
	for _, footerLink := range []string{
		`href="/server/about"`, `href="/server/privacy"`, `href="/server/terms"`,
		`href="/server/help"`, `href="/server/docs/swagger">API</a>`,
		`href="/server/preferences">Préférences</a>`,
		`href="/server/preferences#language" lang="fr">Français</a>`,
	} {
		if !strings.Contains(response.Body.String(), footerLink) {
			t.Errorf("localized health footer is missing %q", footerLink)
		}
	}
	last := -1
	for index, heading := range []string{"Version", "Exécution", "Fonctionnalités", "État des composants", "Statistiques du serveur"} {
		position := strings.Index(response.Body.String(), fmt.Sprintf("<h2 class=\"section-card-title\" id=\"server-section-heading-%d\">%s</h2>", 29+index, heading))
		if position <= last {
			t.Errorf("health page section %q is missing or out of order", heading)
		}
		last = position
	}
}

func TestHealthPageHeaderUsesConfiguredAppName(t *testing.T) {
	server := testHandler(t)
	server.AppName = "Custom Lexicon"
	handler := server.Handler()

	request := httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
	request.Header.Set("Accept", "text/html")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `class="site-brand" href="/?lang=en">Custom Lexicon</a>`) {
		t.Fatalf("health page header did not use the configured app name: status=%d body=%s", response.Code, response.Body.String())
	}

	request = httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
	request.Header.Set("Accept", "application/json")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"project":{"name":"dict"`) || strings.Contains(response.Body.String(), "Custom Lexicon") {
		t.Fatalf("health API project identity changed with HTML branding: status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestAutodiscoverReturnsOnlyValidatedPublicOrigins(t *testing.T) {
	server := &Server{
		Version:       "1.2.3",
		PublicDomains: []string{"example.test", "other.test", "example.test"},
	}
	handler := server.Handler()
	request := httptest.NewRequest(http.MethodGet, "/api/autodiscover", nil)
	request.Host = "example.test"
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("autodiscover status = %d", response.Code)
	}
	var result struct {
		OK   bool `json:"ok"`
		Data struct {
			Name    string `json:"name"`
			Version string `json:"version"`
			API     struct {
				CurrentVersion string `json:"current_version"`
			} `json:"api"`
			URLs []string `json:"urls"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if !result.OK || result.Data.Name != "dict" || result.Data.Version != "1.2.3" || result.Data.API.CurrentVersion != apiVersion {
		t.Fatalf("unexpected discovery document: %+v", result)
	}
	if strings.Join(result.Data.URLs, ",") != "http://example.test,http://other.test" {
		t.Fatalf("public origins = %#v", result.Data.URLs)
	}

	request = httptest.NewRequest(http.MethodGet, "/api/autodiscover", nil)
	request.Host = "untrusted.example"
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if strings.Contains(response.Body.String(), "untrusted.example") {
		t.Fatalf("unconfigured Host was published: %s", response.Body.String())
	}

	request = httptest.NewRequest(http.MethodGet, "/api/autodiscover", nil)
	request.Host = "private-service.onion"
	server.SetTorHealth(true, true, "healthy", "private-service.onion", false)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if strings.Contains(response.Body.String(), "example.test") || strings.Contains(response.Body.String(), "other.test") {
		t.Fatalf("overlay request exposed clearnet origins: %s", response.Body.String())
	}
}

func TestAutodiscoverPublishesOnlyExplicitlyExposedOverlayAddresses(t *testing.T) {
	const onion = "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion"
	const i2pAddress = "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuv.b32.i2p"
	app := &Server{Version: "1.2.3", PublicDomains: []string{"dict.example.test"}}
	app.SetTorHealth(true, true, "healthy", onion, true)
	app.SetI2PHealth(true, true, "running", i2pAddress, "sam", true)
	request := httptest.NewRequest(http.MethodGet, "/api/autodiscover", nil)
	request.Host = "dict.example.test"
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	var payload struct {
		Data struct {
			Onion string   `json:"onion"`
			I2P   string   `json:"i2p"`
			URLs  []string `json:"urls"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if payload.Data.Onion != onion || payload.Data.I2P != i2pAddress {
		t.Fatalf("exposed overlay addresses = onion %q, I2P %q", payload.Data.Onion, payload.Data.I2P)
	}
	if strings.Contains(strings.Join(payload.Data.URLs, ","), ".onion") || strings.Contains(strings.Join(payload.Data.URLs, ","), ".i2p") {
		t.Fatalf("overlay addresses were included in public origins: %#v", payload.Data.URLs)
	}
	app.SetTorHealth(true, true, "healthy", onion, false)
	app.SetI2PHealth(true, true, "running", i2pAddress, "sam", false)
	response = httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if strings.Contains(response.Body.String(), onion) || strings.Contains(response.Body.String(), i2pAddress) {
		t.Fatalf("disabled overlay exposure leaked an address: %s", response.Body.String())
	}
}

func TestAutodiscoverDoesNotPublishUntrustedHostWithoutDOMAIN(t *testing.T) {
	server := &Server{Version: "1.2.3"}
	request := httptest.NewRequest(http.MethodGet, "/api/autodiscover", nil)
	request.Host = "attacker.example.test"
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), "attacker.example.test") {
		t.Fatalf("untrusted request Host was published: %d %s", response.Code, response.Body.String())
	}
	if !nodeIdentityHost("localhost") || !nodeIdentityHost("127.0.0.1") {
		t.Fatal("loopback node identities were not recognized")
	}
}

func TestCSPConnectSourcesIncludeConfiguredAndLearnedOrigins(t *testing.T) {
	server := testHandler(t)
	server.PublicDomains = []string{"dict.example.test", "https://api.example.test"}
	server.originMu.Lock()
	server.learnedOrigins = map[string]struct{}{"https://proxy.example.test:8443": {}, "javascript:alert(1)": {}}
	server.originMu.Unlock()
	handler := server.Handler()
	for _, path := range []string{"/", "/server/healthz", "/server/docs/graphql", "/server/docs/swagger"} {
		request := httptest.NewRequest(http.MethodGet, path, nil)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		policy := response.Header().Get("Content-Security-Policy")
		for _, source := range []string{"connect-src 'self'", "https://dict.example.test", "https://api.example.test", "https://proxy.example.test:8443"} {
			if !strings.Contains(policy, source) {
				t.Errorf("%s CSP missing %q: %s", path, source, policy)
			}
		}
		for _, directive := range []string{"script-src 'self'", "img-src 'self' data: blob: https:", "font-src 'self' data: https:", "frame-ancestors 'self'", "object-src 'none'"} {
			if !strings.Contains(policy, directive) {
				t.Errorf("%s CSP missing %q: %s", path, directive, policy)
			}
		}
		if strings.Contains(policy, "upgrade-insecure-requests") {
			t.Errorf("plain HTTP %s response requested insecure upgrades: %s", path, policy)
		}
		if strings.Contains(policy, "javascript:") {
			t.Errorf("%s CSP included an invalid learned origin: %s", path, policy)
		}
	}
}

func TestCSPModeDirectivesAndReportingHeadersUseResolvedURL(t *testing.T) {
	server := testHandler(t)
	server.SetCORSSettings(CORSSettings{
		Policy: "*", MinSamples: 3, PublicDomains: []string{"https://dict.example"}, ListenPort: 443, BaseURL: "/dict",
		CSPEnabled: true, CSPMode: "report-only", CSPDirectives: map[string]string{"script-src": "'self' 'nonce-test'"},
		ReportsEnabled: true, ReportsSampleRate: 1, ReportsPerMinute: 60, ReportsBurst: 10,
		NELEnabled: true, NELMaxAge: 2592000, NELSubdomains: true, NELSampleRate: 0.25,
	})
	request := httptest.NewRequest(http.MethodGet, "https://dict.example/dict/", nil)
	request.TLS = &tls.ConnectionState{}
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Header().Get("Content-Security-Policy") != "" {
		t.Fatalf("enforcing CSP was emitted in report-only mode: %q", response.Header().Get("Content-Security-Policy"))
	}
	policy := response.Header().Get("Content-Security-Policy-Report-Only")
	for _, expected := range []string{"script-src 'self' 'nonce-test'", "frame-ancestors 'self' https://dict.example", "form-action 'self' https://dict.example", "report-to default", "report-uri https://dict.example/dict/api/v1/server/reports/csp"} {
		if !strings.Contains(policy, expected) {
			t.Errorf("CSP report-only policy missing %q: %s", expected, policy)
		}
	}
	for _, header := range []string{"default=\"https://dict.example/dict/api/v1/server/reports/default\"", "nel=\"https://dict.example/dict/api/v1/server/reports/nel\""} {
		if !strings.Contains(response.Header().Get("Reporting-Endpoints"), header) {
			t.Errorf("Reporting-Endpoints missing %q: %s", header, response.Header().Get("Reporting-Endpoints"))
		}
	}
	if !strings.Contains(response.Header().Get("Report-To"), `"group":"default"`) || !strings.Contains(response.Header().Get("Report-To"), `"group":"nel"`) {
		t.Errorf("Report-To groups are incomplete: %s", response.Header().Get("Report-To"))
	}
	var nel map[string]any
	if err := json.Unmarshal([]byte(response.Header().Get("NEL")), &nel); err != nil || nel["report_to"] != "nel" || nel["failure_fraction"] != 0.25 {
		t.Errorf("NEL header = %s, parse error %v", response.Header().Get("NEL"), err)
	}

	server.SetCORSSettings(CORSSettings{Policy: "*", MinSamples: 3, CSPEnabled: false, ReportsEnabled: false, NELEnabled: false})
	response = httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	for _, name := range []string{"Content-Security-Policy", "Content-Security-Policy-Report-Only", "Reporting-Endpoints", "Report-To", "NEL"} {
		if value := response.Header().Get(name); value != "" {
			t.Errorf("disabled security reporting header %s = %q", name, value)
		}
	}
}

func TestDevelopmentModeForcesCSPReportOnly(t *testing.T) {
	server := testHandler(t)
	server.SetCORSSettings(CORSSettings{Policy: "*", MinSamples: 1, CSPEnabled: true, CSPMode: "enforce", Development: true})
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/", nil))
	if response.Header().Get("Content-Security-Policy") != "" {
		t.Fatal("development mode emitted enforcing CSP")
	}
	if response.Header().Get("Content-Security-Policy-Report-Only") == "" {
		t.Fatal("development mode omitted report-only CSP")
	}
}

func TestCSPUpgradeInsecureRequestsRequiresHTTPSContext(t *testing.T) {
	server := &Server{}
	request := httptest.NewRequest(http.MethodGet, "http://dict.example.test/", nil)
	if strings.Contains(server.contentSecurityPolicy(request), "upgrade-insecure-requests") {
		t.Fatal("plain HTTP CSP included upgrade-insecure-requests")
	}
	request.TLS = &tls.ConnectionState{}
	if !strings.Contains(server.contentSecurityPolicy(request), "upgrade-insecure-requests") {
		t.Fatal("TLS CSP omitted upgrade-insecure-requests")
	}
	request.TLS = nil
	request.Host = "dict.example.test"
	request.RemoteAddr = "10.0.0.2:1234"
	request.Header.Set("X-Forwarded-Host", "dict.example.test")
	request.Header.Set("X-Forwarded-Proto", "https")
	server.SetCORSSettings(CORSSettings{Policy: "*", TrustedProxies: []string{"10.0.0.2"}, ListenAddress: "10.0.0.1", MinSamples: 1})
	if !strings.Contains(server.contentSecurityPolicy(request), "upgrade-insecure-requests") {
		t.Fatal("trusted HTTPS proxy CSP omitted upgrade-insecure-requests")
	}
	request.Host = "service.onion"
	server.SetTorHealth(true, true, "healthy", "service.onion", false)
	if strings.Contains(server.contentSecurityPolicy(request), "upgrade-insecure-requests") {
		t.Fatal("Tor CSP included upgrade-insecure-requests")
	}
}

func TestMCPOwnOriginUsesConfiguredAndLearnedOrigins(t *testing.T) {
	server := &Server{PublicDomains: []string{"dict.example.test", "www.dict.example.test"}}
	server.SetCORSSettings(CORSSettings{Policy: "*", PublicDomains: server.PublicDomains, ListenPort: 8080, HTTPSListenPort: 8443})
	server.originMu.Lock()
	server.learnedOrigins = map[string]struct{}{"https://proxy.example.test:8443": {}}
	server.originMu.Unlock()
	request := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	request.Host = "attacker.example.test"
	request.Header.Set("Origin", "https://dict.example.test")
	if !server.mcpOriginAllowed(request) {
		t.Fatal("configured DOMAIN origin was rejected")
	}
	request.Header.Set("Origin", "https://preview.dict.example.test")
	if !server.mcpOriginAllowed(request) {
		t.Fatal("inferred wildcard origin was rejected")
	}
	request.Header.Set("Origin", "https://attacker.other.test")
	if server.mcpOriginAllowed(request) {
		t.Fatal("nonmatching suffix was accepted as wildcard origin")
	}
	request.Header.Set("Origin", "http://preview.dict.example.test")
	if server.mcpOriginAllowed(request) {
		t.Fatal("HTTP origin without the listener port was accepted for wildcard")
	}
	request.Header.Set("Origin", "http://preview.dict.example.test:8080")
	if !server.mcpOriginAllowed(request) {
		t.Fatal("wildcard origin matching the direct listener scheme and port was rejected")
	}
	request.Header.Set("Origin", "https://proxy.example.test:8443")
	if !server.mcpOriginAllowed(request) {
		t.Fatal("trusted-proxy learned origin was rejected")
	}
	request.Header.Set("Origin", "https://preview.dict.example.test:8443")
	if !server.mcpOriginAllowed(request) {
		t.Fatal("wildcard origin matching the direct HTTPS listener was rejected")
	}
	request.Header.Set("Origin", "https://attacker.other.test")
	if server.mcpOriginAllowed(request) {
		t.Fatal("request Host was trusted as an own origin")
	}
}

func TestMCPOriginRequiresConfiguredSchemeAndPort(t *testing.T) {
	server := &Server{PublicDomains: []string{"dict.example.test"}}
	server.SetCORSSettings(CORSSettings{Policy: "https://trusted.example.test", PublicDomains: server.PublicDomains, ListenPort: 8080})
	request := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	for _, test := range []struct {
		origin string
		want   bool
	}{
		{"https://dict.example.test", true},
		{"http://dict.example.test:8080", true},
		{"http://dict.example.test", false},
		{"https://dict.example.test:8443", false},
		{"https://trusted.example.test", true},
		{"https://trusted.example.test:8443", false},
	} {
		request.Header.Set("Origin", test.origin)
		if got := server.mcpOriginAllowed(request); got != test.want {
			t.Errorf("mcpOriginAllowed(%q) = %t, want %t", test.origin, got, test.want)
		}
	}
}

func TestMCPOriginUsesNodeIdentityOnlyWithoutConfiguredDomains(t *testing.T) {
	server := &Server{}
	server.SetCORSSettings(CORSSettings{Policy: "*", ListenPort: 8080})
	request := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	request.Header.Set("Origin", "http://localhost:8080")
	if !server.mcpOriginAllowed(request) {
		t.Fatal("node loopback origin was rejected without DOMAIN")
	}
	request.Header.Set("Origin", "https://localhost")
	if server.mcpOriginAllowed(request) {
		t.Fatal("unserved loopback scheme and port were accepted")
	}
}

func TestVersionedAPIRootAndHealthAliasMatchAIContract(t *testing.T) {
	disabledResponse := httptest.NewRecorder()
	testHandler(t).Handler().ServeHTTP(disabledResponse, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if disabledResponse.Code != http.StatusNotFound {
		t.Fatalf("disabled root health alias = %d, want 404", disabledResponse.Code)
	}
	server := testHandler(t)
	server.HealthzRootEnabled = true
	handler := server.Handler()
	request := httptest.NewRequest(http.MethodGet, "/api/v1", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"current_version":"v1"`) {
		t.Fatalf("versioned API root did not return discovery: %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/", nil)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusMovedPermanently || response.Header().Get("Location") != "/api/v1" {
		t.Fatalf("versioned API root slash normalization = %d %q", response.Code, response.Header().Get("Location"))
	}
	request = httptest.NewRequest(http.MethodGet, "/api/healthz", nil)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"status":"healthy"`) {
		t.Fatalf("unversioned health alias = %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodGet, "/healthz", nil)
	request.Header.Set("Accept", "text/html")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Header().Get("Content-Type"), "text/html") || !strings.Contains(response.Body.String(), "<h1 class=\"page-title\">dict</h1>") {
		t.Fatalf("frontend health alias = %d %s", response.Code, response.Body.String())
	}
}

func TestSourceArchiveRouteReturnsOriginalBytes(t *testing.T) {
	server := testHandler(t)
	request := httptest.NewRequest("GET", "/api/v1/sources/freedict-eng-fra-0.1.6/archive", nil)
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != 200 {
		t.Fatalf("status = %d", response.Code)
	}
	if response.Header().Get("Content-Type") != "application/x-xz" {
		t.Fatalf("content type = %q", response.Header().Get("Content-Type"))
	}
	if len(response.Body.Bytes()) == 0 {
		t.Fatal("source archive response is empty")
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/sources/apertium-eng-70255f5324992ed14922a3cc6d194581cd9145e6/archive", nil)
	response = httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "application/gzip" ||
		response.Header().Get("Content-Disposition") != `attachment; filename="apertium-eng-70255f5324992ed14922a3cc6d194581cd9145e6.tar.gz"` || len(response.Body.Bytes()) != 1217094 {
		t.Fatalf("Apertium archive response = %d %q %q (%d bytes)", response.Code, response.Header().Get("Content-Type"), response.Header().Get("Content-Disposition"), response.Body.Len())
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/sources/apertium-por-ef7d280f1e16b4ec5727418d04e2f9f9a3e71620/archive", nil)
	response = httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	archiveHash := sha512.Sum512(response.Body.Bytes())
	if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "application/gzip" ||
		response.Header().Get("Content-Disposition") != `attachment; filename="apertium-por-ef7d280f1e16b4ec5727418d04e2f9f9a3e71620.tar.gz"` ||
		hex.EncodeToString(archiveHash[:]) != "e2af7b76acee64d80504d21657ae245bf442160a893085ab457f70eee0e3eeade6e8455d4bd62e2ad3ee4d5a9d20e63947851e08957976abeda5bbe83c9ea11c" {
		t.Fatalf("Apertium Portuguese archive response = %d %q %q sha512=%s", response.Code, response.Header().Get("Content-Type"), response.Header().Get("Content-Disposition"), hex.EncodeToString(archiveHash[:]))
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/sources/apertium-fra-90591e9234ccb95e6087f169eac2a793d2ff19d3/archive", nil)
	response = httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	archiveHash = sha512.Sum512(response.Body.Bytes())
	if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "application/gzip" ||
		response.Header().Get("Content-Disposition") != `attachment; filename="apertium-fra-90591e9234ccb95e6087f169eac2a793d2ff19d3.tar.gz"` ||
		hex.EncodeToString(archiveHash[:]) != "eaeb46fe190449b9c1e903baad0f7b4f653ef37af9366fafff03d7bf4b320e1ae9e07627481efb10909f86e83caa52fc7347094647463d8a0a04984b67cf3455" {
		t.Fatalf("Apertium French archive response = %d %q %q sha512=%s", response.Code, response.Header().Get("Content-Type"), response.Header().Get("Content-Disposition"), hex.EncodeToString(archiveHash[:]))
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/sources/apertium-ara-e60e50b7dbf59668290c4e63ae3ccb5a374e544c/archive", nil)
	response = httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	archiveHash = sha512.Sum512(response.Body.Bytes())
	if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "application/gzip" ||
		response.Header().Get("Content-Disposition") != `attachment; filename="apertium-ara-e60e50b7dbf59668290c4e63ae3ccb5a374e544c.tar.gz"` ||
		hex.EncodeToString(archiveHash[:]) != "f3fac7a0d72b0ac96c49ba49e24c521a14bee27c78f3ba7e524d52dad079ff00408b6cf376c604d1dd2caa50f88522b2dec6a57e29094115ce60f4d28e8b11f3" {
		t.Fatalf("Apertium Arabic archive response = %d %q %q sha512=%s", response.Code, response.Header().Get("Content-Type"), response.Header().Get("Content-Disposition"), hex.EncodeToString(archiveHash[:]))
	}
}

func TestSourcePageShowsEditionContributorAttribution(t *testing.T) {
	server := testHandler(t)
	request := httptest.NewRequest("GET", "/dictionaries/cat-eng/source", nil)
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != 200 {
		t.Fatalf("status = %d", response.Code)
	}
	if !strings.Contains(response.Body.String(), "Maintainer: Karl Bartel") {
		t.Fatal("source page does not show the edition contributor attribution")
	}
}

func TestPolicyAndContactPagesRenderConfiguredContentSafely(t *testing.T) {
	app := testHandler(t)
	app.SetPageSettings(PageSettings{
		OperatorContent: map[string]OperatorContent{
			"privacy": {Format: "txt", Body: "<script>unsafe</script>"},
			"terms":   {Format: "txt", Body: "<b>operator terms</b>"},
		},
		ContactName:     "Dictionary Operator",
		ContactEmail:    "operator@example.test",
		ContactDPOEmail: "privacy@example.test",
		ContactDPOName:  "Privacy Office",
		DataSold:        true,
		StoredOnServer:  true,
		Retention:       "30 days",
		Sharing:         []PrivacySharing{{Condition: "lookup terms", When: "shared with host"}},
		ThirdParty:      []PrivacyThirdPartyService{{Name: "Example", Purpose: "Dictionary lookups", DataSent: "request IP"}},
	})
	handler := app.Handler()
	for _, check := range []struct{ path, content string }{
		{"/server/privacy", "&lt;script&gt;unsafe&lt;/script&gt;"},
		{"/server/privacy", "30 days"},
		{"/server/privacy", "personal-data sales are enabled"},
		{"/server/privacy", "Personal data may be stored on this server."},
		{"/server/privacy", "lookup terms: shared with host"},
		{"/server/privacy", "Essential cookies"},
		{"/server/privacy", "Example"},
		{"/server/privacy", "request IP"},
		{"/server/privacy", `mailto:privacy@example.test`},
		{"/server/terms", "&lt;b&gt;operator terms&lt;/b&gt;"},
		{"/server/contact", "This form is only for security reports"},
		{"/server/contact", `mailto:operator@example.test`},
	} {
		request := httptest.NewRequest("GET", check.path, nil)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != 200 {
			t.Errorf("%s status = %d", check.path, response.Code)
		}
		if !strings.Contains(response.Body.String(), check.content) {
			t.Errorf("%s response does not contain %q", check.path, check.content)
		}
	}
	app.SetPageSettings(PageSettings{OperatorContent: map[string]OperatorContent{"terms": {Format: "txt", Body: "updated operator terms"}}})
	request := httptest.NewRequest("GET", "/server/terms", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if !strings.Contains(response.Body.String(), "updated operator terms") {
		t.Fatal("updated policy settings were not used by the existing handler")
	}
}

func TestPolicyAndContactPagesHaveUsefulDefaults(t *testing.T) {
	app := testHandler(t)
	app.AppName = "Lexical"
	handler := app.Handler()
	for _, check := range []struct{ path, content string }{
		{"/server/privacy?lang=fr", "Données collectées"},
		{"/server/terms", "<h2>Acceptance</h2>"},
		{"/server/terms", "Using Lexical means accepting these terms."},
		{"/server/terms", "<h2>Acceptable use</h2>"},
		{"/server/terms", "<h2>Liability</h2>"},
		{"/server/terms", "<h2>Changes</h2>"},
		{"/server/terms", "<h2>Governing law</h2>"},
		{"/server/terms", "laws of the United States"},
		{"/server/contact", "This form is only for security reports"},
	} {
		request := httptest.NewRequest("GET", check.path, nil)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != 200 || !strings.Contains(response.Body.String(), check.content) {
			t.Errorf("%s status/body did not contain %q", check.path, check.content)
		}
	}
	request := httptest.NewRequest("GET", "/api/v1/server/terms", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("terms API status = %d", response.Code)
	}
	var payload pageContentResponse
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode terms API response: %v", err)
	}
	wantTitles := []string{"Acceptance", "Acceptable use", "Liability", "Changes", "Governing law"}
	if !payload.OK || len(payload.Data.Sections) != len(wantTitles) {
		t.Fatalf("terms API sections = %#v", payload.Data.Sections)
	}
	for i, title := range wantTitles {
		if payload.Data.Sections[i].Title != title {
			t.Errorf("terms API section %d title = %q, want %q", i, payload.Data.Sections[i].Title, title)
		}
	}
	if !strings.Contains(payload.Data.Sections[0].Paragraphs[0], "Using Lexical") {
		t.Errorf("terms API acceptance did not substitute app name: %q", payload.Data.Sections[0].Paragraphs[0])
	}
}

func TestContactPageIsNoindexAndNotLinkedFromSharedFooters(t *testing.T) {
	handler := contactTestHandler(t).Handler()
	for _, path := range []string{"/server/contact", "/api/v1/server/contact", "/", "/server/about", "/server/privacy", "/server/terms"} {
		request := httptest.NewRequest(http.MethodGet, path, nil)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("%s status = %d", path, response.Code)
		}
		if strings.Contains(response.Body.String(), `href="/server/contact"`) {
			t.Errorf("%s publicly links to the contact form", path)
		}
		if path == "/server/contact" || path == "/api/v1/server/contact" {
			if got := response.Header().Get("X-Robots-Tag"); got != "noindex, nofollow" {
				t.Errorf("%s X-Robots-Tag = %q", path, got)
			}
		}
		if path == "/server/contact" {
			if !strings.Contains(response.Body.String(), `<meta name="robots" content="noindex,nofollow">`) {
				t.Error("contact page lacks its noindex metadata")
			}
		}
	}
}

func TestDisabledContactPageReturnsNotFoundForHTMLAndAPI(t *testing.T) {
	app := contactTestHandler(t)
	app.SetPageSettings(PageSettings{ContactDisabled: true})
	for _, path := range []string{"/server/contact", "/api/v1/server/contact"} {
		request := httptest.NewRequest(http.MethodGet, path, nil)
		response := httptest.NewRecorder()
		app.Handler().ServeHTTP(response, request)
		if response.Code != http.StatusNotFound {
			t.Errorf("%s status = %d, want %d", path, response.Code, http.StatusNotFound)
		}
		if path == "/api/v1/server/contact" && !strings.Contains(response.Body.String(), `"error":"NOT_FOUND"`) {
			t.Errorf("API response does not use the canonical not-found error: %s", response.Body.String())
		}
	}
}

func TestContactChooserAndAbuseFormRenderOnlyTheirOwnFields(t *testing.T) {
	handler := contactTestHandler(t).Handler()
	chooser := httptest.NewRecorder()
	handler.ServeHTTP(chooser, httptest.NewRequest(http.MethodGet, "/server/contact", nil))
	if chooser.Code != http.StatusOK {
		t.Fatalf("contact chooser status = %d", chooser.Code)
	}
	mainStart := strings.Index(chooser.Body.String(), `<main id="main-content"`)
	mainEnd := strings.Index(chooser.Body.String(), `</main>`)
	if mainStart < 0 || mainEnd <= mainStart {
		t.Fatal("contact chooser main element is missing")
	}
	main := chooser.Body.String()[mainStart:mainEnd]
	if strings.Contains(main, `name="type"`) || strings.Contains(main, `name="captcha_answer"`) {
		t.Fatalf("contact chooser rendered form inputs: %s", main)
	}
	for _, formType := range []string{"abuse", "dmca", "privacy"} {
		if !strings.Contains(main, "/server/contact?type="+formType) {
			t.Errorf("contact chooser is missing %s", formType)
		}
	}

	abuse := httptest.NewRecorder()
	handler.ServeHTTP(abuse, httptest.NewRequest(http.MethodGet, "/server/contact?type=abuse", nil))
	if abuse.Code != http.StatusOK {
		t.Fatalf("abuse form status = %d", abuse.Code)
	}
	body := abuse.Body.String()
	for _, expected := range []string{`name="reported_url"`, `name="reason"`, `name="captcha_id"`, `name="captcha_answer"`, `name="website"`} {
		if !strings.Contains(body, expected) {
			t.Errorf("abuse form is missing %s", expected)
		}
	}
	for _, excluded := range []string{`name="copyrighted_work"`, `name="request_kind"`, `name="good_faith"`} {
		if strings.Contains(body, excluded) {
			t.Errorf("abuse form rendered field from another type: %s", excluded)
		}
	}
}

func TestContactChooserPublishesOnlyTheAbuseOrGeneralEmail(t *testing.T) {
	for _, test := range []struct {
		name     string
		settings PageSettings
		want     string
		omit     []string
	}{
		{
			name: "abuse address takes precedence",
			settings: PageSettings{
				ContactAbuseEmail: "abuse@example.test",
				ContactEmail:      "general@example.test",
				ContactAdminEmail: "admin@example.test",
			},
			want: "mailto:abuse@example.test",
			omit: []string{"general@example.test", "admin@example.test"},
		},
		{
			name: "general address is the fallback",
			settings: PageSettings{
				ContactEmail:      "general@example.test",
				ContactAdminEmail: "admin@example.test",
			},
			want: "mailto:general@example.test",
			omit: []string{"admin@example.test"},
		},
		{
			name: "admin address is never public",
			settings: PageSettings{
				ContactAdminEmail: "admin@example.test",
			},
			omit: []string{"admin@example.test"},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			app := contactTestHandler(t)
			app.SetPageSettings(test.settings)
			response := httptest.NewRecorder()
			app.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/server/contact", nil))
			if response.Code != http.StatusOK {
				t.Fatalf("contact chooser status = %d", response.Code)
			}
			body := response.Body.String()
			if test.want != "" && !strings.Contains(body, test.want) {
				t.Errorf("contact chooser does not contain public address %q", test.want)
			}
			for _, value := range test.omit {
				if strings.Contains(body, value) {
					t.Errorf("contact chooser exposed private or lower-priority address %q", value)
				}
			}
		})
	}
}

func TestPublicPageAPIAndGraphQLShareLocalizedPageData(t *testing.T) {
	app := testHandler(t)
	app.SetPageSettings(PageSettings{
		OperatorContent: map[string]OperatorContent{"privacy": {Format: "txt", Body: "Operator privacy text"}},
		ContactName:     "Dictionary Operator",
		ContactEmail:    "operator@example.test",
	})
	handler := app.Handler()
	for _, name := range []string{"about", "help", "privacy", "terms"} {
		request := httptest.NewRequest("GET", "/api/v1/server/"+name, nil)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"page":"`+name+`"`) {
			t.Errorf("%s page API returned %d: %s", name, response.Code, response.Body.String())
		}
	}
	request := httptest.NewRequest("GET", "/api/v1/server/privacy?lang=fr", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("page API status = %d: %s", response.Code, response.Body.String())
	}
	for _, content := range []string{"\"page\":\"privacy\"", "Données collectées", "Operator privacy text"} {
		if !strings.Contains(response.Body.String(), content) {
			t.Errorf("page API response is missing %q", content)
		}
	}
	request = httptest.NewRequest("GET", "/api/v1/server/graphql?query=%7B%20contactPage%20%7B%20page%20%7D%20%7D", nil)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"code":"VALIDATION_FAILED"`) || strings.Contains(response.Body.String(), `"contactPage":`) {
		t.Fatalf("GraphQL exposed a stateful contact read: %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest("GET", "/api/v1/server/graphql?query=%7B%20privacyPage(lang%3A%20%22fr%22)%20%7B%20title%20%7D%20%7D", nil)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Confidentialité") {
		t.Fatalf("GraphQL lang argument was not applied: %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest("GET", "/api/v1/server/swagger", nil)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if !strings.Contains(response.Body.String(), "/api/v1/server/about") || !strings.Contains(response.Body.String(), "/api/v1/server/contact") || !strings.Contains(response.Body.String(), "PublicPage") {
		t.Fatal("OpenAPI does not describe the public page resource")
	}
}

func TestLexicalAPISuccessUsesCanonicalEnvelopeAndGroupShape(t *testing.T) {
	handler := testHandler(t).Handler()
	for _, path := range []string{
		"/api/v1/dictionaries?language=en",
		"/api/v1/definitions?database=eng-fra&term=to",
		"/api/v1/matches?database=eng-fra&term=to&strategy=exact",
		"/api/v1/entries?database=eng-fra&headword=to",
	} {
		request := httptest.NewRequest(http.MethodGet, path, nil)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		var envelope struct {
			OK         bool            `json:"ok"`
			Data       json.RawMessage `json:"data"`
			Pagination struct {
				Page  int `json:"page"`
				Limit int `json:"limit"`
				Total int `json:"total"`
				Pages int `json:"pages"`
			} `json:"pagination"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
			t.Fatalf("%s response is not an envelope: %v", path, err)
		}
		if response.Code != http.StatusOK || !envelope.OK || len(envelope.Data) == 0 || envelope.Pagination.Page != 1 || envelope.Pagination.Limit != 250 || envelope.Pagination.Total == 0 || envelope.Pagination.Pages == 0 {
			t.Errorf("%s response = %d %s", path, response.Code, response.Body.String())
		}
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/dictionaries", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if !strings.Contains(response.Body.String(), `"attribution"`) || !strings.Contains(response.Body.String(), `"archive_url"`) || strings.Contains(response.Body.String(), `"checksums"`) || strings.Contains(response.Body.String(), `"source_archive"`) {
		t.Fatalf("dictionary API returned an incomplete or internal schema: %s", response.Body.String())
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/matches?database=eng-fra&term=to&strategy=exact", nil)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if !strings.Contains(response.Body.String(), `"database":"eng-fra"`) || !strings.Contains(response.Body.String(), `"matches":[`) {
		t.Fatalf("MATCH results are not grouped like the GraphQL field: %s", response.Body.String())
	}
}

func TestDictionaryAPIUsesStandardPagination(t *testing.T) {
	handler := testHandler(t).Handler()
	request := httptest.NewRequest(http.MethodGet, "/api/v1/dictionaries?limit=1", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	var first struct {
		Data       []dictionaryResponse `json:"data"`
		Pagination struct {
			Page  int `json:"page"`
			Limit int `json:"limit"`
			Total int `json:"total"`
			Pages int `json:"pages"`
		} `json:"pagination"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &first); err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusOK || len(first.Data) != 1 || first.Pagination.Page != 1 || first.Pagination.Limit != 1 || first.Pagination.Total < 2 || first.Pagination.Pages != first.Pagination.Total {
		t.Fatalf("first dictionary page = %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/dictionaries?page=2&limit=1", nil)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	var second struct {
		Data []dictionaryResponse `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &second); err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusOK || len(second.Data) != 1 || first.Data[0].Key == second.Data[0].Key {
		t.Fatalf("second dictionary page = %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/dictionaries?sort=key&order=desc&limit=1", nil)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	var descending struct {
		Data []dictionaryResponse `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &descending); err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusOK || len(descending.Data) != 1 || descending.Data[0].Key <= first.Data[0].Key {
		t.Fatalf("descending dictionary sort = %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/dictionaries?order=desc", nil)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnprocessableEntity || !strings.Contains(response.Body.String(), `"error":"VALIDATION_FAILED"`) {
		t.Fatalf("invalid sort response = %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/dictionaries?limit=251", nil)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnprocessableEntity || !strings.Contains(response.Body.String(), `"error":"VALIDATION_FAILED"`) || !strings.Contains(response.Body.String(), "between 1 and 250") {
		t.Fatalf("invalid pagination response = %d %s", response.Code, response.Body.String())
	}
}

func TestLexicalAPIPlainTextAliasesAndNegotiation(t *testing.T) {
	handler := testHandler(t).Handler()
	for _, test := range []struct {
		path   string
		accept string
		want   string
	}{
		{"/api/v1/dictionaries.txt", "application/json", "text/plain"},
		{"/api/v1/dictionaries", "text/plain", "text/plain"},
		{"/api/v1/dictionaries", "application/json", "application/json"},
		{"/api/v1/definitions.txt?term=to&database=eng-fra", "", "text/plain"},
		{"/api/v1/matches.txt?term=to&database=eng-fra", "", "text/plain"},
		{"/api/v1/entries.txt?headword=to&database=eng-fra", "", "text/plain"},
	} {
		request := httptest.NewRequest(http.MethodGet, test.path, nil)
		if test.accept != "" {
			request.Header.Set("Accept", test.accept)
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusOK || !strings.HasPrefix(response.Header().Get("Content-Type"), test.want) {
			t.Errorf("GET %s = %d, %q; want status 200 and %s", test.path, response.Code, response.Header().Get("Content-Type"), test.want)
		}
		if test.want == "text/plain" && !strings.HasPrefix(response.Body.String(), "OK: ") {
			t.Errorf("GET %s text body = %q", test.path, response.Body.String())
		}
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/definitions.txt", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnprocessableEntity || !strings.HasPrefix(response.Body.String(), "ERROR: VALIDATION_FAILED: ") {
		t.Fatalf("text error = %d %q", response.Code, response.Body.String())
	}
}

func TestTextSerializerUsesReturnedCountAndScalarListLayout(t *testing.T) {
	response := httptest.NewRecorder()
	writeTextList(response, []int{7, 8})
	if got, want := response.Body.String(), "OK: 2 items found\n7\n8\n"; got != want {
		t.Fatalf("scalar list output = %q, want %q", got, want)
	}

	response = httptest.NewRecorder()
	writeTextList(response, []string{})
	if got, want := response.Body.String(), "OK: 0 items found\n"; got != want {
		t.Fatalf("empty list output = %q, want %q", got, want)
	}

	type stats struct {
		Requests24h int `json:"requests_24h"`
	}
	type item struct {
		Name      string   `json:"name"`
		Stats     stats    `json:"stats"`
		Languages []string `json:"languages"`
	}
	response = httptest.NewRecorder()
	writeTextList(response, []item{{Name: "first", Stats: stats{Requests24h: 4}, Languages: []string{"en", "fr"}}, {Name: "second", Stats: stats{Requests24h: 9}, Languages: []string{"de"}}})
	want := "OK: 2 items found\nname: first\nstats.requests_24h: 4\nlanguages: en, fr\n\nname: second\nstats.requests_24h: 9\nlanguages: de\n"
	if got := response.Body.String(); got != want {
		t.Fatalf("object list output = %q, want %q", got, want)
	}
}

func TestAPIContentNegotiationCoversJSONAPIAndKeepsBinaryErrors(t *testing.T) {
	handler := testHandler(t).Handler()
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/about", nil)
	request.Header.Set("Accept", "text/plain")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.HasPrefix(response.Header().Get("Content-Type"), "text/plain") || !strings.HasPrefix(response.Body.String(), "OK: Retrieved successfully\n") {
		t.Fatalf("about text response = %d %q %q", response.Code, response.Header().Get("Content-Type"), response.Body.String())
	}

	request = httptest.NewRequest(http.MethodGet, "/api/v1/homepage.txt", nil)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.HasPrefix(response.Header().Get("Content-Type"), "text/plain") || !strings.Contains(response.Body.String(), "title:") {
		t.Fatalf("homepage text alias = %d %q %q", response.Code, response.Header().Get("Content-Type"), response.Body.String())
	}

	request = httptest.NewRequest(http.MethodGet, "/api/v1/server/about", nil)
	request.Header.Set("Accept", "application/json;q=0.1, text/plain;q=1")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.HasPrefix(response.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("explicit JSON priority = %d %q", response.Code, response.Header().Get("Content-Type"))
	}

	request = httptest.NewRequest(http.MethodGet, "/api/v1/server/help/mcp.txt", nil)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.HasPrefix(response.Header().Get("Content-Type"), "text/plain") || !strings.Contains(response.Body.String(), "enabled:") {
		t.Fatalf("MCP help text alias = %d %q %q", response.Code, response.Header().Get("Content-Type"), response.Body.String())
	}

	request = httptest.NewRequest(http.MethodGet, "/api/v1/sources/unknown/archive.txt", nil)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusNotFound || !strings.HasPrefix(response.Header().Get("Content-Type"), "text/plain") {
		t.Fatalf("binary text alias = %d %q %q", response.Code, response.Header().Get("Content-Type"), response.Body.String())
	}
}

func TestOpenAPIDocumentsGeneratedTextAPIForms(t *testing.T) {
	document := testHandler(t).openapiDocument()
	paths := document["paths"].(map[string]interface{})
	for _, path := range []string{"/api/v1/homepage.txt", "/api/v1/server/about.txt", "/api/v1/server/help/mcp.txt"} {
		pathItem, ok := paths[path].(map[string]interface{})
		if !ok {
			t.Fatalf("OpenAPI path %s is missing", path)
		}
		operation, ok := pathItem["get"].(map[string]interface{})
		if !ok {
			t.Fatalf("OpenAPI GET operation %s is missing", path)
		}
		responses := operation["responses"].(map[string]interface{})
		response := responses["200"].(map[string]interface{})
		content := response["content"].(map[string]interface{})
		if content["text/plain"] == nil {
			t.Errorf("OpenAPI text alias %s does not document text/plain", path)
		}
	}
	canonical := paths["/api/v1/dictionaries"].(map[string]interface{})["get"].(map[string]interface{})
	response := canonical["responses"].(map[string]interface{})["200"].(map[string]interface{})
	content := response["content"].(map[string]interface{})
	if content["application/json"] == nil || content["text/plain"] == nil {
		t.Fatalf("canonical API response formats = %#v", content)
	}
}

func TestOpenAPIOperationIDsAreUniqueAndPresent(t *testing.T) {
	document := testHandler(t).openapiDocument()
	paths, ok := document["paths"].(map[string]interface{})
	if !ok {
		t.Fatal("OpenAPI document has no paths object")
	}
	seen := make(map[string]string)
	for path, rawPathItem := range paths {
		pathItem, ok := rawPathItem.(map[string]interface{})
		if !ok {
			t.Errorf("OpenAPI path %s is not an object", path)
			continue
		}
		for method, rawOperation := range pathItem {
			if !slices.Contains([]string{"get", "post", "put", "patch", "delete"}, method) {
				continue
			}
			operation, ok := rawOperation.(map[string]interface{})
			if !ok {
				t.Errorf("OpenAPI operation %s %s is not an object", strings.ToUpper(method), path)
				continue
			}
			operationID, ok := operation["operationId"].(string)
			if !ok || strings.TrimSpace(operationID) == "" {
				t.Errorf("OpenAPI operation %s %s has no operationId", strings.ToUpper(method), path)
				continue
			}
			location := strings.ToUpper(method) + " " + path
			if previous, exists := seen[operationID]; exists {
				t.Errorf("OpenAPI operationId %q is shared by %s and %s", operationID, previous, location)
				continue
			}
			seen[operationID] = location
		}
	}
}

func TestLLMSTextRoutesListCurrentPublicAPI(t *testing.T) {
	server := testHandler(t)
	server.PublicDomains = []string{"https://dict.example.test"}
	handler := server.Handler()
	var bodies []string
	for _, path := range []string{"/llms.txt", "/.well-known/llms.txt"} {
		request := httptest.NewRequest(http.MethodGet, path, nil)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "text/plain; charset=utf-8" {
			t.Fatalf("GET %s = %d %q", path, response.Code, response.Header().Get("Content-Type"))
		}
		bodies = append(bodies, response.Body.String())
	}
	if bodies[0] != bodies[1] {
		t.Fatal("llms.txt aliases returned different documents")
	}
	for _, expected := range []string{
		"Base URL: https://dict.example.test/api/v1",
		"- GET https://dict.example.test/api/v1/dictionaries.txt - List dictionaries and source licenses as plain text",
		"- POST https://dict.example.test/api/v1/server/mcp - Call the authenticated Model Context Protocol endpoint (Bearer token required)",
		"- GET https://dict.example.test/server/healthz - Health check",
	} {
		if !strings.Contains(bodies[0], expected) {
			t.Errorf("llms.txt is missing %q", expected)
		}
	}
	if strings.Contains(bodies[0], "/sources/{source}/archive.txt") || strings.Contains(bodies[0], "adm_") || strings.Contains(bodies[0], "/metrics") || strings.Contains(bodies[0], ".txt.txt") {
		t.Fatalf("llms.txt advertises excluded or sensitive data: %s", bodies[0])
	}
}

func TestLLMSHonorsSchemaAndCustomSectionSettings(t *testing.T) {
	server := testHandler(t)
	server.SetPageSettings(PageSettings{ContactEmail: "api@example.test"})
	server.SetLLMSSettings(LLMSSettings{
		IncludeEndpoints: false,
		IncludeSchemas:   true,
		SecurityEmail:    "security@example.test",
		CustomSections: []LLMSCustomSection{
			{Title: "Operator notes", Content: "<b>safe</b> [blocked](javascript:alert(1)) [docs](https://example.test/docs)"},
			{Title: "", Content: "invalid"},
		},
	})
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/llms.txt", nil))
	body := response.Body.String()
	for _, required := range []string{"API issues: api@example.test", "Security: security@example.test", "## Operator notes", "&lt;b&gt;safe&lt;/b&gt; blocked [docs](https://example.test/docs)"} {
		if !strings.Contains(body, required) {
			t.Errorf("llms custom settings response is missing %q", required)
		}
	}
	if strings.Contains(body, "## Endpoints") || strings.Contains(body, "Schema:") || strings.Contains(body, "javascript:") {
		t.Fatalf("llms settings response ignored a privacy or content setting: %s", body)
	}
}

func TestRouteRegistryMountsRoutesAndMatchesOpenAPI(t *testing.T) {
	server := testHandler(t)
	server.DebugEnabled = true
	server.SetOperatorToken("operator-test-token", true)
	handler := server.Handler()
	registry := server.currentRouteRegistry()
	if registry == nil {
		t.Fatal("server route registry is nil")
	}
	document := server.openapiDocument()
	paths := document["paths"].(map[string]interface{})
	for _, route := range registry.Routes() {
		if route.Kind == "internal" && route.Listed {
			t.Errorf("internal route %s is listed", route.Path)
		}
		if route.Kind != "api" {
			continue
		}
		if route.Listed && route.Binary == "" && !strings.HasSuffix(route.Path, ".txt") && !protocolAPIPath(route.Path) && route.OperationID != "postBrowserReport" && route.OperationID != "getVersionedOpenAPI" && route.OperationID != "getOpenAPIAlias" && route.Response == nil {
			t.Errorf("listed API route %s has no response model in the route registry", route.Path)
		}
		if strings.HasSuffix(route.Path, ".txt") {
			base, found := registry.Find(http.MethodGet, strings.TrimSuffix(route.Path, ".txt"))
			if found && reflect.TypeOf(base.PathParams) != reflect.TypeOf(route.PathParams) {
				t.Errorf("text alias %s does not inherit its source route path parameters", route.Path)
			}
			if found && reflect.ValueOf(base.Handler).Pointer() == reflect.ValueOf(route.Handler).Pointer() && (reflect.TypeOf(base.Request) != reflect.TypeOf(route.Request) || reflect.TypeOf(base.Response) != reflect.TypeOf(route.Response) || base.Primary != route.Primary || base.Message != route.Message) {
				t.Errorf("text alias %s does not inherit its source route contract", route.Path)
			}
		}
		if route.Binary != "" {
			binaryOperation := paths[route.Path].(map[string]interface{})[strings.ToLower(route.Method)].(map[string]interface{})
			binaryResponse := binaryOperation["responses"].(map[string]interface{})["200"].(map[string]interface{})
			binaryContent := binaryResponse["content"].(map[string]interface{})
			media, exists := binaryContent[route.Binary].(map[string]interface{})
			if !exists || media["schema"].(map[string]interface{})["format"] != "binary" {
				t.Errorf("binary route %s OpenAPI response does not match declared media type %q", route.Path, route.Binary)
			}
		}
		if strings.Contains(route.Path, "/dictionaries") || strings.Contains(route.Path, "/definitions") || strings.Contains(route.Path, "/matches") || strings.Contains(route.Path, "/entries") {
			if route.Request == nil || route.Response == nil {
				t.Errorf("dictionary route %s has no request or response model", route.Path)
			}
		}
		pathItem, ok := paths[route.Path].(map[string]interface{})
		if !ok {
			t.Errorf("registered API route %s is missing from OpenAPI", route.Path)
			continue
		}
		operation, ok := pathItem[strings.ToLower(route.Method)].(map[string]interface{})
		if !ok || operation["operationId"] != route.OperationID {
			t.Errorf("OpenAPI operation %s %s does not match route registry operation %q", route.Method, route.Path, route.OperationID)
			continue
		}
		if route.Response != nil && route.Binary == "" && !strings.HasSuffix(route.Path, ".txt") {
			responses, _ := operation["responses"].(map[string]interface{})
			success, _ := responses["200"].(map[string]interface{})
			content, _ := success["content"].(map[string]interface{})
			jsonContent, _ := content["application/json"].(map[string]interface{})
			schema, _ := jsonContent["schema"].(map[string]interface{})
			want := openAPISchemaForType(reflect.TypeOf(route.Response))
			if !reflect.DeepEqual(schema, want) {
				t.Errorf("OpenAPI %s %s response schema does not derive from the route response model", route.Method, route.Path)
			}
		}
	}
	definitionOperation := paths["/api/v1/definitions"].(map[string]interface{})["get"].(map[string]interface{})
	parameters, ok := definitionOperation["parameters"].([]map[string]interface{})
	if !ok {
		t.Fatal("definition request parameters were not generated from its route model")
	}
	parameterByName := make(map[string]map[string]interface{}, len(parameters))
	for _, parameter := range parameters {
		parameterByName[parameter["name"].(string)] = parameter
	}
	termParameter := parameterByName["term"]
	if termParameter == nil || termParameter["required"] != true || termParameter["in"] != "query" || termParameter["description"] == nil {
		t.Fatal("definition term parameter does not match its required query model")
	}
	response := definitionOperation["responses"].(map[string]interface{})["200"].(map[string]interface{})
	responseSchema := response["content"].(map[string]interface{})["application/json"].(map[string]interface{})["schema"].(map[string]interface{})
	responseProperties := responseSchema["properties"].(map[string]interface{})
	if responseProperties["ok"] == nil || responseProperties["data"] == nil || responseProperties["pagination"] == nil {
		t.Fatal("definition response schema does not match its route response model")
	}
	aboutOperation := paths["/api/v1/server/about"].(map[string]interface{})["get"].(map[string]interface{})
	aboutParameters, ok := aboutOperation["parameters"].([]map[string]interface{})
	if !ok || len(aboutParameters) != 1 || aboutParameters[0]["name"] != "lang" || aboutParameters[0]["required"] != false {
		t.Fatal("localized page language parameter does not match its route model")
	}
	aboutResponse := aboutOperation["responses"].(map[string]interface{})["200"].(map[string]interface{})
	aboutSchema := aboutResponse["content"].(map[string]interface{})["application/json"].(map[string]interface{})["schema"].(map[string]interface{})
	aboutData := aboutSchema["properties"].(map[string]interface{})["data"].(map[string]interface{})
	for _, field := range []string{"page", "title", "sections", "sources"} {
		if aboutData["properties"].(map[string]interface{})[field] == nil {
			t.Errorf("localized page response schema is missing %q", field)
		}
	}
	discoveryOperation := paths["/api/autodiscover"].(map[string]interface{})["get"].(map[string]interface{})
	discoveryResponse := discoveryOperation["responses"].(map[string]interface{})["200"].(map[string]interface{})
	discoverySchema := discoveryResponse["content"].(map[string]interface{})["application/json"].(map[string]interface{})["schema"].(map[string]interface{})
	discoveryData := discoverySchema["properties"].(map[string]interface{})["data"].(map[string]interface{})
	for _, field := range []string{"name", "version", "api", "cli_versions", "cli_min_version", "urls"} {
		if discoveryData["properties"].(map[string]interface{})[field] == nil {
			t.Errorf("autodiscover response schema is missing %q", field)
		}
	}
	healthOperation := paths["/api/v1/server/healthz"].(map[string]interface{})["get"].(map[string]interface{})
	healthResponse := healthOperation["responses"].(map[string]interface{})["200"].(map[string]interface{})
	healthSchema := healthResponse["content"].(map[string]interface{})["application/json"].(map[string]interface{})["schema"].(map[string]interface{})
	for _, field := range []string{"project", "status", "build", "timestamp", "features", "checks", "stats", "maintenance"} {
		if healthSchema["properties"].(map[string]interface{})[field] == nil {
			t.Errorf("health response schema is missing %q", field)
		}
	}
	checksSchema := healthSchema["properties"].(map[string]interface{})["checks"].(map[string]interface{})
	additionalProperties, ok := checksSchema["additionalProperties"].(map[string]interface{})
	if !ok || additionalProperties["type"] != "string" {
		t.Errorf("health checks schema values are not strings: %#v", checksSchema)
	}
	maintenanceSchema := healthSchema["properties"].(map[string]interface{})["maintenance"].(map[string]interface{})
	maintenanceProperties := maintenanceSchema["properties"].(map[string]interface{})
	if maintenanceProperties["reason"] == nil || maintenanceProperties["message"] == nil || maintenanceProperties["since"] == nil || maintenanceProperties["self_healing"] == nil {
		t.Errorf("health maintenance schema is incomplete: %#v", maintenanceSchema)
	}
	selfHealingSchema := maintenanceProperties["self_healing"].(map[string]interface{})
	selfHealingProperties := selfHealingSchema["properties"].(map[string]interface{})
	lastAttemptSchema := selfHealingProperties["last_attempt"].(map[string]interface{})
	if !reflect.DeepEqual(lastAttemptSchema["type"], []string{"string", "null"}) {
		t.Errorf("health self-healing last_attempt schema type = %#v", lastAttemptSchema["type"])
	}
	if !reflect.DeepEqual(selfHealingSchema["required"], []string{"enabled", "exhausted", "attempts", "last_attempt", "next_attempt"}) {
		t.Errorf("health self-healing required fields = %#v", selfHealingSchema["required"])
	}
	if timestamp := healthSchema["properties"].(map[string]interface{})["timestamp"].(map[string]interface{}); timestamp["format"] != "date-time" {
		t.Errorf("health timestamp schema format = %v, want date-time", timestamp["format"])
	}
	mcpHelpOperation := paths["/api/v1/server/help/mcp"].(map[string]interface{})["get"].(map[string]interface{})
	mcpHelpResponse := mcpHelpOperation["responses"].(map[string]interface{})["200"].(map[string]interface{})
	mcpHelpSchema := mcpHelpResponse["content"].(map[string]interface{})["application/json"].(map[string]interface{})["schema"].(map[string]interface{})
	mcpHelpData := mcpHelpSchema["properties"].(map[string]interface{})["data"].(map[string]interface{})
	for _, field := range []string{"enabled", "url", "aliases", "auth", "tools", "project"} {
		if mcpHelpData["properties"].(map[string]interface{})[field] == nil {
			t.Errorf("MCP help response schema is missing %q", field)
		}
	}
	for _, routePath := range []string{"/debug/pprof", "/debug/memory", "/debug/goroutines", "/debug/scheduler"} {
		request := httptest.NewRequest(http.MethodGet, routePath, nil)
		request.Header.Set("Authorization", "Bearer operator-test-token")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code == http.StatusNotFound {
			t.Errorf("debug route %s was not mounted", routePath)
		}
	}
	if _, exists := registry.Find(http.MethodGet, "/api/v1/graphql"); exists {
		t.Fatal("noncanonical versioned GraphQL alias is registered")
	}
}

func TestIDEAPageRouteInventoryMatchesRouterAndAPIPairs(t *testing.T) {
	root := findProjectRoot(t)
	content, err := os.ReadFile(filepath.Join(root, "IDEA.md"))
	if err != nil {
		t.Fatal(err)
	}
	section := string(content)
	start := strings.Index(section, "### Page routes\n")
	if start < 0 {
		t.Fatal("IDEA.md is missing the required ### Page routes section")
	}
	section = section[start+len("### Page routes\n"):]
	if end := strings.Index(section, "\n### "); end >= 0 {
		section = section[:end]
	} else if end := strings.Index(section, "\n## "); end >= 0 {
		section = section[:end]
	}

	var header []string
	var rows [][]string
	for _, line := range strings.Split(section, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "|") || strings.HasPrefix(line, "|-") {
			continue
		}
		cells := splitMarkdownTableRow(line)
		if header == nil {
			header = cells
			continue
		}
		rows = append(rows, cells)
	}
	columns := make(map[string]int, len(header))
	for index, name := range header {
		columns[strings.ToLower(strings.TrimSpace(name))] = index
	}
	for _, name := range []string{"path", "method", "page or action", "auth", "purpose", "form fields", "paired api route"} {
		if _, ok := columns[name]; !ok {
			t.Fatalf("IDEA.md page route table is missing required column %q", name)
		}
	}
	if len(rows) == 0 {
		t.Fatal("IDEA.md page route inventory has no rows")
	}

	server := testHandler(t)
	server.SetMetricsSettings(MetricsSettings{Enabled: true, RootEnabled: true, AllowUnauthenticated: true})
	server.Handler()
	registry := server.currentRouteRegistry()
	declaredPages := make(map[string]struct{})
	for rowNumber, row := range rows {
		cell := func(name string) string {
			index := columns[name]
			if index >= len(row) {
				t.Fatalf("IDEA.md page route row %d has too few cells", rowNumber+1)
			}
			return strings.TrimSpace(row[index])
		}
		path, pathOK := unquoteInventoryCell(cell("path"))
		methods, methodErr := parseInventoryMethods(cell("method"))
		paths, pathErr := expandOptionalInventoryPath(path)
		if !pathOK || methodErr != nil || pathErr != nil {
			t.Fatalf("IDEA.md page route row %d has malformed path or method: %v", rowNumber+1, errors.Join(methodErr, pathErr))
		}
		for _, expandedPath := range paths {
			for _, method := range methods {
				declaredPages[method+" "+expandedPath] = struct{}{}
				route, ok := registry.Find(method, expandedPath)
				if !ok || route.Kind != "page" {
					t.Errorf("IDEA.md page route %s %s is not a registered page route", method, expandedPath)
				}
			}
		}
		paired := cell("paired api route")
		if paired == "N/A" {
			continue
		}
		parts := strings.Split(paired, "`")
		foundPair := false
		for _, part := range parts {
			fields := strings.Fields(strings.TrimSpace(part))
			if len(fields) != 2 || !strings.HasPrefix(fields[1], "/") {
				continue
			}
			apiPath := strings.ReplaceAll(fields[1], "{api_version}", apiVersion)
			apiRoute, exists := registry.Find(fields[0], apiPath)
			if !exists || apiRoute.Kind != "api" {
				t.Errorf("IDEA.md page route %s %s pairs missing API route %s %s", methods[0], path, fields[0], apiPath)
			}
			foundPair = true
		}
		if !foundPair {
			t.Errorf("IDEA.md page route %s %s has no parseable paired API route", methods[0], path)
		}
	}
	templateContent, err := os.ReadFile(filepath.Join(root, "AI.md"))
	if err != nil {
		t.Fatal(err)
	}
	templateRoutes, err := parseTemplateRouteInventory("AI.md", string(templateContent))
	if err != nil {
		t.Fatal(err)
	}
	for _, route := range templateRoutes {
		if route.Method == "ALL" || strings.HasPrefix(route.Path, "{base}") || expectedRouteKind(route.Path) != "page" {
			continue
		}
		paths, err := expandOptionalInventoryPath(route.Path)
		if err != nil {
			t.Fatalf("AI.md page route %s %s has invalid path: %v", route.Method, route.Path, err)
		}
		for _, path := range paths {
			path = strings.ReplaceAll(path, "{api_version}", apiVersion)
			declaredPages[route.Method+" "+path] = struct{}{}
		}
	}
	for _, route := range registry.Routes() {
		if route.Kind != "page" || isNonMethodedPageResource(route.Path) {
			continue
		}
		if _, exists := declaredPages[route.Method+" "+route.Path]; !exists {
			t.Errorf("registered page route %s %s is absent from IDEA.md and the AI.md template inventory", route.Method, route.Path)
		}
	}

}

func isNonMethodedPageResource(path string) bool {
	if strings.HasPrefix(path, "/static/") {
		return true
	}
	switch path {
	case "/server/tracking.js", "/llms.txt", "/.well-known/llms.txt", "/robots.txt", "/sw.js", "/manifest.json":
		return true
	default:
		return false
	}
}

func TestIDEAAPIRouteInventoryMatchesRouterAndOpenAPI(t *testing.T) {
	root := findProjectRoot(t)
	content, err := os.ReadFile(filepath.Join(root, "IDEA.md"))
	if err != nil {
		t.Fatal(err)
	}
	section := string(content)
	start := strings.Index(section, "### API routes\n")
	if start < 0 {
		t.Fatal("IDEA.md is missing the required ### API routes section")
	}
	section = section[start+len("### API routes\n"):]
	if end := strings.Index(section, "\n### "); end >= 0 {
		section = section[:end]
	} else if end := strings.Index(section, "\n## "); end >= 0 {
		section = section[:end]
	}

	var header []string
	var rows [][]string
	for _, line := range strings.Split(section, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "|") || strings.HasPrefix(line, "|-") {
			continue
		}
		cells := splitMarkdownTableRow(line)
		if header == nil {
			header = cells
			continue
		}
		rows = append(rows, cells)
	}
	columns := make(map[string]int, len(header))
	for index, name := range header {
		columns[strings.ToLower(strings.TrimSpace(name))] = index
	}
	for _, name := range []string{"method", "path", "auth", "purpose", "graphql field", "request / response summary"} {
		if _, ok := columns[name]; !ok {
			t.Fatalf("IDEA.md API route table is missing required column %q", name)
		}
	}
	if len(rows) == 0 {
		t.Fatal("IDEA.md API route inventory has no rows")
	}

	server := testHandler(t)
	server.Handler()
	registry := server.currentRouteRegistry()
	paths := server.openapiDocument()["paths"].(map[string]interface{})
	declared := make(map[string]struct{})
	for rowNumber, row := range rows {
		cell := func(name string) string {
			index := columns[name]
			if index >= len(row) {
				t.Fatalf("IDEA.md API route row %d has too few cells", rowNumber+1)
			}
			return strings.TrimSpace(row[index])
		}
		path, pathOK := unquoteInventoryCell(cell("path"))
		methods, methodErr := parseInventoryMethods(cell("method"))
		expandedPaths, pathErr := expandOptionalInventoryPath(path)
		if !pathOK || methodErr != nil || pathErr != nil {
			t.Fatalf("IDEA.md API route row %d has malformed path or method: %v", rowNumber+1, errors.Join(methodErr, pathErr))
		}
		for _, expandedPath := range expandedPaths {
			expandedPath = strings.ReplaceAll(expandedPath, "{api_version}", apiVersion)
			for _, method := range methods {
				declared[method+" "+expandedPath] = struct{}{}
				route, ok := registry.Find(method, expandedPath)
				if !ok || route.Kind != "api" {
					t.Errorf("IDEA.md API route %s %s is not a registered API route", method, expandedPath)
					continue
				}
				pathItem, ok := paths[expandedPath].(map[string]interface{})
				if !ok {
					t.Errorf("IDEA.md API route %s %s is missing from OpenAPI", method, expandedPath)
					continue
				}
				if _, ok := pathItem[strings.ToLower(method)]; !ok {
					t.Errorf("IDEA.md API route %s %s is missing its OpenAPI operation", method, expandedPath)
					continue
				}
				if method == http.MethodGet {
					operation, ok := pathItem[strings.ToLower(method)].(map[string]interface{})
					if !ok {
						t.Errorf("OpenAPI GET %s is not an operation object", expandedPath)
						continue
					}
					declaredField := strings.Fields(cell("graphql field"))
					if len(declaredField) > 0 {
						declaredField[0] = strings.Trim(declaredField[0], "`")
					}
					openAPIField, _ := operation["x-graphql-field"].(string)
					if len(declaredField) == 0 || declaredField[0] != openAPIField {
						got := ""
						if len(declaredField) > 0 {
							got = declaredField[0]
						}
						t.Errorf("IDEA.md GET %s GraphQL field = %q, want OpenAPI field %q", expandedPath, got, openAPIField)
					}
				}
			}
		}
	}

	templateContent, err := os.ReadFile(filepath.Join(root, "AI.md"))
	if err != nil {
		t.Fatal(err)
	}
	templateRoutes, err := parseTemplateRouteInventory("AI.md", string(templateContent))
	if err != nil {
		t.Fatal(err)
	}
	for _, route := range templateRoutes {
		if route.Method == "ALL" || (!strings.HasPrefix(route.Path, "/api/") && route.Path != "/mcp") {
			continue
		}
		path := strings.ReplaceAll(route.Path, "{api_version}", apiVersion)
		declared[route.Method+" "+path] = struct{}{}
	}
	for _, route := range registry.Routes() {
		if route.Kind != "api" || strings.HasSuffix(route.Path, ".txt") {
			continue
		}
		if _, exists := declared[route.Method+" "+route.Path]; !exists {
			t.Errorf("registered API route %s %s is absent from IDEA.md and the AI.md template inventory", route.Method, route.Path)
		}
	}
}

func TestGraphQLUsesOnlyDocumentedEndpointPaths(t *testing.T) {
	app := testHandler(t)
	handler := app.Handler()
	query := url.QueryEscape("{ homepage { title } }")
	for _, path := range []string{
		"/api/v1/server/graphql?query=" + query,
		"/api/graphql?query=" + query,
	} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"homepage"`) {
			t.Errorf("GraphQL endpoint %s returned HTTP %d: %s", path, response.Code, response.Body.String())
		}
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/graphql?query="+query, nil))
	if response.Code != http.StatusNotFound {
		t.Fatalf("undocumented GraphQL alias returned HTTP %d, want 404", response.Code)
	}
}

func TestMCPToolDescriptionRendersSanitizedMarkdown(t *testing.T) {
	description, err := renderMCPMarkdown("Read **dictionary** entries. <script>alert(1)</script> [external](https://example.test)")
	if err != nil {
		t.Fatal(err)
	}
	rendered := string(description)
	for _, expected := range []string{"<strong>dictionary</strong>", `rel="noopener noreferrer nofollow ugc"`} {
		if !strings.Contains(rendered, expected) {
			t.Errorf("rendered description does not contain %q: %s", expected, rendered)
		}
	}
	for _, forbidden := range []string{"<script", "</script>", "**dictionary**"} {
		if strings.Contains(rendered, forbidden) {
			t.Errorf("rendered description contains %q: %s", forbidden, rendered)
		}
	}
}

func TestMCPHelpConfiguredProjectContentRendersSanitizedMarkdown(t *testing.T) {
	app := testHandler(t)
	app.Pages.MCPHelpContent = "Project **guidance**. <script>alert(1)</script>"
	handler := app.Handler()

	page := httptest.NewRecorder()
	handler.ServeHTTP(page, httptest.NewRequest(http.MethodGet, "/server/help/mcp", nil))
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "<strong>guidance</strong>") || strings.Contains(page.Body.String(), "<script>alert(1)</script>") {
		t.Fatalf("MCP help page did not render sanitized project Markdown: %d %s", page.Code, page.Body.String())
	}

	api := httptest.NewRecorder()
	handler.ServeHTTP(api, httptest.NewRequest(http.MethodGet, "/api/v1/server/help/mcp", nil))
	var result struct {
		Data struct {
			Project string `json:"project"`
		} `json:"data"`
	}
	if api.Code != http.StatusOK || json.Unmarshal(api.Body.Bytes(), &result) != nil || result.Data.Project != "Project **guidance**. <script>alert(1)</script>" {
		t.Fatalf("MCP help API did not preserve project Markdown source: %d %s", api.Code, api.Body.String())
	}
}

func TestHelpContentRendersSanitizedMarkdownAndMatchesPageAPI(t *testing.T) {
	app := testHandler(t)
	app.Pages.HelpContent = "Additional **help** content.\n\n<script>console.log('unsafe')</script>"
	handler := app.Handler()

	page := httptest.NewRecorder()
	handler.ServeHTTP(page, httptest.NewRequest(http.MethodGet, "/server/help?lang=fr", nil))
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "<strong>help</strong>") || !strings.Contains(page.Body.String(), "Plus d’aide") {
		t.Fatalf("localized help page did not render configured content: %d %s", page.Code, page.Body.String())
	}
	if strings.Contains(page.Body.String(), "<script>console.log('unsafe')</script>") {
		t.Fatal("help page rendered active configured content")
	}

	api := httptest.NewRecorder()
	handler.ServeHTTP(api, httptest.NewRequest(http.MethodGet, "/api/v1/server/help?lang=fr", nil))
	var result pageContentResponse
	if api.Code != http.StatusOK || json.Unmarshal(api.Body.Bytes(), &result) != nil || result.Data.Markdown != app.Pages.HelpContent {
		t.Fatalf("help API did not preserve configured Markdown source: %d %s", api.Code, api.Body.String())
	}
}

func TestMCPHelpFallbackUsesRequestLocale(t *testing.T) {
	app := testHandler(t)
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/server/help/mcp?lang=fr", nil))
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Ce projet n’a pas encore publié de guide MCP complémentaire.") {
		t.Fatalf("MCP fallback did not use the request locale: %d %s", response.Code, response.Body.String())
	}
}

func unquoteInventoryCell(value string) (string, bool) {
	if len(value) < 3 || value[0] != '`' || value[len(value)-1] != '`' || strings.Count(value, "`") != 2 {
		return "", false
	}
	return value[1 : len(value)-1], true
}

func validInventoryMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}

func parseInventoryMethods(cell string) ([]string, error) {
	value := strings.TrimSpace(cell)
	if strings.HasPrefix(value, "`") || strings.HasSuffix(value, "`") {
		var ok bool
		value, ok = unquoteInventoryCell(value)
		if !ok {
			return nil, fmt.Errorf("method cell must contain one method list")
		}
	}
	if value == "" || strings.Contains(value, "`") {
		return nil, fmt.Errorf("method cell must contain one method list")
	}
	parts := strings.Split(strings.NewReplacer("/", ",").Replace(value), ",")
	if len(parts) == 0 {
		return nil, fmt.Errorf("method cell is empty")
	}
	methods := make([]string, 0, len(parts))
	seen := make(map[string]struct{}, len(parts))
	for _, part := range parts {
		method := strings.TrimSpace(part)
		if method == "" || strings.ContainsAny(method, " \t") || !validInventoryMethod(method) {
			return nil, fmt.Errorf("invalid method %q", method)
		}
		if _, exists := seen[method]; exists {
			return nil, fmt.Errorf("duplicate method %q", method)
		}
		seen[method] = struct{}{}
		methods = append(methods, method)
	}
	return methods, nil
}

func TestInventoryMethodsAndOptionalPathExpansion(t *testing.T) {
	methods, err := parseInventoryMethods("`GET/POST,PATCH`")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(methods, []string{http.MethodGet, http.MethodPost, http.MethodPatch}) {
		t.Fatalf("methods = %#v", methods)
	}
	for _, malformed := range []string{"", "GET HEAD", "`OPTIONS`", "`GET//POST`", "`GET/GET`", "`GET"} {
		if _, err := parseInventoryMethods(malformed); err == nil {
			t.Errorf("parseInventoryMethods(%q) unexpectedly succeeded", malformed)
		}
	}

	paths, err := expandOptionalInventoryPath("/metrics[/{service}]")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(paths, []string{"/metrics", "/metrics/{service}"}) {
		t.Fatalf("paths = %#v", paths)
	}
	paths, err = expandOptionalInventoryPath("/api/{api_version}/items[/{item}][/{format}]")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(paths, []string{
		"/api/{api_version}/items", "/api/{api_version}/items/{format}",
		"/api/{api_version}/items/{item}", "/api/{api_version}/items/{item}/{format}",
	}) {
		t.Fatalf("multiple optional paths = %#v", paths)
	}
	for _, malformed := range []string{"metrics", "/items[", "/items[]", "/items[{x]"} {
		if _, err := expandOptionalInventoryPath(malformed); err == nil {
			t.Errorf("expandOptionalInventoryPath(%q) unexpectedly succeeded", malformed)
		}
	}
}

func TestTemplateInventoryPathParametersCoverConcreteRoutes(t *testing.T) {
	declared := map[string]struct{}{
		"GET /api/v1/server/metrics/{service}": {},
	}
	if !templateInventoryDeclaresRoute(declared, http.MethodGet, "/api/v1/server/metrics/grafana") {
		t.Fatal("parameterized metrics inventory row did not cover its concrete service route")
	}
	if templateInventoryDeclaresRoute(declared, http.MethodGet, "/api/v1/server/metrics/grafana/panels") {
		t.Fatal("parameterized metrics inventory row covered a deeper path")
	}
}

func TestTemplateRouteInventoryParserUsesHeadersAndSkipsExamples(t *testing.T) {
	content := "# Fixture\n\n" +
		"| Purpose | Methods | Endpoint |\n|---|---|---|\n" +
		"| Read one item | `GET,POST` | `/items[/{id}]` |\n\n" +
		"| Route | Method |\n|---|---|\n| `/tasks/*` | `ALL` |\n\n" +
		"| Endpoint | Description |\n|---|---|\n| `/descriptive` | No method column |\n\n" +
		"Illustrative example table:\n\n| Path | Method |\n|---|---|\n| `/example` | `GET` |\n\n" +
		"```markdown\n| Path | Method |\n|---|---|\n| not a route | `GET` |\n```\n"
	routes, err := parseTemplateRouteInventory("AI.md", content)
	if err != nil {
		t.Fatal(err)
	}
	want := []templateRouteInventoryEntry{
		{Method: http.MethodGet, Path: "/items", Line: 5},
		{Method: http.MethodPost, Path: "/items", Line: 5},
		{Method: http.MethodGet, Path: "/items/{id}", Line: 5},
		{Method: http.MethodPost, Path: "/items/{id}", Line: 5},
		{Method: "ALL", Path: "/tasks/*", Line: 9},
	}
	if !reflect.DeepEqual(routes, want) {
		t.Fatalf("routes = %#v, want %#v", routes, want)
	}

	malformed := "| Endpoint | Method |\n|---|---|\n| `/items` | `GET HEAD` |\n"
	if _, err := parseTemplateRouteInventory("AI.md", malformed); err == nil || !strings.Contains(err.Error(), "AI.md:3") || !strings.Contains(err.Error(), "method") {
		t.Fatalf("malformed route error = %v", err)
	}
	basePath := "| Endpoint | Method |\n|---|---|\n| `{base}/tasks/*` | `ALL` |\n"
	if _, err := parseTemplateRouteInventory("AI.md", basePath); err == nil || !strings.Contains(err.Error(), "AI.md:3") {
		t.Fatalf("template parser accepted forbidden scoped base path: %v", err)
	}
}

func TestTemplateRouteInventorySourceParses(t *testing.T) {
	root := findProjectRoot(t)
	content, err := os.ReadFile(filepath.Join(root, "AI.md"))
	if err != nil {
		t.Fatal(err)
	}
	routes, err := parseTemplateRouteInventory("AI.md", string(content))
	if err != nil {
		t.Fatal(err)
	}
	if len(routes) == 0 {
		t.Fatal("AI.md template route inventory is empty")
	}
}

func TestAITemplateRouteInventoryMatchesRouteRegistry(t *testing.T) {
	root := findProjectRoot(t)
	content, err := os.ReadFile(filepath.Join(root, "AI.md"))
	if err != nil {
		t.Fatal(err)
	}
	server := testHandler(t)
	server.SetMetricsSettings(MetricsSettings{Enabled: true, RootEnabled: true, AllowUnauthenticated: true})
	server.Handler()
	registry := server.currentRouteRegistry()
	routes, err := parseTemplateRouteInventory("AI.md", string(content))
	if err != nil {
		t.Fatal(err)
	}
	declared := make(map[string]struct{})
	prefixes := make(map[string]struct{})
	for _, route := range routes {
		path := strings.ReplaceAll(route.Path, "{api_version}", apiVersion)
		if route.Method == "ALL" {
			prefix := strings.TrimSuffix(path, "*")
			prefixes[prefix] = struct{}{}
			continue
		}
		if !templateInventoryRouteEnabled(server, path) {
			continue
		}
		declared[route.Method+" "+path] = struct{}{}
		registered, exists := registry.Find(route.Method, path)
		if !exists {
			t.Errorf("AI.md:%d template route %s %s is not registered", route.Line, route.Method, path)
			continue
		}
		if registered.Kind != expectedRouteKind(path) {
			t.Errorf("AI.md:%d template route %s %s has registry kind %q, want %q", route.Line, route.Method, path, registered.Kind, expectedRouteKind(path))
		}
	}
	for prefix := range prefixes {
		found := false
		for _, registered := range registry.Routes() {
			if !strings.HasPrefix(registered.Path, prefix) {
				continue
			}
			found = true
			if templateInventoryDeclaresRoute(declared, registered.Method, registered.Path) {
				continue
			}
			if strings.HasSuffix(registered.Path, ".txt") && registered.Path != "/api/"+apiVersion+"/server/healthz.txt" {
				if templateInventoryDeclaresRoute(declared, registered.Method, strings.TrimSuffix(registered.Path, ".txt")) {
					continue
				}
			}
			t.Errorf("registered route %s %s under AI.md ALL prefix %s has no explicit template route row", registered.Method, registered.Path, prefix)
		}
		if !found {
			t.Errorf("AI.md ALL prefix %s has no registered routes", prefix)
		}
	}
}

func TestAITemplateRouteInventoryMatchesDebugEnabledRegistry(t *testing.T) {
	root := findProjectRoot(t)
	content, err := os.ReadFile(filepath.Join(root, "AI.md"))
	if err != nil {
		t.Fatal(err)
	}
	server := testHandler(t)
	server.DebugEnabled = true
	server.Handler()
	registry := server.currentRouteRegistry()
	for _, route := range mustParseTemplateRouteInventory(t, string(content)) {
		path := strings.ReplaceAll(route.Path, "{api_version}", apiVersion)
		if !strings.HasPrefix(path, "/debug/") {
			continue
		}
		if _, exists := registry.Find(route.Method, path); !exists {
			t.Errorf("AI.md:%d debug route %s %s is not registered when debug is enabled", route.Line, route.Method, path)
		}
	}
}

func TestDebugRoutesAreNotMountedWhenDebugIsDisabled(t *testing.T) {
	server := testHandler(t)
	handler := server.Handler()
	if _, exists := server.currentRouteRegistry().Find(http.MethodGet, "/debug/vars"); exists {
		t.Fatal("debug route appeared in the active registry while debug is disabled")
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/debug/vars", nil))
	if response.Code != http.StatusNotFound {
		t.Fatalf("disabled debug route status = %d, want 404", response.Code)
	}
}

func mustParseTemplateRouteInventory(t *testing.T, content string) []templateRouteInventoryEntry {
	t.Helper()
	routes, err := parseTemplateRouteInventory("AI.md", content)
	if err != nil {
		t.Fatal(err)
	}
	return routes
}

func templateInventoryDeclaresRoute(declared map[string]struct{}, method, path string) bool {
	if _, exists := declared[method+" "+path]; exists {
		return true
	}
	pathSegments := strings.Split(strings.Trim(path, "/"), "/")
	for key := range declared {
		declaredMethod, declaredPath, found := strings.Cut(key, " ")
		if !found || declaredMethod != method {
			continue
		}
		declaredSegments := strings.Split(strings.Trim(declaredPath, "/"), "/")
		if len(pathSegments) != len(declaredSegments) {
			continue
		}
		matches := true
		for index, segment := range declaredSegments {
			if strings.HasPrefix(segment, "{") && strings.HasSuffix(segment, "}") {
				continue
			}
			if segment != pathSegments[index] {
				matches = false
				break
			}
		}
		if matches {
			return true
		}
	}
	return false
}

func templateInventoryRouteEnabled(server *Server, path string) bool {
	if strings.HasPrefix(path, "/debug/") {
		return server != nil && server.DebugEnabled
	}
	if path == "/healthz" {
		return server != nil && server.HealthzRootEnabled
	}
	if !isMetricsRoute(path) {
		return true
	}
	if server == nil {
		return false
	}
	settings, _ := server.metricsSnapshot()
	if !settings.Enabled {
		return false
	}
	rootAlias := path == "/metrics" || strings.HasPrefix(path, "/metrics/")
	return !rootAlias || settings.RootEnabled
}

type templateRouteInventoryEntry struct {
	Method string
	Path   string
	Line   int
}

func parseTemplateRouteInventory(filename, content string) ([]templateRouteInventoryEntry, error) {
	lines := strings.Split(content, "\n")
	var routes []templateRouteInventoryEntry
	fenced := false
	previousText := ""
	for index := 0; index < len(lines); index++ {
		line := strings.TrimSpace(lines[index])
		if strings.HasPrefix(line, "```") || strings.HasPrefix(line, "~~~") {
			fenced = !fenced
			continue
		}
		if fenced {
			continue
		}
		if !strings.HasPrefix(line, "|") {
			if line != "" {
				previousText = line
			}
			continue
		}
		if strings.HasPrefix(line, "|-") || markdownTableSeparator(line) {
			continue
		}
		header := splitMarkdownTableRow(line)
		columns := inventoryRouteColumns(header)
		if columns.path < 0 || columns.method < 0 {
			previousText = ""
			continue
		}
		illustrative := strings.Contains(strings.ToLower(previousText), "illustrative") || strings.Contains(strings.ToLower(previousText), "example table")
		index++
		for index < len(lines) {
			rowLine := strings.TrimSpace(lines[index])
			if !strings.HasPrefix(rowLine, "|") {
				index--
				break
			}
			lineNumber := index + 1
			if markdownTableSeparator(rowLine) {
				index++
				continue
			}
			cells := splitMarkdownTableRow(rowLine)
			if columns.path >= len(cells) || columns.method >= len(cells) {
				return nil, fmt.Errorf("%s:%d: route table has no path or method cell", filename, lineNumber)
			}
			if illustrative {
				index++
				continue
			}
			path, ok := unquoteInventoryCell(cells[columns.path])
			if !ok {
				return nil, fmt.Errorf("%s:%d: malformed path cell %q", filename, lineNumber, cells[columns.path])
			}
			if isAllInventoryMethod(cells[columns.method]) {
				if !strings.HasPrefix(path, "/") || !strings.HasSuffix(path, "/*") {
					return nil, fmt.Errorf("%s:%d: ALL method requires a prefix path ending in /*", filename, lineNumber)
				}
				routes = append(routes, templateRouteInventoryEntry{Method: "ALL", Path: path, Line: lineNumber})
				index++
				continue
			}
			methods, err := parseInventoryMethods(cells[columns.method])
			if err != nil {
				return nil, fmt.Errorf("%s:%d: malformed method cell %q: %w", filename, lineNumber, cells[columns.method], err)
			}
			paths, err := expandOptionalInventoryPath(path)
			if err != nil {
				return nil, fmt.Errorf("%s:%d: malformed path cell %q: %w", filename, lineNumber, cells[columns.path], err)
			}
			for _, routePath := range paths {
				for _, method := range methods {
					routes = append(routes, templateRouteInventoryEntry{Method: method, Path: routePath, Line: lineNumber})
				}
			}
			index++
		}
		previousText = ""
	}
	return routes, nil
}

type routeInventoryColumns struct {
	path   int
	method int
}

func inventoryRouteColumns(header []string) routeInventoryColumns {
	columns := routeInventoryColumns{path: -1, method: -1}
	for index, name := range header {
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "endpoint", "path", "route", "api route":
			columns.path = index
		case "method", "methods":
			columns.method = index
		}
	}
	return columns
}

func isAllInventoryMethod(cell string) bool {
	cell = strings.TrimSpace(cell)
	return cell == "ALL" || cell == "`ALL`"
}

func markdownTableSeparator(line string) bool {
	if !strings.HasPrefix(line, "|") {
		return false
	}
	for _, cell := range splitMarkdownTableRow(line) {
		cell = strings.Trim(cell, ":-")
		if cell != "" {
			return false
		}
	}
	return true
}

func expandOptionalInventoryPath(path string) ([]string, error) {
	if !strings.HasPrefix(path, "/") || strings.ContainsAny(path, " `") || strings.Count(path, "[") != strings.Count(path, "]") || strings.Count(path, "{") != strings.Count(path, "}") {
		return nil, fmt.Errorf("invalid route path %q", path)
	}
	open := strings.IndexByte(path, '[')
	if open < 0 {
		return []string{path}, nil
	}
	close := strings.IndexByte(path[open+1:], ']')
	if close < 0 {
		return nil, fmt.Errorf("unclosed optional path segment in %q", path)
	}
	close += open + 1
	optional := path[open+1 : close]
	if optional == "" || strings.ContainsAny(optional, "[]") {
		return nil, fmt.Errorf("invalid optional path segment in %q", path)
	}
	without := path[:open] + path[close+1:]
	with := path[:open] + optional + path[close+1:]
	withoutPaths, err := expandOptionalInventoryPath(without)
	if err != nil {
		return nil, err
	}
	withPaths, err := expandOptionalInventoryPath(with)
	if err != nil {
		return nil, err
	}
	return append(withoutPaths, withPaths...), nil
}

func findProjectRoot(t *testing.T) string {
	t.Helper()
	directory, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(directory, "AI.md")); err == nil {
			if _, ideaErr := os.Stat(filepath.Join(directory, "IDEA.md")); ideaErr == nil {
				return directory
			}
		}
		parent := filepath.Dir(directory)
		if parent == directory {
			t.Fatal("could not find project root containing AI.md and IDEA.md")
		}
		directory = parent
	}
}

func splitMarkdownTableRow(line string) []string {
	line = strings.TrimSuffix(strings.TrimPrefix(line, "|"), "|")
	parts := strings.Split(line, "|")
	for index := range parts {
		parts[index] = strings.TrimSpace(parts[index])
	}
	return parts
}

func TestTrailingSlashPathsRedirectWithoutEnteringRouteInventory(t *testing.T) {
	server := testHandler(t)
	handler := server.Handler()
	for _, target := range []struct {
		path string
		want string
	}{
		{path: "/api/v1/", want: "/api/v1"},
		{path: "/server/about/", want: "/server/about"},
	} {
		request := httptest.NewRequest(http.MethodGet, target.path, nil)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusMovedPermanently || response.Header().Get("Location") != target.want {
			t.Errorf("GET %s = %d Location %q, want 301 %q", target.path, response.Code, response.Header().Get("Location"), target.want)
		}
	}
	if _, exists := server.currentRouteRegistry().Find(http.MethodGet, "/api/v1/"); exists {
		t.Fatal("trailing-slash API path was added to the route inventory")
	}
	paths := server.openapiDocument()["paths"].(map[string]interface{})
	if _, exists := paths["/api/v1/"]; exists {
		t.Fatal("trailing-slash API path was added to OpenAPI")
	}
}

func TestCORSPreflightUsesWildcardAndMatchedRouteMethods(t *testing.T) {
	server := testHandler(t)
	handler := server.Handler()
	request := httptest.NewRequest(http.MethodOptions, "/search", nil)
	request.Header.Set("Origin", "https://client.example")
	request.Header.Set("Access-Control-Request-Method", "POST")
	request.Header.Set("Access-Control-Request-Headers", "authorization")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent || response.Header().Get("Access-Control-Allow-Origin") != "*" {
		t.Fatalf("wildcard preflight = %d, ACAO %q", response.Code, response.Header().Get("Access-Control-Allow-Origin"))
	}
	if got := response.Header().Get("Access-Control-Allow-Methods"); got != "GET, HEAD, POST, OPTIONS" {
		t.Fatalf("preflight methods = %q", got)
	}
	if response.Header().Get("Access-Control-Allow-Credentials") != "" || response.Header().Get("Access-Control-Max-Age") != "86400" || response.Header().Get("Access-Control-Allow-Headers") != corsAllowedHeaders {
		t.Fatalf("preflight headers = %#v", response.Header())
	}

	request = httptest.NewRequest(http.MethodOptions, "/no-such-route", nil)
	request.Header.Set("Origin", "https://client.example")
	request.Header.Set("Access-Control-Request-Method", "GET")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusNotFound || response.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("unknown-route preflight = %d, ACAO %q", response.Code, response.Header().Get("Access-Control-Allow-Origin"))
	}
}

func TestCORSAllowListIncludesConfiguredAndLearnedOrigins(t *testing.T) {
	server := testHandler(t)
	server.SetCORSSettings(CORSSettings{Policy: "remote,https://admin.example", PublicDomains: []string{"dict.example"}, TrustedProxies: []string{"198.51.100.7"}, Learning: true, MinSamples: 2, SampleWindow: time.Minute, LiveReload: true})
	handler := server.Handler()
	request := httptest.NewRequest(http.MethodGet, "/api/v1/dictionaries", nil)
	request.RemoteAddr = "198.51.100.7:443"
	request.Header.Set("X-Forwarded-Host", "preview.dict.example")
	request.Header.Set("X-Forwarded-Proto", "https")
	request.Header.Set("Origin", "https://preview.dict.example")
	for sample := 1; sample <= 2; sample++ {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if sample == 1 && response.Header().Get("Access-Control-Allow-Origin") != "" {
			t.Fatalf("unlearned proxy origin allowed on first sample")
		}
		if sample == 2 && (response.Header().Get("Access-Control-Allow-Origin") != "https://preview.dict.example" || response.Header().Get("Access-Control-Allow-Credentials") != "true") {
			t.Fatalf("learned origin headers = %#v", response.Header())
		}
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/dictionaries", nil)
	request.RemoteAddr = "198.51.100.7:443"
	request.Header.Set("X-Forwarded-Host", "preview.dict.example")
	request.Header.Set("X-Forwarded-Proto", "http")
	request.Header.Set("X-Forwarded-Port", "8080")
	request.Header.Set("Origin", "http://preview.dict.example:8080")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Header().Get("Access-Control-Allow-Origin") != "http://preview.dict.example:8080" {
		t.Fatalf("learned host with a new scheme and port was not allowed: %#v", response.Header())
	}

	request = httptest.NewRequest(http.MethodGet, "/api/v1/dictionaries", nil)
	request.Header.Set("Origin", "https://dict.example")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Header().Get("Access-Control-Allow-Origin") != "https://dict.example" || response.Header().Get("Access-Control-Allow-Credentials") != "true" {
		t.Fatalf("configured DOMAIN origin headers = %#v", response.Header())
	}
}

func TestDomainListLearningSkipsMultipleDomainsAndOnlyLearnsSubdomains(t *testing.T) {
	for _, test := range []struct {
		name    string
		domains []string
		host    string
		learn   bool
	}{
		{"configured apex is not learned", []string{"dict.example"}, "dict.example", false},
		{"unrelated host is not learned", []string{"dict.example"}, "preview.other.example", false},
		{"configured subdomain is learned", []string{"dict.example"}, "preview.dict.example", true},
		{"multi-domain list skips learning", []string{"dict.example", "mirror.example"}, "preview.dict.example", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := testHandler(t)
			server.SetCORSSettings(CORSSettings{Policy: "remote", PublicDomains: test.domains, TrustedProxies: []string{"198.51.100.7"}, Learning: true, MinSamples: 1, SampleWindow: time.Minute, LiveReload: true})
			request := httptest.NewRequest(http.MethodGet, "/api/v1/dictionaries", nil)
			request.RemoteAddr = "198.51.100.7:443"
			request.Header.Set("X-Forwarded-Host", test.host)
			request.Header.Set("X-Forwarded-Proto", "https")
			request.Header.Set("Origin", "https://"+test.host)
			response := httptest.NewRecorder()
			server.Handler().ServeHTTP(response, request)
			learned := len(server.learnedOriginSnapshot()) > 0
			if learned != test.learn {
				t.Fatalf("learned origin = %t, want %t", learned, test.learn)
			}
		})
	}
}

func TestCORSDisabledAndUntrustedProxyOrigins(t *testing.T) {
	server := testHandler(t)
	server.SetCORSSettings(CORSSettings{Policy: "remote", Learning: true, MinSamples: 1, SampleWindow: time.Minute})
	handler := server.Handler()
	request := httptest.NewRequest(http.MethodGet, "/api/v1/dictionaries", nil)
	request.RemoteAddr = "203.0.113.8:443"
	request.Header.Set("X-Forwarded-Host", "attacker.example")
	request.Header.Set("X-Forwarded-Proto", "https")
	request.Header.Set("Origin", "https://attacker.example")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("untrusted proxy origin was learned")
	}

	server.SetCORSSettings(CORSSettings{Policy: "", Learning: true, MinSamples: 1, SampleWindow: time.Minute})
	request = httptest.NewRequest(http.MethodGet, "/api/v1/dictionaries", nil)
	request.Header.Set("Origin", "https://client.example")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if strings.HasPrefix(response.Header().Get("Access-Control-Allow-Origin"), "http") {
		t.Fatal("CORS headers were emitted while CORS was disabled")
	}
}

func TestCORSRequestTimeLearningHonorsLiveReloadSetting(t *testing.T) {
	server := testHandler(t)
	settings := CORSSettings{Policy: "remote", TrustedProxies: []string{"127.0.0.1"}, Learning: true, MinSamples: 1, SampleWindow: time.Minute}
	server.SetCORSSettings(settings)
	handler := server.Handler()
	request := httptest.NewRequest(http.MethodGet, "/api/v1/dictionaries", nil)
	request.RemoteAddr = "127.0.0.1:443"
	request.Header.Set("X-Forwarded-Host", "preview.example")
	request.Header.Set("X-Forwarded-Proto", "https")
	request.Header.Set("Origin", "https://preview.example")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("learned origin was applied while live reload was disabled")
	}
	settings.LiveReload = true
	server.SetCORSSettings(settings)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Header().Get("Access-Control-Allow-Origin") != "https://preview.example" {
		t.Fatalf("previously learned origin was not applied after live reload: %#v", response.Header())
	}
}

func TestRouteRegistryRejectsContradictionsAndDuplicates(t *testing.T) {
	registry := NewRouteRegistry()
	router := chi.NewRouter()
	handler := func(http.ResponseWriter, *http.Request) {}
	base := Route{Method: http.MethodGet, Kind: "api", Path: "/api/v1/test", OperationID: "getTest", Summary: "Read a test value", Auth: "none", Listed: true, Handler: handler}
	if err := registry.Add(router, base); err != nil {
		t.Fatal(err)
	}
	if err := registry.Add(router, base); err == nil {
		t.Fatal("duplicate route was accepted")
	}
	contradiction := base
	contradiction.Path = "/api/v1/other"
	contradiction.OperationID = "getOther"
	contradiction.Kind = "page"
	if err := registry.Add(router, contradiction); err == nil {
		t.Fatal("API route with page kind was accepted")
	}
	if len(registry.Routes()) != 1 {
		t.Fatalf("route count after rejected additions = %d", len(registry.Routes()))
	}
}

func TestRouteKindRecognizesInternalMetricsAndSignedOIDC(t *testing.T) {
	for _, path := range []string{"/api/metrics", "/api/metrics/{service}", "/api/v1/server/metrics", "/api/v1/server/metrics/{service}", "/debug/pprof"} {
		if kind := expectedRouteKind(path); kind != "internal" {
			t.Errorf("expectedRouteKind(%q) = %q, want internal", path, kind)
		}
	}
	if kind := expectedRouteKind("/server/auth/oidc/{provider}/backchannel-logout"); kind != "api" {
		t.Errorf("signed OIDC back-channel kind = %q, want api", kind)
	}
}

func TestRouteRegistryRequiresExactPathParameterSchema(t *testing.T) {
	router := chi.NewRouter()
	valid := Route{Method: http.MethodGet, Kind: "page", Path: "/dictionaries/{database}/source", PathParams: databaseRoutePathParams{}, OperationID: "getSourcePage", Summary: "Read source details", Auth: "none", Handler: func(http.ResponseWriter, *http.Request) {}}
	if err := NewRouteRegistry().Add(router, valid); err != nil {
		t.Fatalf("valid path schema rejected: %v", err)
	}
	missing := valid
	missing.Path = "/dictionaries/{source}/source"
	if err := NewRouteRegistry().Add(router, missing); err == nil {
		t.Fatal("mismatched path schema was accepted")
	}
	extra := valid
	extra.PathParams = struct {
		Database string `json:"database"`
		Source   string `json:"source"`
	}{}
	if err := NewRouteRegistry().Add(router, extra); err == nil {
		t.Fatal("extra path schema field was accepted")
	}
}

func TestAPITextNegotiationWithoutInitializedRouteRegistry(t *testing.T) {
	server := &Server{}
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_, _ = w.Write([]byte(`{"message":"ready"}`))
	})
	request := httptest.NewRequest(http.MethodGet, "/api/v1/status", nil)
	request.Header.Set("Accept", "text/plain")
	response := httptest.NewRecorder()
	apiContentNegotiation(server, next).ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "text/plain; charset=utf-8" || response.Body.String() != "OK: OK\nmessage: ready\n" {
		t.Fatalf("response = %d %q %q", response.Code, response.Header().Get("Content-Type"), response.Body.String())
	}
}

func TestLookupEntrySortingUsesCaseInsensitiveResourceFields(t *testing.T) {
	entries := []lookupEntry{
		{Database: "zeta", Word: "beta", Source: "gamma", License: "MIT"},
		{Database: "alpha", Word: "Alpha", Source: "beta", License: "Apache"},
		{Database: "beta", Word: "gamma", Source: "Alpha", License: "GPL"},
	}
	for _, test := range []struct {
		field string
		first string
	}{{"database", "alpha"}, {"headword", "Alpha"}, {"source", "Alpha"}, {"license", "Apache"}} {
		sortLookupEntries(entries, test.field, false)
		var first string
		switch test.field {
		case "database":
			first = entries[0].Database
		case "headword":
			first = entries[0].Word
		case "source":
			first = entries[0].Source
		case "license":
			first = entries[0].License
		}
		if first != test.first {
			t.Errorf("ascending sort by %s starts with %q, want %q", test.field, first, test.first)
		}
		sortLookupEntries(entries, test.field, true)
	}
}

func TestHTTPRoutesValidateAndServeDocumentation(t *testing.T) {
	server := testHandler(t)
	handler := server.Handler()
	for _, check := range []struct {
		path   string
		status int
		body   string
	}{
		{"/api/v1/server/healthz?lang=fr", 200, "healthy"},
		{"/api/v1/server/healthz.txt", 200, "status: healthy\n"},
		{"/locales/ar.json", 404, "The requested page was not found."},
		{"/server/docs/swagger", 200, "swagger-ui-bundle.js"},
		{"/server/docs/graphql", 200, "graphiql.min.js"},
		{"/api/v1/dictionaries?content_type=unknown", 200, "[]"},
		{"/api/v1/definitions", 422, `"error":"VALIDATION_FAILED"`},
		{"/api/v1/matches?term=x&database=missing", 404, `"error":"NOT_FOUND"`},
		{"/api/v1/entries?database=eng-fra", 422, `"error":"VALIDATION_FAILED"`},
		{"/api/v1/sources/unknown/archive", 404, `"error":"NOT_FOUND"`},
		{"/dictionaries/missing/source", 404, "The requested page was not found."},
	} {
		request := httptest.NewRequest("GET", check.path, nil)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != check.status {
			t.Errorf("%s status = %d, want %d: %s", check.path, response.Code, check.status, response.Body.String())
		}
		if !strings.Contains(response.Body.String(), check.body) {
			t.Errorf("%s response does not contain %q", check.path, check.body)
		}
	}
}

func TestHealthBecomesUnavailableWhenShutdownStarts(t *testing.T) {
	app := testHandler(t)
	app.SetShuttingDown()
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz", nil))
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("shutdown health status = %d, want %d", response.Code, http.StatusServiceUnavailable)
	}
	if !strings.Contains(response.Body.String(), `"status":"shutting_down"`) {
		t.Fatalf("shutdown health body = %s", response.Body.String())
	}
}

func TestUnknownAPIPathsAndMethodsUseCanonicalErrors(t *testing.T) {
	handler := testHandler(t).Handler()
	for _, test := range []struct {
		method string
		path   string
		status int
		code   string
		allow  string
	}{
		{http.MethodGet, "/api/v1/not-a-route", http.StatusNotFound, "NOT_FOUND", ""},
		{http.MethodPost, "/api/v1/dictionaries", http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "GET, HEAD"},
	} {
		request := httptest.NewRequest(test.method, test.path, nil)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != test.status || !strings.Contains(response.Header().Get("Content-Type"), "application/json") || !strings.Contains(response.Body.String(), `"error":"`+test.code+`"`) {
			t.Errorf("%s %s = %d %s %s", test.method, test.path, response.Code, response.Header().Get("Content-Type"), response.Body.String())
		}
		if response.Header().Get("X-Request-ID") == "" {
			t.Errorf("%s %s has no X-Request-ID", test.method, test.path)
		}
		if response.Header().Get("Allow") != test.allow {
			t.Errorf("%s %s Allow = %q, want %q", test.method, test.path, response.Header().Get("Allow"), test.allow)
		}
	}
}

func TestHealthJSONAndTextRoutesShareOneSnapshot(t *testing.T) {
	server := testHandler(t)
	server.statsMu.Lock()
	server.requestsTotal = 1 << 33
	server.statsMu.Unlock()
	server.SetHealthDegradedReasons([]string{"server_token_invalid", "secrets_unreadable"})
	handler := server.Handler()
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"status":"degraded"`) || !strings.Contains(response.Body.String(), `"degraded_reasons":["server_token_invalid","secrets_unreadable"]`) {
		t.Fatalf("health JSON response = %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz", nil)
	request.Header.Set("Accept", "text/plain")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Header().Get("Content-Type") != "text/plain; charset=utf-8" || !strings.Contains(response.Body.String(), "status: degraded\n") {
		t.Fatalf("health Accept negotiation response = %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz", nil)
	request.Header.Set("Accept", "application/json, text/plain;q=0.5")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Header().Get("Content-Type") != "application/json; charset=utf-8" {
		t.Fatalf("health Accept quality selected %q", response.Header().Get("Content-Type"))
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz.txt", nil)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "text/plain; charset=utf-8" || !strings.Contains(response.Body.String(), "status: degraded\ndegraded_reasons: server_token_invalid, secrets_unreadable\n") || !strings.Contains(response.Body.String(), "stats.active_connections: 1\n") {
		t.Fatalf("health text response = %d %q", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodPost, "/api/v1/server/graphql", strings.NewReader(`{"query":"{ health { project { name } status version goVersion build { commit date } uptime mode dbType dbLocality timestamp features { geoip tor { status } i2p { provider } } checks { name status message } stats { name value } degradedReasons } }"}`))
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "private, no-store" || !strings.Contains(response.Body.String(), `"status":"degraded"`) || !strings.Contains(response.Body.String(), `"degradedReasons":["server_token_invalid","secrets_unreadable"]`) || !strings.Contains(response.Body.String(), `"name":"active_connections","value":1`) || !strings.Contains(response.Body.String(), `"name":"requests_total","value":8589934593`) {
		t.Fatalf("health GraphQL response does not match JSON: %d %s", response.Code, response.Body.String())
	}
}

func TestHealthResponseRequiredFieldsOrderAndFormats(t *testing.T) {
	handler := testHandler(t).Handler()
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("health status = %d", response.Code)
	}
	var body map[string]json.RawMessage
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"project", "status", "version", "go_version", "build", "uptime", "mode", "db_type", "db_locality", "timestamp", "features", "checks", "stats"} {
		if _, ok := body[key]; !ok {
			t.Errorf("health response is missing required key %q", key)
		}
	}
	var checks map[string]string
	if err := json.Unmarshal(body["checks"], &checks); err != nil {
		t.Fatalf("health check values are not strings: %v", err)
	}
	if checks["database"] == "" || checks["disk"] == "" || checks["scheduler"] == "" {
		t.Fatalf("health check response omits core statuses: %#v", checks)
	}
	ordered := []string{"\"project\"", "\"status\"", "\"version\"", "\"go_version\"", "\"build\"", "\"uptime\"", "\"mode\"", "\"db_type\"", "\"db_locality\"", "\"timestamp\"", "\"features\"", "\"checks\"", "\"stats\""}
	last := -1
	for _, key := range ordered {
		position := strings.Index(response.Body.String(), key)
		if position <= last {
			t.Fatalf("health JSON fields are not in required order at %s", key)
		}
		last = position
	}
	var payload struct {
		Timestamp string         `json:"timestamp"`
		Build     healthBuild    `json:"build"`
		Features  healthFeatures `json:"features"`
		Stats     healthStats    `json:"stats"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if _, err := time.Parse(time.RFC3339, payload.Timestamp); err != nil || !strings.HasSuffix(payload.Timestamp, "Z") {
		t.Errorf("health timestamp is not whole-second UTC RFC3339: %q", payload.Timestamp)
	}
	if _, err := time.Parse(time.RFC3339, payload.Build.Date); err != nil || !strings.HasSuffix(payload.Build.Date, "Z") {
		t.Errorf("health build.date is not whole-second UTC RFC3339: %q", payload.Build.Date)
	}
	if payload.Features.GeoIP != "active" || payload.Features.Tor.Status != "disabled" || payload.Features.I2P.Status != "disabled" || payload.Stats.ActiveConnections != 1 {
		t.Fatalf("health fixed feature/stat values are invalid: %#v", payload)
	}
}

func TestHealthReportsMaintenanceWhenDatabaseIsUnavailable(t *testing.T) {
	app := testHandler(t)
	app.SetMaintenanceReason("database_unavailable")
	lastAttempt := time.Date(2026, time.December, 23, 12, 0, 0, 0, time.UTC)
	nextAttempt := lastAttempt.Add(30 * time.Second)
	app.SetMaintenanceProgress(2, &lastAttempt, &nextAttempt, false)
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz", nil))
	var body healthResponse
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusServiceUnavailable || body.Status != "maintenance" || body.Checks["database"] != "error" {
		t.Fatalf("database maintenance response = HTTP %d, status %q, database check %+v", response.Code, body.Status, body.Checks["database"])
	}
	maintenance := body.Maintenance
	if maintenance == nil || maintenance.Reason != "database_unavailable" || maintenance.Message == "" || maintenance.Since == "" || !maintenance.SelfHealing.Enabled || maintenance.SelfHealing.Exhausted || maintenance.SelfHealing.Attempts != 2 || maintenance.SelfHealing.LastAttempt == nil || *maintenance.SelfHealing.LastAttempt != lastAttempt.Format(time.RFC3339) || maintenance.SelfHealing.NextAttempt == nil || *maintenance.SelfHealing.NextAttempt != nextAttempt.Format(time.RFC3339) {
		t.Fatalf("maintenance payload = %+v", maintenance)
	}
	frontendText := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
	request.Header.Set("User-Agent", "curl/8.0")
	app.Handler().ServeHTTP(frontendText, request)
	if !strings.Contains(frontendText.Body.String(), "Automatic recovery") || !strings.Contains(frontendText.Body.String(), "Next attempt") {
		t.Fatalf("maintenance frontend text is missing recovery guidance: %s", frontendText.Body.String())
	}
	html := httptest.NewRecorder()
	htmlRequest := httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
	htmlRequest.Header.Set("Accept", "text/html")
	app.Handler().ServeHTTP(html, htmlRequest)
	if html.Code != http.StatusServiceUnavailable || !strings.Contains(html.Body.String(), maintenance.Message) {
		t.Fatalf("maintenance HTML is missing guidance: %d %s", html.Code, html.Body.String())
	}
	apiText := httptest.NewRecorder()
	app.Handler().ServeHTTP(apiText, httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz.txt", nil))
	if apiText.Code != http.StatusServiceUnavailable || !strings.Contains(apiText.Body.String(), "maintenance.self_healing.attempts: 2") || !strings.Contains(apiText.Body.String(), "maintenance.self_healing.next_attempt: "+nextAttempt.Format(time.RFC3339)) {
		t.Fatalf("maintenance API text is missing retry state: %d %s", apiText.Code, apiText.Body.String())
	}
	graphql := httptest.NewRecorder()
	graphqlRequest := httptest.NewRequest(http.MethodPost, "/api/v1/server/graphql", strings.NewReader(`{"query":"{ health { status maintenance { reason message since selfHealing { enabled exhausted attempts lastAttempt nextAttempt } } } }"}`))
	graphqlRequest.Header.Set("Content-Type", "application/json")
	app.Handler().ServeHTTP(graphql, graphqlRequest)
	if graphql.Code != http.StatusOK || !strings.Contains(graphql.Body.String(), `"attempts":2`) || !strings.Contains(graphql.Body.String(), `"reason":"database_unavailable"`) {
		t.Fatalf("maintenance GraphQL response = %d %s", graphql.Code, graphql.Body.String())
	}
}

func TestHealthReportsPendingRestartAcrossFormatsAndStatusPrecedence(t *testing.T) {
	app := testHandler(t)
	app.SetRestartRequiredSettings([]string{"server.port", "ssl.enabled"})
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz", nil))
	var body healthResponse
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusOK || body.Status != "restart_required" || !body.PendingRestart || !reflect.DeepEqual(body.RestartReason, []string{"server.port", "ssl.enabled"}) {
		t.Fatalf("restart health response = HTTP %d, %+v", response.Code, body)
	}
	text := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
	request.Header.Set("User-Agent", "curl/8.0")
	app.Handler().ServeHTTP(text, request)
	if !strings.Contains(text.Body.String(), "Restart required") || !strings.Contains(text.Body.String(), "Listener address or port") || !strings.Contains(text.Body.String(), "TLS settings") {
		t.Fatalf("frontend text omitted translated restart guidance: %s", text.Body.String())
	}
	html := httptest.NewRecorder()
	htmlRequest := httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
	htmlRequest.Header.Set("Accept", "text/html")
	app.Handler().ServeHTTP(html, htmlRequest)
	if !strings.Contains(html.Body.String(), "Listener address or port") || !strings.Contains(html.Body.String(), "TLS settings") {
		t.Fatalf("restart HTML omitted guidance: %s", html.Body.String())
	}
	apiText := httptest.NewRecorder()
	app.Handler().ServeHTTP(apiText, httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz.txt", nil))
	if !strings.Contains(apiText.Body.String(), "pending_restart: true") || !strings.Contains(apiText.Body.String(), "restart_reason: server.port, ssl.enabled") {
		t.Fatalf("restart API text omitted state: %s", apiText.Body.String())
	}
	graphql := httptest.NewRecorder()
	graphqlRequest := httptest.NewRequest(http.MethodPost, "/api/v1/server/graphql", strings.NewReader(`{"query":"{ health { status pendingRestart restartReason } }"}`))
	graphqlRequest.Header.Set("Content-Type", "application/json")
	app.Handler().ServeHTTP(graphql, graphqlRequest)
	if graphql.Code != http.StatusOK || !strings.Contains(graphql.Body.String(), `"pendingRestart":true`) || !strings.Contains(graphql.Body.String(), `"restartReason":["server.port","ssl.enabled"]`) {
		t.Fatalf("restart GraphQL response = %d %s", graphql.Code, graphql.Body.String())
	}
	app.SetHealthDegradedReasons([]string{"configuration_warning"})
	if got := app.healthSnapshot(httptest.NewRequest(http.MethodGet, "/", nil)).Status; got != "degraded" {
		t.Fatalf("degraded status precedence = %q", got)
	}
	app.SetMaintenanceReason("database_unavailable")
	if got := app.healthSnapshot(httptest.NewRequest(http.MethodGet, "/", nil)).Status; got != "maintenance" {
		t.Fatalf("maintenance status precedence = %q", got)
	}
	app.SetShuttingDown()
	if got := app.healthSnapshot(httptest.NewRequest(http.MethodGet, "/", nil)).Status; got != "shutting_down" {
		t.Fatalf("shutdown status precedence = %q", got)
	}
}

func TestTorHealthUsesFixedOverlayContract(t *testing.T) {
	app := testHandler(t)
	for _, test := range []struct {
		name        string
		enabled     bool
		running     bool
		state       string
		hostname    string
		expose      bool
		wantStatus  string
		wantOverall string
		wantCheck   string
	}{
		{name: "disabled", state: "disabled", wantStatus: "disabled", wantOverall: "healthy"},
		{name: "starting", enabled: true, state: "starting", wantStatus: "starting", wantOverall: "healthy", wantCheck: "ok"},
		{name: "healthy hidden", enabled: true, running: true, state: "healthy", hostname: "example.onion", wantStatus: "healthy", wantOverall: "healthy", wantCheck: "ok"},
		{name: "healthy exposed", enabled: true, running: true, state: "healthy", hostname: "example.onion", expose: true, wantStatus: "healthy", wantOverall: "healthy", wantCheck: "ok"},
		{name: "unavailable", enabled: true, state: "unavailable", hostname: "secret.onion", expose: true, wantStatus: "unavailable", wantOverall: "degraded", wantCheck: "degraded"},
	} {
		t.Run(test.name, func(t *testing.T) {
			app.SetTorHealth(test.enabled, test.running, test.state, test.hostname, test.expose)
			got := app.healthSnapshot(httptest.NewRequest(http.MethodGet, "/server/healthz", nil))
			if got.Features.Tor.Status != test.wantStatus || got.Status != test.wantOverall {
				t.Fatalf("Tor health = %+v, overall %q", got.Features.Tor, got.Status)
			}
			if got.Features.Tor.Hostname != func() string {
				if test.enabled && test.running && test.expose {
					return test.hostname
				}
				return ""
			}() {
				t.Fatalf("Tor hostname leaked or missing: %q", got.Features.Tor.Hostname)
			}
			check, exists := got.Checks["tor"]
			if test.wantCheck == "" {
				if exists {
					t.Fatalf("disabled Tor emitted health check %+v", check)
				}
			} else if !exists || string(check) != test.wantCheck {
				t.Fatalf("Tor check = %+v, exists %t, want %q", check, exists, test.wantCheck)
			}
		})
	}
}

func TestI2PHealthUsesFixedOverlayContract(t *testing.T) {
	app := testHandler(t)
	const address = "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuv.b32.i2p"
	for _, test := range []struct {
		name, state, status, overall, check string
		enabled, running, expose            bool
	}{
		{name: "disabled", state: "disabled", status: "disabled", overall: "healthy"},
		{name: "no provider", enabled: true, state: "no_provider", status: "disabled", overall: "healthy"},
		{name: "starting", enabled: true, state: "starting", status: "starting", overall: "healthy", check: "ok"},
		{name: "building", enabled: true, state: "building", status: "starting", overall: "healthy", check: "ok"},
		{name: "running hidden", enabled: true, running: true, state: "running", status: "healthy", overall: "healthy", check: "ok"},
		{name: "running exposed", enabled: true, running: true, expose: true, state: "running", status: "healthy", overall: "healthy", check: "ok"},
		{name: "error", enabled: true, state: "error", status: "unavailable", overall: "degraded", check: "degraded"},
	} {
		t.Run(test.name, func(t *testing.T) {
			app.SetI2PHealth(test.enabled, test.running, test.state, address, "sam", test.expose)
			got := app.healthSnapshot(httptest.NewRequest(http.MethodGet, "/server/healthz", nil))
			if got.Features.I2P.State != test.state || got.Features.I2P.Status != test.status || got.Status != test.overall {
				t.Fatalf("I2P health = %+v, overall %q", got.Features.I2P, got.Status)
			}
			wantHostname := ""
			if test.enabled && test.running && test.expose {
				wantHostname = address
			}
			if got.Features.I2P.Hostname != wantHostname {
				t.Fatalf("I2P hostname = %q, want %q", got.Features.I2P.Hostname, wantHostname)
			}
			check, exists := got.Checks["i2p"]
			if test.check == "" {
				if exists {
					t.Fatalf("disabled I2P emitted health check %+v", check)
				}
			} else if !exists || string(check) != test.check {
				t.Fatalf("I2P check = %+v, exists %t, want %q", check, exists, test.check)
			}
		})
	}
}

func TestDegradedDatabaseMirrorHealthReportsFallback(t *testing.T) {
	app := testHandler(t)
	app.DBType = "postgres"
	app.DBLocality = "local"
	app.SetDatabaseHealthProbe(func(context.Context) error {
		return fmt.Errorf("%w: remote database unavailable", database.ErrDatabaseDegraded)
	})
	app.databaseMirrorStatusProbe = func(context.Context) (database.MirrorStatus, error) {
		return database.MirrorStatus{Mode: database.MirrorDegraded, Ready: true}, nil
	}
	if err := app.checkDatabaseHealth(context.Background()); err != nil {
		t.Fatalf("check database health: %v", err)
	}
	response := app.healthSnapshot(httptest.NewRequest(http.MethodGet, "/server/healthz", nil))
	if response.Status != "degraded" || response.Checks["database"] != "degraded" || response.Features.Database == nil || !response.Features.Database.Fallback {
		t.Fatalf("degraded mirror health = status %q, check %q, database feature %+v", response.Status, response.Checks["database"], response.Features.Database)
	}
}

func TestDatabaseFallbackFeatureOnlyAppearsForRemotePrimary(t *testing.T) {
	app := testHandler(t)
	request := httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
	local := app.healthSnapshot(request)
	if local.Features.Database != nil {
		t.Fatalf("local database emitted remote-only fallback feature: %+v", local.Features.Database)
	}
	app.DBType = "postgres"
	app.DBLocality = "local"
	remote := app.healthSnapshot(request)
	if remote.Features.Database == nil || remote.Features.Database.Fallback {
		t.Fatalf("healthy remote database feature = %+v, want present with fallback false", remote.Features.Database)
	}
}

func TestDatabaseSyncAPIErrorUsesMaintenanceContract(t *testing.T) {
	app := testHandler(t)
	app.databaseMirrorStatusProbe = func(context.Context) (database.MirrorStatus, error) {
		return database.MirrorStatus{Mode: database.MirrorSyncing}, nil
	}
	handler := app.Handler()
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/preferences/tokens/primary", nil)
	request.Header.Set("Accept", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	var body struct {
		OK      bool   `json:"ok"`
		Error   string `json:"error"`
		Details struct {
			Reason string `json:"reason"`
		} `json:"details"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusServiceUnavailable || response.Header().Get("Retry-After") != "5" ||
		response.Header().Get("X-Maintenance-Reason") != "database_sync" || body.OK || body.Error != "MAINTENANCE" || body.Details.Reason != "database_sync" {
		t.Fatalf("database sync response = HTTP %d, headers %v, body %+v", response.Code, response.Header(), body)
	}
}

func TestDatabaseHealthProbeIsCachedAndDoesNotExposeErrors(t *testing.T) {
	app := testHandler(t)
	probeCalled := make(chan struct{})
	var calls atomic.Int32
	app.SetDatabaseHealthProbe(func(context.Context) error {
		if calls.Add(1) == 1 {
			close(probeCalled)
		}
		return errors.New("database file /private/server.db is unavailable")
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := app.StartDatabaseHealthChecks(ctx)
	defer func() {
		cancel()
		<-done
	}()
	select {
	case <-probeCalled:
	case <-time.After(time.Second):
		t.Fatal("database health probe did not run")
	}
	deadline := time.After(time.Second)
	for app.healthSnapshot(httptest.NewRequest(http.MethodGet, "/", nil)).Checks["database"] != "error" {
		select {
		case <-deadline:
			t.Fatal("database health probe result was not cached")
		case <-time.After(time.Millisecond):
		}
	}
	before := calls.Load()
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz", nil))
	if response.Code != http.StatusServiceUnavailable || !strings.Contains(response.Body.String(), `"status":"unhealthy"`) || !strings.Contains(response.Body.String(), `"database":"error"`) {
		t.Fatalf("database probe failure health = HTTP %d %s", response.Code, response.Body.String())
	}
	if strings.Contains(response.Body.String(), "/private/server.db") || calls.Load() != before {
		t.Fatalf("health request leaked probe details or ran a live probe: calls=%d body=%s", calls.Load(), response.Body.String())
	}
}

func TestRefreshCoreHealthRunsDatabaseCacheAndDiskProbes(t *testing.T) {
	app := testHandler(t)
	var databaseCalls, cacheCalls atomic.Int32
	app.SetDatabaseHealthProbe(func(context.Context) error {
		databaseCalls.Add(1)
		return nil
	})
	app.SetCacheHealthProbe(true, func(context.Context) error {
		cacheCalls.Add(1)
		return nil
	})
	if err := app.RefreshCoreHealth(context.Background(), t.TempDir()); err != nil {
		t.Fatalf("refresh core health: %v", err)
	}
	if databaseCalls.Load() != 1 || cacheCalls.Load() != 1 {
		t.Fatalf("health probe calls = database:%d cache:%d", databaseCalls.Load(), cacheCalls.Load())
	}
	checks := app.healthSnapshot(httptest.NewRequest(http.MethodGet, "/", nil)).Checks
	if checks["database"] != "ok" || checks["cache"] != "ok" || checks["disk"] != "ok" {
		t.Fatalf("refreshed core checks = %+v", checks)
	}
}

func TestRefreshCoreHealthSanitizesProbeFailures(t *testing.T) {
	app := testHandler(t)
	app.SetCacheHealthProbe(true, func(context.Context) error {
		return errors.New("redis://private.example:6379 is unavailable")
	})
	err := app.RefreshCoreHealth(context.Background(), t.TempDir())
	if err == nil || strings.Contains(err.Error(), "private.example") {
		t.Fatalf("cache probe failure exposed backend details: %v", err)
	}
	checks := app.healthSnapshot(httptest.NewRequest(http.MethodGet, "/", nil)).Checks
	if checks["cache"] != "error" || checks["disk"] != "ok" {
		t.Fatalf("failed core checks = %+v", checks)
	}
}

func TestCheckDiskProbesAndRemovesItsTemporaryFile(t *testing.T) {
	directory := t.TempDir()
	if err := checkDisk(directory); err != nil {
		t.Fatalf("healthy temporary data directory probe failed: %v", err)
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("disk health probe left %d temporary files", len(entries))
	}
	if err := checkDisk(directory + "/missing"); err == nil {
		t.Fatal("disk health probe accepted a missing data directory")
	}
}

func TestDiskHealthStatusIsCachedAndAffectsOverallStatus(t *testing.T) {
	for _, test := range []struct {
		name      string
		directory string
		want      string
	}{
		{name: "available", directory: t.TempDir(), want: "ok"},
		{name: "missing", directory: t.TempDir() + "/missing", want: "error"},
	} {
		t.Run(test.name, func(t *testing.T) {
			app := testHandler(t)
			ctx, cancel := context.WithCancel(context.Background())
			done := app.StartDiskHealthChecks(ctx, test.directory)
			defer func() {
				cancel()
				<-done
			}()
			deadline := time.After(time.Second)
			for {
				app.databaseHealthMu.RLock()
				cachedStatus := app.diskHealthStatus
				app.databaseHealthMu.RUnlock()
				if cachedStatus != test.want {
					select {
					case <-deadline:
						t.Fatalf("disk health status = %q, want %q", cachedStatus, test.want)
					case <-time.After(time.Millisecond):
						continue
					}
				}
				response := httptest.NewRecorder()
				app.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz", nil))
				var payload healthResponse
				if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
					t.Fatal(err)
				}
				if string(payload.Checks["disk"]) == test.want {
					wantStatus := "healthy"
					wantHTTP := http.StatusOK
					if test.want == "error" {
						wantStatus = "unhealthy"
						wantHTTP = http.StatusServiceUnavailable
					}
					if payload.Status != wantStatus || response.Code != wantHTTP {
						t.Fatalf("disk %s health = HTTP %d, status %q", test.want, response.Code, payload.Status)
					}
					return
				}
				t.Fatalf("cached disk status %q was not returned by health: HTTP %d %s", cachedStatus, response.Code, response.Body.String())
			}
		})
	}
}

func TestCacheHealthFailureDegradesWithoutExposingBackendError(t *testing.T) {
	app := testHandler(t)
	app.SetCacheHealthProbe(true, func(context.Context) error {
		return errors.New("redis://private.example:6379 is unavailable")
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := app.StartCacheHealthChecks(ctx)
	defer func() {
		cancel()
		<-done
	}()
	deadline := time.After(time.Second)
	for {
		app.databaseHealthMu.RLock()
		status := app.cacheHealthStatus
		app.databaseHealthMu.RUnlock()
		if status == "error" {
			response := httptest.NewRecorder()
			app.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz", nil))
			if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"status":"degraded"`) || !strings.Contains(response.Body.String(), `"cache":"error"`) || strings.Contains(response.Body.String(), "private.example") {
				t.Fatalf("cache outage health response = HTTP %d %s", response.Code, response.Body.String())
			}
			return
		}
		select {
		case <-deadline:
			t.Fatalf("cache health status = %q, want error", status)
		case <-time.After(time.Millisecond):
		}
	}
}

func TestHealthMaintenanceSelfHealingExhaustionStopsRetries(t *testing.T) {
	app := testHandler(t)
	app.SetMaintenanceReason("database_unavailable")
	lastAttempt := time.Date(2026, time.December, 23, 12, 0, 0, 0, time.UTC)
	app.SetMaintenanceProgress(3, &lastAttempt, nil, true)
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz", nil))
	var body healthResponse
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Maintenance == nil || body.Maintenance.SelfHealing.Enabled || !body.Maintenance.SelfHealing.Exhausted || body.Maintenance.SelfHealing.Attempts != 3 || body.Maintenance.SelfHealing.NextAttempt != nil {
		t.Fatalf("exhausted maintenance state = %+v", body.Maintenance)
	}
	text := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
	request.Header.Set("User-Agent", "curl/8.0")
	app.Handler().ServeHTTP(text, request)
	if !strings.Contains(text.Body.String(), "Automatic recovery attempts have stopped") {
		t.Fatalf("frontend text does not show exhausted recovery: %s", text.Body.String())
	}
}

func TestHealthStatsCountRequestsAndExcludeHealthProbes(t *testing.T) {
	app := testHandler(t)
	handler := app.Handler()
	for _, target := range []string{"/api/v1/dictionaries", "/api/healthz", "/server/healthz"} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, target, nil))
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/server/healthz", nil))
	var body healthResponse
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Stats.RequestsTotal != 1 || body.Stats.Requests24h != 1 || body.Stats.ActiveConnections != 1 {
		t.Fatalf("health stats = %+v, want 1 counted request and one active health request", body.Stats)
	}
}

func TestHealthStatsSnapshotExpiresBucketsByRollingHour(t *testing.T) {
	app := &Server{}
	now := time.Date(2026, time.December, 23, 15, 30, 0, 0, time.UTC)
	hour := now.Unix() / 3600
	app.requestBuckets[hour%24] = requestBucket{hour: hour, count: 2}
	app.requestBuckets[(hour-23)%24] = requestBucket{hour: hour - 23, count: 3}
	app.requestBuckets[(hour-25)%24] = requestBucket{hour: hour - 25, count: 7}
	if got := app.healthStatsSnapshot(now).Requests24h; got != 5 {
		t.Fatalf("rolling 24-hour requests = %d, want 5", got)
	}
}

func TestCompactUptimeUsesSpecifiedUnits(t *testing.T) {
	for _, test := range []struct {
		seconds int
		want    string
	}{{0, "0s"}, {45, "45s"}, {60, "1m"}, {24 * 60 * 60, "1d"}, {26*60*60 + 4*60, "1d 2h 4m"}} {
		if got := compactUptime(time.Duration(test.seconds) * time.Second); got != test.want {
			t.Errorf("compactUptime(%d seconds) = %q, want %q", test.seconds, got, test.want)
		}
	}
}

func TestHealthDevelopmentVersionUsesCommitIdentity(t *testing.T) {
	server := &Server{BuildCommit: "abcdef1"}
	if got := server.healthSnapshot(httptest.NewRequest(http.MethodGet, "/server/healthz", nil)).Version; got != "abcdef1" {
		t.Fatalf("health version = %q, want commit identity", got)
	}
}

func TestHumanUptimeUsesLocalizedPluralUnits(t *testing.T) {
	for _, test := range []struct {
		language string
		duration time.Duration
		want     string
	}{
		{"en", 45 * time.Second, "45 seconds"},
		{"en", time.Second, "1 second"},
		{"en", time.Minute, "1 minute"},
		{"en", 2*time.Hour + 16*time.Minute, "2 hours 16 minutes"},
		{"en", 26*time.Hour + 4*time.Minute, "1 day 2 hours"},
		{"fr", time.Minute, "1 minute"},
		{"ar", 2 * time.Second, "ثانيتان"},
	} {
		if got := humanUptime(test.duration, test.language); got != test.want {
			t.Errorf("humanUptime(%s, %s) = %q, want %q", test.duration, test.language, got, test.want)
		}
	}
}

func TestHealthContentNegotiationUsesExplicitPriorityAndClientType(t *testing.T) {
	testCases := []struct {
		name, path, accept, userAgent, contentType string
	}{
		{"API JSON outranks higher quality text", "/api/v1/server/healthz", "application/json;q=0.1, text/plain;q=1", "", "application/json"},
		{"API text explicit choice", "/api/v1/server/healthz", "text/plain", "", "text/plain"},
		{"API curl fallback", "/api/v1/server/healthz", "*/*", "curl/8.0", "text/plain"},
		{"API exact media type", "/api/v1/server/healthz", "application/jsonp", "curl/8.0", "text/plain"},
		{"API missing user agent defaults to JSON", "/api/v1/server/healthz", "*/*", "", "application/json"},
		{"frontend JSON outranks HTML", "/server/healthz", "application/json;q=0.1, text/html;q=1", "", "application/json"},
		{"frontend HTML outranks text", "/server/healthz", "text/html;q=0.1, text/plain;q=1", "", "text/html"},
		{"frontend text explicit choice", "/server/healthz", "text/plain", "", "text/plain"},
		{"frontend CLI fallback", "/server/healthz", "*/*", "dict-cli/1.0", "application/json"},
		{"frontend text browser fallback", "/server/healthz", "*/*", "lynx/2.9", "text/html"},
		{"frontend curl fallback", "/server/healthz", "*/*", "curl/8.0", "text/plain"},
		{"frontend missing user agent defaults to HTML", "/server/healthz", "*/*", "", "text/html"},
	}
	for _, test := range testCases {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, test.path, nil)
			request.Header.Set("Accept", test.accept)
			request.Header.Set("User-Agent", test.userAgent)
			response := httptest.NewRecorder()
			testHandler(t).Handler().ServeHTTP(response, request)
			if response.Code != http.StatusOK || !strings.Contains(response.Header().Get("Content-Type"), test.contentType) {
				t.Fatalf("format = %d %q, want %q", response.Code, response.Header().Get("Content-Type"), test.contentType)
			}
		})
	}
}

func TestHealthAPIReportsConfigurationDegradedReasons(t *testing.T) {
	app := testHandler(t)
	app.SetHealthDegradedReasons([]string{"server_token_invalid"})
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, httptest.NewRequest("GET", "/api/v1/server/healthz", nil))
	var body struct {
		Status          string   `json:"status"`
		DegradedReasons []string `json:"degraded_reasons"`
	}
	if err := json.NewDecoder(response.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if body.Status != "degraded" || len(body.DegradedReasons) != 1 || body.DegradedReasons[0] != "server_token_invalid" {
		t.Fatalf("health status/reasons = %q/%v", body.Status, body.DegradedReasons)
	}
}

func TestSearchAndDictionaryFormsAcceptPostRedirectGet(t *testing.T) {
	handler := testHandler(t).Handler()
	for _, check := range []struct {
		path string
		form url.Values
		want []string
	}{
		{path: "/search", form: url.Values{"term": {"hello world"}, "database": {"eng-fra"}, "strategy": {"prefix"}, "lang": {"fr"}}, want: []string{"q=hello+world", "database=eng-fra", "strategy=prefix", "lang=fr"}},
		{path: "/dictionaries", form: url.Values{"language": {"en"}, "content_type": {"dictionary"}, "lang": {"fr"}}, want: []string{"language=en", "content_type=dictionary", "lang=fr"}},
	} {
		csrf := testSignedCSRF("")
		check.form.Set("csrf_token", csrf)
		request := httptest.NewRequest(http.MethodPost, check.path, strings.NewReader(check.form.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.AddCookie(&http.Cookie{Name: csrfTokenCookieName, Value: csrf})
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusSeeOther {
			t.Errorf("POST %s status = %d, want %d", check.path, response.Code, http.StatusSeeOther)
		}
		if !strings.HasPrefix(response.Header().Get("Location"), check.path+"?") {
			t.Errorf("POST %s redirect = %q", check.path, response.Header().Get("Location"))
		}
		for _, expected := range check.want {
			if !strings.Contains(response.Header().Get("Location"), expected) {
				t.Errorf("POST %s redirect %q does not contain %q", check.path, response.Header().Get("Location"), expected)
			}
		}
	}
	for _, path := range []string{"/", "/search", "/dictionaries"} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
		body := response.Body.String()
		if !strings.Contains(strings.ToLower(body), `method="get"`) {
			t.Errorf("%s form does not use a GET fallback", path)
		}
		if strings.Contains(body, `<button type="submit"`) && !strings.Contains(body, `data-loading-text=`) {
			t.Errorf("%s submit button has no loading text", path)
		}
		if path == "/search" && strings.Contains(body, `class="result-list"`) {
			t.Error("empty search page unexpectedly rendered the dictionary catalog")
		}
	}
}

func TestSearchGETFormUsesSharedComponentsAndPreservesQuery(t *testing.T) {
	handler := testHandler(t).Handler()
	request := httptest.NewRequest(http.MethodGet, "/search?q=hello&database=eng-fra&strategy=prefix&lang=en", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("search status = %d", response.Code)
	}
	for _, markup := range []string{
		`class="search-form" role="search" action="/search" method="get"`,
		`class="input search-form-input" id="search-q"`,
		`id="search-q" name="q" type="search" value="hello"`,
		`id="search-database" name="database"`,
		`id="search-strategy" name="strategy"`,
		`value="prefix" selected`,
		`class="result-list"`,
	} {
		if !strings.Contains(response.Body.String(), markup) {
			t.Errorf("search response is missing shared pattern markup %q", markup)
		}
	}
}

func TestSearchPageCanonicalizesCaseInsensitiveFilterState(t *testing.T) {
	handler := testHandler(t).Handler()
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/search?q=to&database=ENG-FRA&strategy=PREFIX&lang=en", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("search status = %d", response.Code)
	}
	for _, expected := range []string{
		`<option value="eng-fra" selected>`,
		`<option value="prefix" selected>`,
	} {
		if !strings.Contains(response.Body.String(), expected) {
			t.Errorf("search page did not reflect canonical filter state %q", expected)
		}
	}
}

func TestPublicSearchLabelsAndResponsiveCSSFollowAccessibilityRules(t *testing.T) {
	handler := testHandler(t).Handler()
	for _, test := range []struct {
		path, fieldID string
	}{
		{path: "/", fieldID: "homepage-search-q"},
		{path: "/search", fieldID: "search-q"},
	} {
		t.Run(test.path, func(t *testing.T) {
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, test.path, nil))
			if response.Code != http.StatusOK {
				t.Fatalf("page status = %d", response.Code)
			}
			label := `<label class="form-group-label" for="` + test.fieldID + `">`
			if !strings.Contains(response.Body.String(), label) {
				t.Errorf("search field %q does not have a visible label", test.fieldID)
			}
		})
	}

	css, err := readProjectStylesheetsForTest(t)
	if err != nil {
		t.Fatal(err)
	}
	stylesheet := string(css)
	if strings.Contains(stylesheet, "100vw") {
		t.Error("stylesheet uses a prohibited 100vw width")
	}
	for _, inset := range []string{"safe-area-inset-top", "safe-area-inset-right", "safe-area-inset-bottom", "safe-area-inset-left"} {
		if !strings.Contains(stylesheet, inset) {
			t.Errorf("fixed drawer is missing %s padding", inset)
		}
	}
	if !strings.Contains(stylesheet, "/* lg */\n@media (min-width: 1024px)") {
		t.Error("each lg viewport query must have its named breakpoint marker")
	}
}

func TestSearchNoResultsShowsLocalizedEmptyStateAndClearsFilters(t *testing.T) {
	handler := testHandler(t).Handler()
	request := httptest.NewRequest(http.MethodGet, "/search?q=unmatched-term&database=eng-fra&strategy=prefix&lang=en", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("search status = %d", response.Code)
	}
	for _, expected := range []string{
		`class="empty-state" role="status"`,
		`class="empty-state-icon" aria-hidden="true" focusable="false"`,
		`class="empty-state-title">No results found for “unmatched-term”</h2>`,
		`class="empty-state-message">Try another term or clear the selected filters.</p>`,
		`href="/search?q=unmatched-term&amp;lang=en">Reset</a>`,
		`id="search-q" name="q" type="search" value="unmatched-term"`,
	} {
		if !strings.Contains(response.Body.String(), expected) {
			t.Errorf("search empty state is missing %q", expected)
		}
	}
}

func TestSearchInvalidFieldsExposeInlineAccessibleErrors(t *testing.T) {
	handler := testHandler(t).Handler()
	for _, test := range []struct {
		name, query, field, errorID, message string
	}{
		{"long term", "/search?q=" + strings.Repeat("a", 257), `id="search-q"`, "search-q-error", "The term is too long."},
		{"unknown strategy", "/search?q=hello&strategy=unsupported", `id="search-strategy"`, "search-strategy-error", "The matching request is invalid."},
	} {
		t.Run(test.name, func(t *testing.T) {
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, test.query, nil))
			if response.Code != http.StatusOK {
				t.Fatalf("search status = %d", response.Code)
			}
			body := response.Body.String()
			if !strings.Contains(body, test.field) || !strings.Contains(body, `aria-invalid="true" aria-describedby="`+test.errorID+`"`) {
				t.Errorf("invalid field does not point to its error: %s", body)
			}
			if !strings.Contains(body, `<span class="form-group-error" id="`+test.errorID+`" role="alert">`+test.message+`</span>`) {
				t.Errorf("search response is missing its inline alert %q", test.message)
			}
		})
	}
}

func TestInvalidMatchStrategiesAreRejectedByAPIAndGraphQL(t *testing.T) {
	handler := testHandler(t).Handler()
	request := httptest.NewRequest(http.MethodGet, "/api/v1/matches?term=hello&strategy=unsupported", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnprocessableEntity || !strings.Contains(response.Body.String(), "matching request is invalid") {
		t.Fatalf("invalid match strategy API response = %d %s", response.Code, response.Body.String())
	}

	request = httptest.NewRequest(http.MethodPost, "/api/v1/server/graphql", strings.NewReader(`{"query":"{ matches(term: \"hello\", strategy: \"unsupported\") { database matches } }"}`))
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"status":422`) || !strings.Contains(response.Body.String(), "matching request is invalid") {
		t.Fatalf("invalid match strategy GraphQL response = %d %s", response.Code, response.Body.String())
	}
}

func TestMissingEntryShowsLocalizedEmptyStateAndSearchAction(t *testing.T) {
	handler := testHandler(t).Handler()
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/entry?database=eng-fra&headword=definitely-not-a-dictionary-entry&lang=fr", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("missing entry status = %d", response.Code)
	}
	for _, expected := range []string{
		`class="empty-state" role="status"`,
		`class="empty-state-icon" aria-hidden="true" focusable="false"`,
		`class="empty-state-title">Aucune entrée trouvée.</h2>`,
		`class="empty-state-message">Essayez un autre mot vedette ou recherchez dans tous les dictionnaires.</p>`,
		`href="/search?lang=fr">Réinitialiser</a>`,
	} {
		if !strings.Contains(response.Body.String(), expected) {
			t.Errorf("entry empty state is missing %q", expected)
		}
	}
}

func TestEntryPageRequiresDatabaseAndHeadword(t *testing.T) {
	handler := testHandler(t).Handler()
	for _, path := range []string{
		"/entry?lang=en",
		"/entry?database=eng-fra&lang=en",
		"/entry?headword=hello&lang=en",
		"/entry?database=+&headword=+&lang=en",
	} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
		if response.Code != http.StatusOK {
			t.Errorf("GET %s status = %d, want %d", path, response.Code, http.StatusOK)
		}
		if !strings.Contains(response.Body.String(), "Database and headword are required.") {
			t.Errorf("GET %s did not show the localized required-fields error", path)
		}
		if strings.Contains(response.Body.String(), `class="empty-state"`) {
			t.Errorf("GET %s treated missing entry fields as a not-found lookup", path)
		}
	}
}

func TestEntryPageShowsSourceProvenanceForCaseInsensitiveDatabaseName(t *testing.T) {
	app := testHandler(t)
	if source, exists := app.Catalog.Source("eng-fra"); !exists || source.Key == "" {
		t.Fatalf("canonical source lookup failed: %#v, exists=%t", source, exists)
	}
	entries, lookupErr := app.lookup(httptest.NewRequest(http.MethodGet, "/", nil), "ENG-FRA", "exact", "to")
	if lookupErr != "" || len(entries) == 0 {
		t.Fatalf("case-insensitive entry lookup = %d entries, %q", len(entries), lookupErr)
	}
	if entries[0].Source == "" {
		t.Fatal("lookup result omitted the source key")
	}
	source, exists := app.Catalog.Source(entries[0].Source)
	if !exists {
		t.Fatalf("source key %q was not present in the catalog", entries[0].Source)
	}
	var rendered strings.Builder
	if err := pageTemplate.Execute(&rendered, pageData{Page: "entry", Source: source, T: map[string]string{"source.provenance": "Source provenance"}}); err != nil {
		t.Fatalf("render entry page fixture: %v", err)
	}
	if !strings.Contains(rendered.String(), "<h2>Source provenance</h2>") {
		t.Fatal("entry page template omitted provided source provenance")
	}
	handler := app.Handler()
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/entry?database=ENG-FRA&headword=to&lang=en", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("entry status = %d", response.Code)
	}
	if !strings.Contains(response.Body.String(), "<h2>Source provenance</h2>") {
		t.Fatal("entry page omitted source provenance for a case-insensitive database name")
	}
	if !strings.Contains(response.Body.String(), "1 search result") {
		t.Fatal("entry page omitted the result count")
	}
}

func TestDictionaryFilterEmptyStateIncludesDecorativeIcon(t *testing.T) {
	handler := testHandler(t).Handler()
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/dictionaries?language=zz&lang=en", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("dictionary filter status = %d", response.Code)
	}
	for _, expected := range []string{
		`class="empty-state" role="status"`,
		`class="empty-state-icon" aria-hidden="true" focusable="false"`,
		`class="empty-state-title">No dictionaries match these filters.</h2>`,
		`class="empty-state-message">Try different filters, or clear them to see every dictionary.</p>`,
		`href="/dictionaries?lang=en">Clear filters</a>`,
	} {
		if !strings.Contains(response.Body.String(), expected) {
			t.Errorf("dictionary empty state is missing %q", expected)
		}
	}
}

func TestSearchResultsPaginateAndPreserveFilters(t *testing.T) {
	server := testHandler(t)
	server.DICT = pagingTestCatalog{}
	handler := server.Handler()
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/search?q=all&database=testdb&strategy=exact&lang=en&page=2&limit=100", nil)
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("search page status = %d", response.Code)
	}
	body := response.Body.String()
	for _, expected := range []string{
		"251 search results",
		"Page 2 of 3",
		`href="/search?q=all&amp;database=testdb&amp;strategy=exact&amp;lang=en&amp;page=1&amp;limit=100" rel="prev"`,
		`href="/search?q=all&amp;database=testdb&amp;strategy=exact&amp;lang=en&amp;page=1&amp;limit=100">1</a>`,
		`href="/search?q=all&amp;database=testdb&amp;strategy=exact&amp;lang=en&amp;page=2&amp;limit=100" aria-current="page">2</a>`,
		`href="/search?q=all&amp;database=testdb&amp;strategy=exact&amp;lang=en&amp;page=3&amp;limit=100" rel="next"`,
	} {
		if !strings.Contains(body, expected) {
			t.Errorf("search page does not contain %q", expected)
		}
	}
	if count := strings.Count(body, `class="result-item"`); count != 100 {
		t.Fatalf("page two result count = %d; want 100", count)
	}
	lastPage := httptest.NewRecorder()
	handler.ServeHTTP(lastPage, httptest.NewRequest(http.MethodGet, "/search?q=all&page=3&limit=100", nil))
	if !strings.Contains(lastPage.Body.String(), `<span class="pagination-link" aria-disabled="true">Next</span>`) {
		t.Fatal("last page does not render an unavailable next control")
	}
	apiResponse := httptest.NewRecorder()
	handler.ServeHTTP(apiResponse, httptest.NewRequest(http.MethodGet, "/api/v1/definitions?term=all&database=testdb&page=3&limit=100", nil))
	var apiBody definitionListResponse
	if err := json.NewDecoder(apiResponse.Body).Decode(&apiBody); err != nil {
		t.Fatal(err)
	}
	if apiResponse.Code != http.StatusOK || apiBody.Pagination.Total != 251 || apiBody.Pagination.Pages != 3 || len(apiBody.Data) != 51 {
		t.Fatalf("definition page = %d, total=%d, pages=%d, entries=%d", apiResponse.Code, apiBody.Pagination.Total, apiBody.Pagination.Pages, len(apiBody.Data))
	}

	csrf := testSignedCSRF("")
	form := url.Values{"csrf_token": {csrf}, "q": {"all"}, "database": {"testdb"}, "strategy": {"exact"}, "lang": {"en"}, "limit": {"100"}}
	post := httptest.NewRequest(http.MethodPost, "/search", strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.AddCookie(&http.Cookie{Name: csrfTokenCookieName, Value: csrf})
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, post)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/search?database=testdb&lang=en&limit=100&q=all&strategy=exact" {
		t.Fatalf("search POST redirect = %d %q", response.Code, response.Header().Get("Location"))
	}
}

func TestPaginationWindowIsBoundedAndMarksGaps(t *testing.T) {
	links, leadingGap, trailingGap := paginationWindow(10, 20)
	if len(links) > 7 || !leadingGap || !trailingGap {
		t.Fatalf("pagination window = %v, gaps %t/%t", links, leadingGap, trailingGap)
	}
	if links[0] != 1 || links[len(links)-1] != 20 || !slices.Contains(links, 10) {
		t.Fatalf("pagination window does not include boundary and current pages: %v", links)
	}
	links, leadingGap, trailingGap = paginationWindow(2, 3)
	if leadingGap || trailingGap || !slices.Equal(links, []int{1, 2, 3}) {
		t.Fatalf("short pagination window = %v, gaps %t/%t", links, leadingGap, trailingGap)
	}
}

func TestGraphQLRejectsInvalidRequests(t *testing.T) {
	server := testHandler(t)
	handler := server.Handler()
	request := httptest.NewRequest("POST", "/api/v1/server/graphql", strings.NewReader("{}"))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("missing query status = %d, want %d", response.Code, http.StatusUnprocessableEntity)
	}
	request = httptest.NewRequest("GET", "/api/v1/server/graphql?query=%7B%20missing%20%7D", nil)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != 200 || !strings.Contains(response.Body.String(), "errors") {
		t.Fatalf("unknown GraphQL field response = %d %s", response.Code, response.Body.String())
	}
}

func TestDefinitionAPIReturnsSourceAttribution(t *testing.T) {
	server := testHandler(t)
	request := httptest.NewRequest("GET", "/api/v1/definitions?database=eng-fra&term=to", nil)
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	if response.Code != 200 {
		t.Fatalf("status = %d: %s", response.Code, response.Body.String())
	}
	for _, value := range []string{`"headword":"to"`, `"source":"freedict-eng-fra-0.1.6"`, `"license":"GPL-2.0-or-later"`} {
		if !strings.Contains(response.Body.String(), value) {
			t.Errorf("definition response missing %s: %s", value, response.Body.String())
		}
	}
}

func TestThemePreferencesRequireCSRFAndSetCookie(t *testing.T) {
	handler := testHandler(t).Handler()
	get := httptest.NewRecorder()
	handler.ServeHTTP(get, httptest.NewRequest(http.MethodGet, "/?lang=en", nil))
	token := ""
	for _, cookie := range get.Result().Cookies() {
		if cookie.Name == csrfTokenCookieName {
			token = cookie.Value
		}
	}
	if token == "" {
		t.Fatal("page did not set CSRF cookie")
	}
	form := url.Values{"csrf_token": {token}, "theme": {"light"}, "consent_preferences": {"on"}}
	request := httptest.NewRequest(http.MethodPost, "/server/preferences", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", "http://example.com")
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.AddCookie(&http.Cookie{Name: csrfTokenCookieName, Value: token})
	request.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.PathEscape(`{"essential":true,"preferences":true,"analytics":false,"timestamp":1704067200}`)})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/" {
		t.Fatalf("preference response = %d %q", response.Code, response.Header().Get("Location"))
	}
	found := false
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == "theme" && cookie.Value == "light" {
			found = cookie.HttpOnly && cookie.SameSite == http.SameSiteLaxMode && cookie.Path == "/"
		}
	}
	if !found {
		t.Fatal("theme cookie was not set with the required preference attributes")
	}
}

func TestPreferencesPageHasOneCombinedFormAndNativeReset(t *testing.T) {
	response := httptest.NewRecorder()
	testHandler(t).Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/server/preferences", nil))
	body := response.Body.String()
	for _, required := range []string{`class="preferences-form"`, `name="consent_form"`, `name="theme"`, `name="lang"`, `id="language"`, `name="consent_preferences"`, `name="consent_analytics"`, `popovertarget="preferences-reset"`, `id="preferences-reset" class="reset-popover" popover`, `name="action" value="reset"`, `href="/server/preferences#language" lang="en">English</a>`, i18n.Text("en", "preferences.reset.warning")} {
		if !strings.Contains(body, required) {
			t.Errorf("preferences page missing %q", required)
		}
	}
	popoverStart := strings.Index(body, `id="preferences-reset"`)
	if popoverStart < 0 {
		t.Fatal("preferences reset popover was not rendered")
	}
	formStart := strings.Index(body, `<form method="post" action="/server/preferences" class="preferences-form">`)
	if formStart < 0 {
		t.Fatal("single preferences save form was not rendered")
	}
	formEnd := strings.Index(body[formStart:], `</form>`)
	if formEnd < 0 {
		t.Fatal("preferences save form did not close")
	}
	preferencesForm := body[formStart : formStart+formEnd+len(`</form>`)]
	popoverInForm := strings.Index(preferencesForm, `<section id="preferences-reset"`)
	if popoverInForm < 0 {
		t.Fatal("preferences reset popover is outside the save form")
	}
	if strings.Count(body, `<form method="post" action="/server/preferences"`) != 1 ||
		strings.Count(preferencesForm[:popoverInForm], `type="submit"`) != 1 ||
		strings.Count(preferencesForm[:popoverInForm], `popovertarget="preferences-reset"`) != 1 ||
		!strings.Contains(preferencesForm[:popoverInForm], `class="btn btn-secondary" href="/"`) {
		t.Fatalf("preferences page does not have one Save/Cancel/Reset form: %s", preferencesForm[:popoverInForm])
	}
	actions := preferencesForm[:popoverInForm]
	saveAction := strings.Index(actions, `name="action" value="save"`)
	cancelAction := strings.Index(actions, `class="btn btn-secondary" href="/"`)
	resetAction := strings.Index(actions, `class="btn btn-danger" type="button" popovertarget="preferences-reset"`)
	if saveAction < 0 || cancelAction < 0 || resetAction < 0 || !(saveAction < cancelAction && cancelAction < resetAction) || !strings.Contains(actions, `<div class="form-actions">`) {
		t.Fatalf("preferences actions must be one row in Save, Cancel, Reset order: %s", actions)
	}
	popoverEnd := strings.Index(body[popoverStart:], `</section>`)
	if popoverEnd < 0 {
		t.Fatal("preferences reset popover did not close")
	}
	popover := body[popoverStart : popoverStart+popoverEnd]
	if strings.Count(popover, `type="submit"`) != 1 || !strings.Contains(popover, `name="action" value="reset"`) {
		t.Fatalf("reset popover does not have exactly one reset submit action: %s", popover)
	}
	if strings.Contains(body, `id="cookie-consent"`) || strings.Contains(body, `action="/server/consent"`) || strings.Contains(body, `action="/server/ccpa"`) {
		t.Fatal("preferences page rendered duplicate consent or CCPA forms")
	}
}

func TestPreferencesLanguageSelectorStartsWithAutomaticAndNativeLanguageTags(t *testing.T) {
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/server/preferences", nil)
	request.Header.Set("Accept-Language", "fr")
	testHandler(t).Handler().ServeHTTP(response, request)
	body := response.Body.String()
	automatic := `<option value="" selected lang="fr">Automatique (Français)</option>`
	if !strings.Contains(body, automatic) {
		start := strings.Index(body, `<option value=""`)
		end := start + 180
		if start < 0 {
			start, end = 0, min(len(body), 180)
		} else if end > len(body) {
			end = len(body)
		}
		t.Fatalf("language selector missing automatic option %q; got %q", automatic, body[start:end])
	}
	if !strings.Contains(body, `<option value="ar" lang="ar">العربية</option>`) {
		t.Fatal("language option is missing its native lang attribute")
	}
	if strings.Count(body, `name="lang"`) != 1 {
		t.Fatal("preferences page does not have exactly one language selector")
	}
}

func TestAutomaticLanguagePreferenceDeletesLanguageCookie(t *testing.T) {
	handler := testHandler(t).Handler()
	request := httptest.NewRequest(http.MethodPost, "/server/preferences", strings.NewReader("csrf_token="+testSignedCSRF("")+"&lang="))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", "http://example.com")
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.AddCookie(&http.Cookie{Name: csrfTokenCookieName, Value: testSignedCSRF("")})
	request.AddCookie(&http.Cookie{Name: "lang", Value: "fr"})
	request.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.PathEscape(`{"essential":true,"preferences":true,"analytics":false,"timestamp":1704067200}`)})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("automatic preference response = %d", response.Code)
	}
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == "lang" && cookie.MaxAge < 0 {
			return
		}
	}
	t.Fatal("automatic language preference did not delete the language cookie")
}

func TestLanguageQueryPinsCookieOnlyWithPreferencesConsent(t *testing.T) {
	handler := testHandler(t).Handler()
	request := httptest.NewRequest(http.MethodGet, "/?lang=fr", nil)
	request.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.PathEscape(`{"essential":true,"preferences":true,"analytics":false,"timestamp":1704067200}`)})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == "lang" && cookie.Value == "fr" && cookie.MaxAge == 31536000 {
			return
		}
	}
	t.Fatal("consented language query did not pin the locale cookie")
}

func TestLanguageQueryDoesNotPinCookieWithoutPreferencesConsent(t *testing.T) {
	handler := testHandler(t).Handler()
	request := httptest.NewRequest(http.MethodGet, "/?lang=fr", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == "lang" {
			t.Fatalf("language query wrote cookie without consent: %#v", cookie)
		}
	}
}

func TestFooterBrandingUpdateAndSanitizedCustomContent(t *testing.T) {
	server := testHandler(t)
	server.Version = "1.2.3"
	server.BuildEpoch = "1704067200"
	server.SetPageSettings(PageSettings{FooterContent: `<p class="operator-footer">Operator</p><script>alert(1)</script><a href="javascript:alert(1)" onclick="alert(1)">unsafe</a>`})
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/", nil))
	body := response.Body.String()
	for _, expected := range []string{
		`class="footer-custom"><p class="operator-footer">Operator</p>`,
		`href="https://github.com/apimgr/dict" target="_blank" rel="noopener noreferrer">Made with</a>`,
		`<span>1.2.3</span>`,
		i18n.FormatTimeInZone(time.Unix(1704067200, 0).UTC(), "en", time.UTC),
	} {
		if !strings.Contains(body, expected) {
			t.Errorf("footer is missing %q", expected)
		}
	}
	if strings.Contains(body, "Dictionary content remains under its source license.") {
		t.Fatal("unlisted disclaimer row appeared in the application footer")
	}
	if strings.Index(body, `class="footer-links"`) > strings.Index(body, `class="footer-branding"`) || strings.Index(body, `class="footer-branding"`) > strings.Index(body, `Last update:`) {
		t.Fatal("application footer rows are out of specification order")
	}
	if strings.Contains(body, "<script>alert(1)</script>") || strings.Contains(body, "javascript:") || strings.Contains(body, "onclick=") {
		t.Fatal("custom footer content retained executable markup")
	}
}

func TestFooterLocalizedContentAndVariablesAreSanitized(t *testing.T) {
	server := testHandler(t)
	server.AppName = "dict"
	server.Version = "2.4.0"
	server.BuildEpoch = "1704067200"
	server.SetPageSettings(PageSettings{
		FooterContentByLanguage: map[string]string{
			"fr":      `<p>{project_name} {project_version} {current_year}</p><a href="javascript:bad()" onclick="bad()">unsafe</a>`,
			"default": `<p>fallback</p>`,
		},
		FooterFormat: "html",
	})
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.Header.Set("Accept-Language", "fr")
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	body := response.Body.String()
	if !strings.Contains(body, `<p>dict 2.4.0 `) || !strings.Contains(body, strconv.Itoa(time.Now().UTC().Year())) {
		t.Fatal("localized footer variables were not expanded")
	}
	if strings.Contains(body, "javascript:") || strings.Contains(body, "onclick=") || strings.Contains(body, "fallback") {
		t.Fatal("localized footer selection or sanitization failed")
	}
}

func TestFooterRejectsUnsupportedFormat(t *testing.T) {
	server := testHandler(t)
	server.SetPageSettings(PageSettings{FooterContent: `<p>disabled</p>`, FooterFormat: "markdown"})
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/", nil))
	if strings.Contains(response.Body.String(), `class="footer-custom"`) || strings.Contains(response.Body.String(), "disabled") {
		t.Fatal("unsupported footer format was rendered")
	}
}

func TestFooterRejectsOversizedBody(t *testing.T) {
	server := testHandler(t)
	server.SetPageSettings(PageSettings{FooterContent: `<p>` + strings.Repeat("x", maxFooterBodyBytes) + `</p>`})
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/", nil))
	if strings.Contains(response.Body.String(), `class="footer-custom"`) {
		t.Fatal("oversized footer body was rendered")
	}
}

func TestAPIDocumentationPagesUseSharedHeaderShell(t *testing.T) {
	handler := testHandler(t).Handler()
	for _, path := range []string{"/server/docs/swagger", "/server/docs/graphql"} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
		if response.Code != http.StatusOK {
			t.Fatalf("%s status = %d", path, response.Code)
		}
		body := response.Body.String()
		for _, marker := range []string{
			`<a class="skip-link" href="#main-content">`,
			`<a class="skip-link" href="#navigation">`,
			`<input type="checkbox" id="nav-toggle" class="nav-checkbox" aria-label=`,
			`<header class="site-header">`,
			`<nav class="nav-links" id="navigation"`,
			`<a class="nav-link" href="/search?lang=en">`,
			`<label for="nav-toggle" class="nav-toggle">☰</label>`,
			`<div class="site-header-actions">`,
			`<a class="site-header-link" href="/server/preferences"`,
			`class="theme-toggle-form"`,
			`<div class="nav-panel" id="nav-panel">`,
			`<label for="nav-toggle" class="nav-close"`,
			`<label for="nav-toggle" class="nav-overlay"></label>`,
		} {
			if !strings.Contains(body, marker) {
				t.Errorf("%s is missing shared shell marker %q", path, marker)
			}
		}
		if got := strings.Count(body, `class="nav-link"`); got != 6 {
			t.Errorf("%s nav link count = %d, want three header and three drawer links", path, got)
		}
		themeCSS := "/static/css/swagger-theme.css"
		if strings.Contains(path, "graphql") {
			themeCSS = "/static/css/graphql-theme.css"
		}
		if !strings.Contains(body, `href="`+themeCSS+`?v=`) {
			t.Errorf("%s is missing its generated theme stylesheet", path)
		}
	}
}

func TestSwaggerPageUsesCompleteApplicationFooter(t *testing.T) {
	server := testHandler(t)
	server.Version = "2.4.0"
	server.SetPageSettings(PageSettings{FooterContent: `<p>Operator footer</p>`})
	request := httptest.NewRequest(http.MethodGet, "/server/docs/swagger", nil)
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, request)
	body := response.Body.String()
	custom := strings.Index(body, `<div class="footer-custom"><p>Operator footer</p></div>`)
	links := strings.Index(body, `class="footer-links"`)
	branding := strings.Index(body, `class="footer-branding"`)
	if response.Code != http.StatusOK || custom < 0 || links <= custom || branding <= links || !strings.Contains(body, `<span>2.4.0</span>`) || !strings.Contains(body, `href="https://github.com/apimgr/dict/tree/main/docs">`+i18n.Text("en", "nav.docs")+`</a>`) {
		t.Fatal("Swagger page footer did not render the configured custom block and ordered application rows")
	}
}

func TestFooterSuppressesContactAndClearnetOverlayLinks(t *testing.T) {
	footer := stripFooterLinks(`<p><a href="/server/contact">Report</a> <a href="/search">Search</a> <a href="https://example.com">Example</a> <a href="http://abc.onion">Onion</a></p>`, "abc.onion:80", "abc.onion")
	if strings.Contains(footer, `href="/server/contact"`) || strings.Contains(footer, `href="https://example.com"`) {
		t.Fatalf("forbidden footer links remained clickable: %s", footer)
	}
	for _, expected := range []string{"Report", `href="/search"`, `href="http://abc.onion"`, "Example"} {
		if !strings.Contains(footer, expected) {
			t.Errorf("footer link transformation lost %q: %s", expected, footer)
		}
	}
}

func TestOverlayFooterTimestampsUseUTC(t *testing.T) {
	messages := i18n.Resolve(httptest.NewRequest(http.MethodGet, "/", nil)).Messages
	t.Setenv("TZ", "America/New_York")
	date := "2024-01-01T00:00:00Z"
	if got := healthDisplayTimeForHost(date, messages, "example.onion", "example.onion"); got != "January 01, 2024 at 00:00:00 UTC" {
		t.Fatalf("onion timestamp = %q, want UTC display", got)
	}
	if got := healthDisplayTimeForHost(date, messages, "example.com", "example.onion"); !strings.Contains(got, "December 31, 2023 at 19:00:00 EST") {
		t.Fatalf("clearnet timestamp = %q, want configured server zone", got)
	}
}

func TestFooterOnionAddressRequiresRunningExposedTor(t *testing.T) {
	server := testHandler(t)
	server.SetTorHealth(true, true, "healthy", "abcdefghijklmnopqrstuvwxyz234567.onion", true)
	handler := server.Handler()
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/", nil))
	for _, expected := range []string{`class="footer-onion"`, `aria-label="Tor support"`, `data-copy="abcdefghijklmnopqrstuvwxyz234567.onion"`, `aria-label="Copy onion address"`} {
		if !strings.Contains(response.Body.String(), expected) {
			t.Errorf("running Tor footer is missing %q", expected)
		}
	}
	health := httptest.NewRecorder()
	healthRequest := httptest.NewRequest(http.MethodGet, "/server/healthz", nil)
	healthRequest.Header.Set("Accept", "text/html")
	handler.ServeHTTP(health, healthRequest)
	if !strings.Contains(health.Body.String(), `class="footer-onion"`) || !strings.Contains(health.Body.String(), "abcdefghijklmnopqrstuvwxyz234567.onion") {
		t.Fatal("health page omitted the running exposed Tor address row")
	}
	server.SetTorHealth(true, false, "starting", "", false)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/", nil))
	if strings.Contains(response.Body.String(), `class="footer-onion"`) {
		t.Fatal("Tor footer appeared while the hidden service was not running and exposed")
	}
}

func TestPreferencesResetClearsGuestCookiesAndStorageOnly(t *testing.T) {
	handler := testHandler(t).Handler()
	csrf := testSignedCSRF("credential")
	request := httptest.NewRequest(http.MethodPost, "/server/preferences", strings.NewReader("csrf_token="+csrf+"&action=reset"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", "http://example.com")
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.AddCookie(&http.Cookie{Name: csrfTokenCookieName, Value: csrf})
	request.AddCookie(&http.Cookie{Name: ownerTokenCookieName, Value: "credential"})
	request.AddCookie(&http.Cookie{Name: ownerTokenViewCookieName, Value: "one-time-credential"})
	request.AddCookie(&http.Cookie{Name: "dict_pref_sort", Value: "name"})
	request.AddCookie(&http.Cookie{Name: "dismissed_announcements", Value: "welcome"})
	request.AddCookie(&http.Cookie{Name: "dict_flash", Value: "notice"})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Clear-Site-Data") != `"storage"` {
		t.Fatalf("reset response = %d, Clear-Site-Data %q", response.Code, response.Header().Get("Clear-Site-Data"))
	}
	deleted := map[string]*http.Cookie{}
	for _, cookie := range response.Result().Cookies() {
		if cookie.MaxAge < 0 {
			deleted[cookie.Name] = cookie
		}
	}
	for _, name := range []string{"theme", "lang", "cookie_consent", "ccpa_opt_out", "dict_build", "dict_pref_sort", "dismissed_announcements", "dict_flash"} {
		cookie, ok := deleted[name]
		if !ok {
			t.Errorf("reset did not delete %q", name)
			continue
		}
		if cookie.Path != "/" || !cookie.HttpOnly || cookie.SameSite != http.SameSiteLaxMode {
			t.Errorf("reset deletion attributes for %q = path %q, HttpOnly %t, SameSite %d", name, cookie.Path, cookie.HttpOnly, cookie.SameSite)
		}
	}
	if deleted[ownerTokenCookieName] != nil || deleted[ownerTokenViewCookieName] != nil || deleted[csrfTokenCookieName] != nil {
		t.Fatal("reset deleted a credential or CSRF cookie")
	}
}

func TestThemePreferenceCanBeSubmittedRepeatedlyWithOnlyContractFields(t *testing.T) {
	handler := testHandler(t).Handler()
	page := httptest.NewRecorder()
	handler.ServeHTTP(page, httptest.NewRequest(http.MethodGet, "/?lang=en", nil))
	csrf := ""
	for _, cookie := range page.Result().Cookies() {
		if cookie.Name == csrfTokenCookieName {
			csrf = cookie.Value
		}
	}
	if csrf == "" {
		t.Fatal("page did not set CSRF cookie")
	}
	post := func(theme string) *httptest.ResponseRecorder {
		form := url.Values{"csrf_token": {csrf}, "theme": {theme}, "consent_preferences": {"on"}}
		request := httptest.NewRequest(http.MethodPost, "/server/preferences", strings.NewReader(form.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.Header.Set("Origin", "http://example.com")
		request.Header.Set("Sec-Fetch-Site", "same-origin")
		request.AddCookie(&http.Cookie{Name: csrfTokenCookieName, Value: csrf})
		request.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.PathEscape(`{"essential":true,"preferences":true,"analytics":false,"timestamp":1704067200}`)})
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		return response
	}
	for _, theme := range []string{"light", "auto", "dark"} {
		response := post(theme)
		if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/" {
			t.Fatalf("theme %q response = %d %q", theme, response.Code, response.Header().Get("Location"))
		}
		found := false
		for _, cookie := range response.Result().Cookies() {
			if cookie.Name == "theme" && cookie.Value == theme {
				found = true
			}
		}
		if !found {
			t.Fatalf("theme %q cookie was not set", theme)
		}
	}
}

func TestThemePreferenceWithoutConsentRedirectsWithoutSettingCookie(t *testing.T) {
	handler := testHandler(t).Handler()
	page := httptest.NewRecorder()
	handler.ServeHTTP(page, httptest.NewRequest(http.MethodGet, "/", nil))
	token := ""
	for _, cookie := range page.Result().Cookies() {
		if cookie.Name == csrfTokenCookieName {
			token = cookie.Value
		}
	}
	form := url.Values{"csrf_token": {token}, "theme": {"light"}}
	request := httptest.NewRequest(http.MethodPost, "/server/preferences", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", "http://example.com")
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.AddCookie(&http.Cookie{Name: csrfTokenCookieName, Value: token})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/?consent_required=1" {
		t.Fatalf("response = %d %q", response.Code, response.Header().Get("Location"))
	}
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == "theme" {
			t.Fatal("theme cookie was set without Preferences consent")
		}
	}
}

func TestRenderedThemeToggleUsesCurrentThemeAndOnlyTwoFields(t *testing.T) {
	for _, test := range []struct {
		path string
		want int
	}{
		{path: "/", want: 1},
		{path: "/server/preferences", want: 0},
	} {
		request := httptest.NewRequest(http.MethodGet, test.path, nil)
		request.AddCookie(&http.Cookie{Name: "theme", Value: "light"})
		response := httptest.NewRecorder()
		testHandler(t).Handler().ServeHTTP(response, request)
		body := response.Body.String()
		if strings.Count(body, `class="theme-toggle-form"`) != test.want {
			t.Errorf("%s theme form count = %d, want %d", test.path, strings.Count(body, `class="theme-toggle-form"`), test.want)
		}
		for _, required := range []string{`class="theme-light"`, `name="csrf_token"`} {
			if !strings.Contains(body, required) {
				t.Errorf("%s rendered page missing %q", test.path, required)
			}
		}
		for _, forbidden := range []string{`name="submit_id"`, `name="return_to"`} {
			if strings.Contains(body, forbidden) {
				t.Errorf("%s theme form contains forbidden field %q", test.path, forbidden)
			}
		}
		if test.path == "/server/preferences" {
			for _, required := range []string{`name="theme"`, `name="lang"`, `name="consent_preferences"`, `name="consent_analytics"`, `name="action" value="save"`} {
				if !strings.Contains(body, required) {
					t.Errorf("preferences page missing %q", required)
				}
			}
			if strings.Contains(body, `id="cookie-consent"`) {
				t.Error("preferences page rendered the first-visit consent banner")
			}
		}
	}
}

func TestRenderedConsentBannerAndGranularPrivacyControls(t *testing.T) {
	handler := testHandler(t).Handler()
	home := httptest.NewRecorder()
	handler.ServeHTTP(home, httptest.NewRequest(http.MethodGet, "/", nil))
	for _, expected := range []string{`id="banner-dock"`, `id="cookie-consent"`, `name="choice" value="decline"`, `name="choice" value="accept"`} {
		if !strings.Contains(home.Body.String(), expected) {
			t.Errorf("first-visit page missing %q", expected)
		}
	}
	privacy := httptest.NewRecorder()
	handler.ServeHTTP(privacy, httptest.NewRequest(http.MethodGet, "/server/privacy", nil))
	for _, expected := range []string{`id="cookie-preferences"`, `name="choice" value="save"`, `name="consent_preferences"`, `name="consent_analytics"`} {
		if !strings.Contains(privacy.Body.String(), expected) {
			t.Errorf("privacy page missing %q", expected)
		}
	}
	accepted := httptest.NewRequest(http.MethodGet, "/", nil)
	accepted.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.PathEscape(`{"essential":true,"preferences":true,"analytics":false,"timestamp":1704067200}`)})
	acceptedResponse := httptest.NewRecorder()
	handler.ServeHTTP(acceptedResponse, accepted)
	if strings.Contains(acceptedResponse.Body.String(), `id="cookie-consent"`) {
		t.Error("page rendered the consent banner for a valid consent cookie")
	}
	invalid := httptest.NewRequest(http.MethodGet, "/", nil)
	invalid.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.PathEscape(`{"preferences":true}`)})
	invalidResponse := httptest.NewRecorder()
	handler.ServeHTTP(invalidResponse, invalid)
	if !strings.Contains(invalidResponse.Body.String(), `id="cookie-consent"`) {
		t.Error("page omitted the consent banner for an invalid consent cookie")
	}
}

func TestConsentRequiredNoticeLinksToGranularControls(t *testing.T) {
	response := httptest.NewRecorder()
	testHandler(t).Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/server/preferences?consent_required=1", nil))
	if !strings.Contains(response.Body.String(), `class="consent-required"`) || !strings.Contains(response.Body.String(), `href="/server/privacy#cookie-preferences"`) {
		t.Fatal("consent-required notice is missing or does not link to the privacy controls")
	}
}

func TestThemePreferencesRejectMissingCSRF(t *testing.T) {
	response := httptest.NewRecorder()
	testHandler(t).Handler().ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/server/preferences", strings.NewReader("theme=light")))
	if response.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d", response.Code, http.StatusForbidden)
	}
}

func TestThemePreferencesRejectInvalidTheme(t *testing.T) {
	handler := testHandler(t).Handler()
	page := httptest.NewRecorder()
	handler.ServeHTTP(page, httptest.NewRequest(http.MethodGet, "/", nil))
	token := ""
	for _, cookie := range page.Result().Cookies() {
		if cookie.Name == csrfTokenCookieName {
			token = cookie.Value
		}
	}
	form := url.Values{"csrf_token": {token}, "theme": {"invalid"}}
	request := httptest.NewRequest(http.MethodPost, "/server/preferences", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", "http://example.com")
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.AddCookie(&http.Cookie{Name: csrfTokenCookieName, Value: token})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, want %d", response.Code, http.StatusSeeOther)
	}
}

func TestThemePreferencesRejectForeignOrigin(t *testing.T) {
	handler := testHandler(t).Handler()
	page := httptest.NewRecorder()
	handler.ServeHTTP(page, httptest.NewRequest(http.MethodGet, "/", nil))
	var token string
	for _, cookie := range page.Result().Cookies() {
		if cookie.Name == csrfTokenCookieName {
			token = cookie.Value
		}
	}
	form := url.Values{"csrf_token": {token}, "theme": {"light"}}
	request := httptest.NewRequest(http.MethodPost, "/server/preferences", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", "http://attacker.example")
	request.AddCookie(&http.Cookie{Name: csrfTokenCookieName, Value: token})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("foreign-origin status = %d, want %d", response.Code, http.StatusForbidden)
	}
}

func TestRuntimeCSSIncludesThemeAccentsAndETag(t *testing.T) {
	app := testHandler(t)
	app.SetPageSettings(PageSettings{Theme: "dark", Accent: "#336699", ToastDuration: 3, ToastWarning: 5})
	handler := app.Handler()
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/static/css/runtime.css", nil))
	body := response.Body.String()
	for _, expected := range []string{"--toast-duration: 3s", "--toast-duration-warning: 5s", "--color-primary:", "html.theme-light", "html.theme-auto"} {
		if !strings.Contains(body, expected) {
			t.Errorf("runtime CSS missing %q", expected)
		}
	}
	etag := response.Header().Get("ETag")
	if etag == "" {
		t.Fatal("runtime CSS missing ETag")
	}
	cached := httptest.NewRequest(http.MethodGet, "/static/css/runtime.css", nil)
	cached.Header.Set("If-None-Match", etag)
	notModified := httptest.NewRecorder()
	handler.ServeHTTP(notModified, cached)
	if notModified.Code != http.StatusNotModified {
		t.Fatalf("conditional status = %d", notModified.Code)
	}
}

func TestGeneratedDocumentationThemeCSSUsesConditionalCaching(t *testing.T) {
	handler := testHandler(t).Handler()
	for _, path := range []string{"/static/css/swagger-theme.css", "/static/css/graphql-theme.css"} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
		if response.Code != http.StatusOK {
			t.Fatalf("GET %s status = %d", path, response.Code)
		}
		if response.Header().Get("Content-Type") != "text/css; charset=utf-8" || response.Header().Get("Cache-Control") != "no-cache" {
			t.Errorf("GET %s headers = %#v", path, response.Header())
		}
		etag := response.Header().Get("ETag")
		if etag == "" || response.Body.Len() == 0 {
			t.Fatalf("GET %s did not return generated CSS with an ETag", path)
		}
		conditional := httptest.NewRequest(http.MethodGet, path, nil)
		conditional.Header.Set("If-None-Match", etag)
		cached := httptest.NewRecorder()
		handler.ServeHTTP(cached, conditional)
		if cached.Code != http.StatusNotModified {
			t.Errorf("conditional GET %s status = %d", path, cached.Code)
		}
		head := httptest.NewRecorder()
		handler.ServeHTTP(head, httptest.NewRequest(http.MethodHead, path, nil))
		if head.Code != http.StatusOK || head.Body.Len() != 0 {
			t.Errorf("HEAD %s status/body = %d/%d", path, head.Code, head.Body.Len())
		}
	}
}

func TestAdjustedAccentMeetsThemeContrast(t *testing.T) {
	base, ok := parseHexColor("#336699")
	if !ok {
		t.Fatal("test accent did not parse")
	}
	for _, background := range []rgbColor{{40.0 / 255, 42.0 / 255, 54.0 / 255}, {1, 1, 1}} {
		if ratio := contrastRatio(adjustContrast(base, background, background.r < .5), background); ratio < 4.5 {
			t.Errorf("contrast ratio = %.2f, want at least 4.5", ratio)
		}
	}
}

func TestDebugPPROFRequiresEnabledFlagAndOperatorToken(t *testing.T) {
	app := testHandler(t)
	request := httptest.NewRequest(http.MethodGet, "/debug/pprof", nil)
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("disabled debug status = %d, want %d", response.Code, http.StatusNotFound)
	}

	app.DebugEnabled = true
	const token = "adm_0123456789abcdefghijklmnopqrstuv"
	app.SetDebugConfig(map[string]any{"server": map[string]any{"port": 6310, "token": "xxxxx"}})
	app.DBType = "sqlite"
	app.DBLocality = "local"
	app.SetDatabaseHealthProbe(func(context.Context) error { return nil })
	app.SetDatabaseStats(func() database.PoolStats {
		return database.PoolStats{Reader: database.HandleStats{OpenConnections: 2, MaxOpenConnections: 25}}
	})
	app.SetSchedulerStatus(func(context.Context) ([]database.SchedulerTask, error) {
		return []database.SchedulerTask{{ID: "database_check", Name: "Database connection check", Enabled: true, Schedule: "@every 1m", LastStatus: "success", RunCount: 2}}, nil
	})
	app.SetOperatorToken(token, false)
	request = httptest.NewRequest(http.MethodGet, "/debug/pprof", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response = httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("malformed configured token status = %d, want %d", response.Code, http.StatusUnauthorized)
	}
	app.SetOperatorToken(token, true)
	handler := app.Handler()
	for _, route := range []string{"/debug/pprof", "/debug/vars", "/debug/routes", "/debug/config", "/debug/cache", "/debug/db", "/debug/scheduler", "/debug/error500", "/debug/memory", "/debug/goroutines"} {
		for _, authorization := range []string{"", "Bearer wrong"} {
			request := httptest.NewRequest(http.MethodGet, route, nil)
			request.Header.Set("Authorization", authorization)
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != http.StatusUnauthorized {
				t.Errorf("route %s authorization %q status = %d, want %d", route, authorization, response.Code, http.StatusUnauthorized)
			}
		}
	}

	request = httptest.NewRequest(http.MethodGet, "/debug/pprof", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Types of profiles available") {
		t.Fatalf("authenticated pprof index status = %d, body = %q", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodGet, "/debug/vars", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response = httptest.NewRecorder()
	previousArguments := os.Args
	os.Args = []string{"dict", "--token", "secret-value"}
	handler.ServeHTTP(response, request)
	os.Args = previousArguments
	if response.Code != http.StatusOK {
		t.Fatalf("authenticated expvar status = %d, want %d", response.Code, http.StatusOK)
	}
	if strings.Contains(response.Body.String(), "secret-value") || strings.Contains(response.Body.String(), "--token") || !strings.Contains(response.Body.String(), `"cmdline":"dict"`) {
		t.Fatalf("expvar did not redact command arguments: %q", response.Body.String())
	}
	for _, route := range []string{"/debug/memory", "/debug/goroutines"} {
		request := httptest.NewRequest(http.MethodGet, route, nil)
		request.Header.Set("Authorization", "Bearer "+token)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusOK || !json.Valid(response.Body.Bytes()) {
			t.Errorf("authenticated %s status/body = %d/%q", route, response.Code, response.Body.String())
		}
	}
	request = httptest.NewRequest(http.MethodGet, "/debug/routes", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !json.Valid(response.Body.Bytes()) {
		t.Fatalf("authenticated route inventory status/body = %d/%q", response.Code, response.Body.String())
	}
	if !strings.Contains(response.Body.String(), `"path":"/debug/routes"`) || strings.Contains(response.Body.String(), `"Handler"`) {
		t.Fatalf("route inventory omitted its own route or exposed handler internals: %s", response.Body.String())
	}
	request = httptest.NewRequest(http.MethodGet, "/debug/config", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"port":6310`) || !strings.Contains(response.Body.String(), `"token":"xxxxx"`) {
		t.Fatalf("authenticated sanitized config status/body = %d/%s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodGet, "/debug/db", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"status":"ok"`) || !strings.Contains(response.Body.String(), `"max_open_connections":25`) {
		t.Fatalf("authenticated database statistics status/body = %d/%s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodGet, "/debug/scheduler", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"id":"database_check"`) || !strings.Contains(response.Body.String(), `"run_count":2`) {
		t.Fatalf("authenticated scheduler status/body = %d/%s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodGet, "/debug/error500", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusInternalServerError || !strings.Contains(response.Header().Get("Content-Type"), "text/html") || !strings.Contains(response.Body.String(), `<main id="main-content"`) {
		t.Fatalf("themed error trigger status/content/body = %d/%q/%s", response.Code, response.Header().Get("Content-Type"), response.Body.String())
	}

	request = httptest.NewRequest(http.MethodGet, "/api/v1/debug/pprof", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("versioned debug alias status = %d, want %d", response.Code, http.StatusNotFound)
	}
	app.SetOperatorToken("adm_abcdefghijklmnopqrstuvwxyz012345", true)
	request = httptest.NewRequest(http.MethodGet, "/debug/pprof", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("old token after reload status = %d, want %d", response.Code, http.StatusUnauthorized)
	}
}

func TestDebugCacheReportsResponseCacheCounters(t *testing.T) {
	app := testHandler(t)
	app.DebugEnabled = true
	const token = "adm_0123456789abcdefghijklmnopqrstuv"
	app.SetOperatorToken(token, true)
	backend, err := cache.New(cache.Settings{Type: "memory"})
	if err != nil {
		t.Fatal(err)
	}
	app.SetResponseCache(backend, "test:")
	handler := app.Handler()
	for range 2 {
		request := httptest.NewRequest(http.MethodGet, "/api/v1/server/about", nil)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("cached API request status = %d", response.Code)
		}
	}
	request := httptest.NewRequest(http.MethodGet, "/debug/cache", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("debug cache status = %d", response.Code)
	}
	var result map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	statistics, ok := result["response_cache"].(map[string]any)
	if !ok || statistics["hits"] != float64(1) || statistics["misses"] != float64(1) || statistics["writes"] != float64(1) {
		t.Fatalf("response cache statistics = %#v", result["response_cache"])
	}
}

func TestMetricsRefreshActiveOwnerTokenCounts(t *testing.T) {
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	}()
	app := testHandler(t)
	app.SetMetricsSettings(MetricsSettings{Enabled: true, RootEnabled: true, AllowUnauthenticated: true})
	key := []byte("0123456789abcdef0123456789abcdef")
	app.SetOwnerTokenStore(store, key, 25)
	operatorToken := "adm_0123456789abcdefghijklmnopqrstuv"
	app.SetOperatorToken(operatorToken, true)
	primary, err := store.CreateOwnerToken(context.Background(), key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateLinkedOwnerToken(context.Background(), primary.OwnerID, "metrics", "read", nil, 25, key); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		credential string
		status     int
	}{{primary.Value, http.StatusOK}, {"own_invalid", http.StatusUnauthorized}, {"", http.StatusUnauthorized}, {operatorToken, http.StatusOK}} {
		request := httptest.NewRequest(http.MethodGet, "/api/v1/server/auth/check", nil)
		request.Header.Set("Authorization", "Bearer "+test.credential)
		authResponse := httptest.NewRecorder()
		app.Handler().ServeHTTP(authResponse, request)
		if authResponse.Code != test.status {
			t.Fatalf("owner token auth status = %d, want %d", authResponse.Code, test.status)
		}
	}
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("GET /metrics = %d: %s", response.Code, response.Body.String())
	}
	for _, want := range []string{
		`dict_owner_tokens_active{kind="primary"} 1`,
		`dict_owner_tokens_active{kind="linked"} 1`,
		`dict_auth_attempts_total{method="owner_token",status="success"} 2`,
		`dict_auth_attempts_total{method="owner_token",status="failed"} 3`,
		`dict_auth_attempts_total{method="operator_token",status="success"} 1`,
	} {
		if !strings.Contains(response.Body.String(), want) {
			t.Errorf("metrics response omitted %q; response: %s", want, response.Body.String())
		}
	}
}

func TestDebugComponentGalleryUsesLocalizedLabelsHelpAndAccessibleNames(t *testing.T) {
	text := "Use the dialog controls to inspect keyboard focus and backdrop behavior."
	localized := i18n.Text("es", componentGalleryMessageKey(text))
	if got := localizeComponentGallery("<p>"+text+"</p>", "es"); localized == text || !strings.Contains(got, localized) || strings.Contains(got, text) {
		t.Fatalf("component gallery localization helper = %q, want %q", got, localized)
	}
	app := testHandler(t)
	app.DebugEnabled = true
	app.SetOperatorToken("adm_0123456789abcdefghijklmnopqrstuv", true)
	request := httptest.NewRequest(http.MethodGet, "/debug/components?lang=es", nil)
	request.Header.Set("Authorization", "Bearer adm_0123456789abcdefghijklmnopqrstuv")
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("localized component gallery status = %d: %s", response.Code, response.Body.String())
	}
	body := response.Body.String()
	for _, value := range []string{
		"Component gallery",
		"Default, hover, active, keyboard focus, disabled, and loading states. Hover and focus the enabled examples to inspect their interactive states.",
		"Close navigation drawer",
		"Use the dialog controls to inspect keyboard focus and backdrop behavior.",
		"Popover open state. Escape or click outside to dismiss.",
	} {
		localized := i18n.Text("es", componentGalleryMessageKey(value))
		if localized == value || !strings.Contains(body, localized) || strings.Contains(body, value) {
			t.Errorf("component gallery did not localize %q: %s", value, body)
		}
	}
}

func TestSpanishComponentGalleryMessagesAreSpanish(t *testing.T) {
	english := i18n.ResolveWithDefault(httptest.NewRequest(http.MethodGet, "/?lang=en", nil), "en")
	spanish := i18n.ResolveWithDefault(httptest.NewRequest(http.MethodGet, "/?lang=es", nil), "en")
	sharedSpanishWords := map[string]struct{}{"Error": {}, "× Error": {}}
	for key, source := range english.Messages {
		if !strings.HasPrefix(key, "debug.components.") {
			continue
		}
		translated, ok := spanish.Messages[key]
		if !ok || translated == "" {
			t.Errorf("Spanish component gallery message %q is missing", key)
			continue
		}
		for _, character := range translated {
			if character >= '\u0600' && character <= '\u06ff' {
				t.Errorf("Spanish component gallery message %q contains Arabic text", key)
				break
			}
		}
		if translated == source {
			if _, allowed := sharedSpanishWords[source]; !allowed {
				t.Errorf("Spanish component gallery message %q is untranslated: %q", key, source)
			}
		}
	}
}

func TestDebugComponentGalleryCoversCatalogAcrossThemeAndDirection(t *testing.T) {
	app := testHandler(t)
	app.DebugEnabled = true
	app.SetOperatorToken("adm_0123456789abcdefghijklmnopqrstuv", true)
	request := httptest.NewRequest(http.MethodGet, "/debug/components", nil)
	request.Header.Set("Authorization", "Bearer adm_0123456789abcdefghijklmnopqrstuv")
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("component gallery status = %d: %s", response.Code, response.Body.String())
	}
	document, err := html.Parse(strings.NewReader(response.Body.String()))
	if err != nil {
		t.Fatalf("parse component gallery: %v", err)
	}

	type preview struct {
		combination string
		classes     map[string]bool
		attributes  map[string]bool
	}
	previews := make(map[string]preview)
	var collect func(*html.Node, *preview)
	collect = func(node *html.Node, current *preview) {
		if node.Type == html.ElementNode {
			for _, attribute := range node.Attr {
				if attribute.Key == "class" {
					for _, className := range strings.Fields(attribute.Val) {
						current.classes[className] = true
					}
				}
				current.attributes[attribute.Key+"="+attribute.Val] = true
			}
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			collect(child, current)
		}
	}
	var findPreviews func(*html.Node)
	findPreviews = func(node *html.Node) {
		if node.Type == html.ElementNode {
			attributes := make(map[string]string, len(node.Attr))
			for _, attribute := range node.Attr {
				attributes[attribute.Key] = attribute.Val
			}
			if _, found := attributes["data-component-gallery-preview"]; found {
				combination := attributes["data-theme"] + "/" + attributes["dir"]
				result := preview{combination: combination, classes: make(map[string]bool), attributes: make(map[string]bool)}
				collect(node, &result)
				if _, duplicate := previews[combination]; duplicate {
					t.Errorf("duplicate component gallery preview %s", combination)
				}
				previews[combination] = result
			}
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			findPreviews(child)
		}
	}
	findPreviews(document)

	wantCombinations := []string{"dark/ltr", "dark/rtl", "light/ltr", "light/rtl"}
	if len(previews) != len(wantCombinations) {
		t.Fatalf("component gallery previews = %v, want exactly %v", previews, wantCombinations)
	}
	wantClasses := []string{
		"btn", "btn-primary", "btn-secondary", "btn-danger", "btn-ghost", "btn-icon", "btn--block", "btn-sm", "btn-lg", "btn-xl",
		"input", "input-sm", "input-lg", "form-group", "form-group-label", "form-group-help", "form-group-error", "form-group--error", "form-group--success",
		"toggle", "toggle-track", "toggle-thumb", "toggle-label", "toggle-sm", "toggle-lg", "check", "check-box", "check-label", "tile", "tile-icon", "tile-label", "tile-sm", "tile-lg", "tile-xl",
		"badge", "badge-ok", "badge-warning", "badge-error", "badge-info", "badge-neutral", "badge-production", "badge-development", "badge-debug", "badge-sm", "badge-lg",
		"alert", "alert-title", "toast-container", "toast", "toast-icon", "toast-message", "toast-progress", "toast-close", "toast-removing", "modal", "modal-header", "modal-body", "modal-actions", "table-wrapper", "data-table", "data-table-sm",
		"nav-links", "nav-link", "nav-checkbox", "nav-toggle", "nav-panel", "nav-overlay", "nav-close", "site-header", "site-brand", "site-header-actions", "site-header-link", "site-footer", "footer-links", "footer-branding", "footer-onion", "footer-i2p",
		"hub-list", "hub-item", "hub-link", "hub-icon", "hub-title", "hub-desc", "search-form", "search-form-row", "search-form-input", "filter-bar", "filter-bar-field", "filter-bar-toggle", "result-list", "result-item", "result-title", "result-meta", "result-desc", "result-actions", "pagination", "pagination-link", "pagination-info",
		"stats-grid", "stat", "stat-label", "stat-value", "tag-list", "tag", "tag-link", "tag-form", "tag-meta", "tag-remove", "tag--removable", "progress", "progress-sm", "progress-lg", "info-list", "info-label", "info-value",
		"panel", "panel--wide", "panel-header", "panel-title", "panel-actions", "panel-toolbar", "panel-body", "panel-chevron", "empty-state", "empty-state-icon", "empty-state-title", "empty-state-message", "empty-state-lg", "empty-state-xl", "site-banner", "site-banner-info", "site-banner-warning", "site-banner-error", "site-banner-success", "site-banner-icon", "site-banner-text", "site-banner-dismiss", "site-banner-close",
		"icon", "icon-sm", "icon-lg", "icon-xl", "icon-hero", "icon--mirror", "banner-dock", "cookie-banner", "cookie-banner-content", "cookie-message", "cookie-buttons", "policy-link", "menu", "dropdown", "dropdown-content", "status", "status-banner", "status-icon", "status-text", "code-block", "code-content", "code-content--wrap", "feature-list", "feature-enabled", "feature-disabled", "node-list", "node-item", "topbar", "sidebar", "admin-footer", "dropdown-item", "notification-bell", "profile-menu", "avatar", "theme-toggle-form", "theme-button", "skip-link",
	}
	wantAttributes := []string{
		"aria-busy=true", "aria-pressed=true", "disabled=", "readonly=", "aria-invalid=true", "aria-checked=mixed",
		"aria-current=page", "aria-disabled=true", "aria-sort=ascending", "open=", "popover=",
		"data-component=header", "data-component=footer", "data-state=default", "data-state=empty", "data-state=error", "data-state=one-page-not-rendered",
	}
	for _, combination := range wantCombinations {
		preview, exists := previews[combination]
		if !exists {
			t.Errorf("component gallery is missing %s preview", combination)
			continue
		}
		for _, className := range wantClasses {
			if !preview.classes[className] {
				t.Errorf("%s gallery preview is missing .%s", combination, className)
			}
		}
		for _, attribute := range wantAttributes {
			if !preview.attributes[attribute] {
				t.Errorf("%s gallery preview is missing %q", combination, attribute)
			}
		}
	}
	styles, err := staticContent.Open("components.css")
	if err != nil {
		t.Fatalf("open component gallery stylesheet: %v", err)
	}
	defer func() {
		if err := styles.Close(); err != nil {
			t.Errorf("close component gallery stylesheet: %v", err)
		}
	}()
	stylesheet, err := io.ReadAll(styles)
	if err != nil {
		t.Fatalf("read component gallery stylesheet: %v", err)
	}
	for _, want := range []string{
		`[data-component-gallery-preview][data-theme="dark"]`,
		`[data-component-gallery-preview][data-theme="light"]`,
		"--color-bg: var(--dict-dark-bg)",
		"--color-bg: var(--dict-light-bg)",
	} {
		if !strings.Contains(string(stylesheet), want) {
			t.Errorf("component gallery theme rules are missing %q", want)
		}
	}
}

func TestDebugComponentGalleryRendersEveryStateMatrixRow(t *testing.T) {
	app := testHandler(t)
	app.DebugEnabled = true
	app.SetOperatorToken("adm_0123456789abcdefghijklmnopqrstuv", true)
	request := httptest.NewRequest(http.MethodGet, "/debug/components", nil)
	request.Header.Set("Authorization", "Bearer adm_0123456789abcdefghijklmnopqrstuv")
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("component gallery status = %d: %s", response.Code, response.Body.String())
	}
	document, err := html.Parse(strings.NewReader(response.Body.String()))
	if err != nil {
		t.Fatalf("parse component gallery: %v", err)
	}

	coverage := map[string]map[string]map[string]bool{}
	var collect func(*html.Node, map[string]map[string]bool)
	collect = func(node *html.Node, preview map[string]map[string]bool) {
		if node.Type == html.ElementNode {
			attributes := make(map[string]string, len(node.Attr))
			for _, attribute := range node.Attr {
				attributes[attribute.Key] = attribute.Val
			}
			component := attributes["data-component"]
			if component != "" {
				key := component + "/" + attributes["data-size"]
				if preview[key] == nil {
					preview[key] = make(map[string]bool)
				}
				for _, state := range strings.Fields(attributes["data-state"]) {
					preview[key][state] = true
				}
			}
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			collect(child, preview)
		}
	}
	var findPreviews func(*html.Node)
	findPreviews = func(node *html.Node) {
		if node.Type == html.ElementNode {
			attributes := make(map[string]string, len(node.Attr))
			for _, attribute := range node.Attr {
				attributes[attribute.Key] = attribute.Val
			}
			if _, found := attributes["data-component-gallery-preview"]; found {
				combination := attributes["data-theme"] + "/" + attributes["dir"]
				if coverage[combination] != nil {
					t.Errorf("duplicate component gallery preview %s", combination)
				} else {
					coverage[combination] = make(map[string]map[string]bool)
					collect(node, coverage[combination])
				}
			}
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			findPreviews(child)
		}
	}
	findPreviews(document)
	wantPreviews := []string{"dark/ltr", "dark/rtl", "light/ltr", "light/rtl"}
	if len(coverage) != len(wantPreviews) {
		t.Fatalf("component gallery state previews = %v, want %v", coverage, wantPreviews)
	}

	matrix := map[string][]string{
		"button/":         {"default", "hover", "active", "focus-visible", "disabled", "loading"},
		"button/sm":       {"default", "hover", "active", "focus-visible", "disabled", "loading"},
		"button/lg":       {"default", "hover", "active", "focus-visible", "disabled", "loading"},
		"button/xl":       {"default", "hover", "active", "focus-visible", "disabled", "loading"},
		"panel/":          {"closed", "open", "empty", "error"},
		"link/":           {"default", "hover", "focus-visible", "current"},
		"input/sm":        {"default", "hover", "focus", "invalid", "disabled", "read-only"},
		"input/lg":        {"default", "hover", "focus", "invalid", "disabled", "read-only"},
		"toggle/sm":       {"off", "on", "focus", "off+disabled", "on+disabled"},
		"toggle/lg":       {"off", "on", "focus", "off+disabled", "on+disabled"},
		"check-radio/":    {"off", "on", "focus", "off+disabled", "on+disabled", "indeterminate"},
		"tile/sm":         {"default", "hover", "selected", "focus", "disabled"},
		"tile/lg":         {"default", "hover", "selected", "focus", "disabled"},
		"tile/xl":         {"default", "hover", "selected", "focus", "disabled"},
		"badge/sm":        {"ok", "warning", "error", "info", "neutral"},
		"badge/lg":        {"ok", "warning", "error", "info", "neutral"},
		"status/":         {"ok", "warning", "error", "info", "neutral"},
		"alert/":          {"info", "success", "warning", "error"},
		"toast/":          {"info", "success", "warning", "error", "removing"},
		"table/sm":        {"empty", "one-row", "many-rows", "sorted"},
		"modal/":          {"open", "closing", "focus-trapped", "backdrop"},
		"popover/":        {"open", "closing", "focus-trapped", "backdrop"},
		"hub-list/":       {"default", "hover", "focus-visible"},
		"search-form/":    {"default", "submit-states", "invalid-query", "no-results"},
		"filter-bar/":     {"default", "closed", "submit-states", "invalid-query", "no-results"},
		"result-list/":    {"default", "hover", "focus-visible", "long-title", "long-url", "no-results"},
		"pagination/":     {"first", "middle", "last", "one-page-not-rendered", "focus-visible"},
		"tag/":            {"default", "hover", "focus-visible", "removable"},
		"stats/":          {"short", "long"},
		"progress/sm":     {"determinate", "indeterminate"},
		"progress/lg":     {"determinate", "indeterminate"},
	}
	for _, combination := range wantPreviews {
		for key, states := range matrix {
			for _, state := range states {
				if !coverage[combination][key][state] {
					t.Errorf("component gallery %s is missing state %q for %s", combination, state, key)
				}
			}
		}
	}
}

func TestSignedCSRFCookieAndRenderedFormShareCanonicalToken(t *testing.T) {
	app := testHandler(t)
	request := httptest.NewRequest(http.MethodGet, "https://dict.example/server/preferences", nil)
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("preferences page status = %d", response.Code)
	}
	var cookie *http.Cookie
	for _, candidate := range response.Result().Cookies() {
		if candidate.Name == csrfTokenCookieName {
			cookie = candidate
		}
	}
	if cookie == nil || cookie.Name != "dict_csrf" || !cookie.Secure || cookie.HttpOnly || cookie.SameSite != http.SameSiteLaxMode || cookie.Path != "/" || cookie.MaxAge != 30*24*60*60 {
		t.Fatalf("CSRF cookie posture = %#v", cookie)
	}
	if !validSignedCSRFToken([]byte(strings.Repeat("k", 32)), cookie.Value) || strings.Count(cookie.Value, ".") != 1 {
		t.Fatal("CSRF cookie is not a canonical nonce and MAC token")
	}
	if !strings.Contains(response.Body.String(), `name="csrf_token" value="`+cookie.Value+`"`) {
		t.Fatal("server-rendered form did not echo the CSRF cookie value")
	}
}

func TestCSRFCrossSiteValidationUsesFetchMetadataThenOrigin(t *testing.T) {
	for _, test := range []struct {
		name       string
		fetchSite  string
		origin     string
		wantStatus int
	}{
		{name: "cross-site fetch metadata", fetchSite: "cross-site", origin: "http://dict.example", wantStatus: http.StatusForbidden},
		{name: "foreign origin", origin: "https://attacker.example", wantStatus: http.StatusForbidden},
		{name: "same-origin metadata", fetchSite: "same-origin", origin: "https://attacker.example", wantStatus: http.StatusSeeOther},
		{name: "missing origin with valid token", wantStatus: http.StatusSeeOther},
	} {
		t.Run(test.name, func(t *testing.T) {
			app := testHandler(t)
			token := testSignedCSRF("")
			request := httptest.NewRequest(http.MethodPost, "http://dict.example/server/preferences", strings.NewReader("csrf_token="+token+"&theme=light"))
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if test.fetchSite != "" {
				request.Header.Set("Sec-Fetch-Site", test.fetchSite)
			}
			if test.origin != "" {
				request.Header.Set("Origin", test.origin)
			}
			request.AddCookie(&http.Cookie{Name: csrfTokenCookieName, Value: token})
			response := httptest.NewRecorder()
			app.Handler().ServeHTTP(response, request)
			if response.Code != test.wantStatus {
				t.Fatalf("CSRF response = %d, want %d: %s", response.Code, test.wantStatus, response.Body.String())
			}
		})
	}
}

func TestCSRFFailureUsesNegotiatedFrontendError(t *testing.T) {
	for _, test := range []struct {
		name        string
		accept      string
		contentType string
		wantType    string
		wantBody    string
	}{
		{name: "html", wantType: "text/html", wantBody: "Request could not be verified"},
		{name: "json", accept: "application/json", wantType: "application/json", wantBody: `"error":"CSRF_FAILED","message":"CSRF token validation failed"`},
		{name: "plain text", accept: "text/plain", wantType: "text/plain", wantBody: "CSRF token validation failed\n"},
	} {
		t.Run(test.name, func(t *testing.T) {
			app := testHandler(t)
			request := httptest.NewRequest(http.MethodPost, "http://dict.example/server/preferences", strings.NewReader("theme=light"))
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if test.accept != "" {
				request.Header.Set("Accept", test.accept)
			}
			response := httptest.NewRecorder()
			app.Handler().ServeHTTP(response, request)
			if response.Code != http.StatusForbidden || !strings.HasPrefix(response.Header().Get("Content-Type"), test.wantType) || response.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("CSRF failure response = %d, %q, Cache-Control %q", response.Code, response.Header().Get("Content-Type"), response.Header().Get("Cache-Control"))
			}
			if !strings.Contains(response.Body.String(), test.wantBody) {
				t.Fatalf("CSRF failure body does not contain %q: %s", test.wantBody, response.Body.String())
			}
		})
	}
}

func TestCSRFHeaderTokenIsAccepted(t *testing.T) {
	app := testHandler(t)
	token := testSignedCSRF("")
	request := httptest.NewRequest(http.MethodPost, "http://dict.example/server/preferences", strings.NewReader("theme=dark"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set(csrfTokenHeaderName, token)
	request.AddCookie(&http.Cookie{Name: csrfTokenCookieName, Value: token})
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code == http.StatusForbidden {
		t.Fatalf("valid header token was rejected: %s", response.Body.String())
	}
}
