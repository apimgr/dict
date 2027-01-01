package server

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestMergeImportValuesAcceptsURLQueryCodeAndDirectOverrides(t *testing.T) {
	query := "lang=fr&theme=light&dict_pref_sort=name"
	for _, code := range []string{
		query,
		"https://example.com/server/preferences/sync/import?" + query,
		base64.RawURLEncoding.EncodeToString([]byte(query)),
		base64.URLEncoding.EncodeToString([]byte(query)),
	} {
		values := mergeImportValues(url.Values{}, url.Values{"code": {code}})
		if values.Get("lang") != "fr" || values.Get("theme") != "light" || values.Get("dict_pref_sort") != "name" {
			t.Fatalf("code %q parsed as %v", code, values)
		}
	}
	values := mergeImportValues(url.Values{"theme": {"dark"}}, url.Values{"code": {query}, "theme": {"dark"}})
	if values.Get("theme") != "dark" || values.Get("lang") != "fr" {
		t.Fatalf("direct values did not override decoded values: %v", values)
	}
}

func TestPreferenceSyncPageAndWebImportUseTheCanonicalForm(t *testing.T) {
	app := testHandler(t)
	handler := app.Handler()
	page := httptest.NewRecorder()
	handler.ServeHTTP(page, httptest.NewRequest(http.MethodGet, "/server/preferences/sync", nil))
	pageBody := page.Body.String()
	if page.Code != http.StatusOK || !strings.Contains(pageBody, `name="code"`) || !strings.Contains(pageBody, `action="/server/preferences/sync"`) {
		t.Fatalf("sync page response = %d, body does not contain canonical export/import form", page.Code)
	}
	mainStart := strings.Index(pageBody, `<main id="main-content"`)
	if mainStart < 0 {
		t.Fatal("sync page main content did not render")
	}
	mainEnd := strings.Index(pageBody[mainStart:], `</main>`)
	if mainEnd < 0 {
		t.Fatal("sync page main content did not render")
	}
	mainContent := pageBody[mainStart : mainStart+mainEnd]
	if strings.Count(mainContent, "<form ") != 1 || strings.Count(mainContent, `type="submit"`) != 1 || strings.Count(mainContent, `type="button"`) != 2 ||
		!strings.Contains(pageBody, `id="preferences-sync-url"`) || !strings.Contains(pageBody, `id="preferences-sync-code"`) ||
		!strings.Contains(pageBody, `data-copy-target="preferences-sync-url"`) || !strings.Contains(pageBody, `data-copy-target="preferences-sync-code"`) {
		t.Fatalf("sync page does not have one export/import form with two copy controls and one Import submit: %s", pageBody)
	}
	jsonRequest := httptest.NewRequest(http.MethodGet, "/server/preferences/sync", nil)
	jsonRequest.Header.Set("Accept", "application/json")
	jsonResponse := httptest.NewRecorder()
	handler.ServeHTTP(jsonResponse, jsonRequest)
	if jsonResponse.Code != http.StatusOK || !strings.HasPrefix(jsonResponse.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("JSON sync export response = %d, content type %q", jsonResponse.Code, jsonResponse.Header().Get("Content-Type"))
	}
	token := ""
	for _, cookie := range page.Result().Cookies() {
		if cookie.Name == csrfTokenCookieName {
			token = cookie.Value
		}
	}
	values := url.Values{"csrf_token": {token}, "code": {"not-valid-code"}}
	request := httptest.NewRequest(http.MethodPost, "/server/preferences/sync", strings.NewReader(values.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", "http://example.com")
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.AddCookie(&http.Cookie{Name: csrfTokenCookieName, Value: token})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("invalid web import response = %d, cache-control %q", response.Code, response.Header().Get("Cache-Control"))
	}
	if response.Body.Len() != 0 {
		t.Fatalf("invalid web import returned a response body: %q", response.Body.String())
	}
	if response.Header().Get("Location") != "/server/preferences/sync" {
		t.Fatalf("invalid code changed redirect target: %q", response.Header().Get("Location"))
	}

	values.Set("code", "theme=light")
	request = httptest.NewRequest(http.MethodPost, "/server/preferences/sync", strings.NewReader(values.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", "http://example.com")
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.AddCookie(&http.Cookie{Name: csrfTokenCookieName, Value: token})
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/preferences/sync?consent_required=1" {
		t.Fatalf("blocked web import = %d, Location %q, cookies %v, body %q", response.Code, response.Header().Get("Location"), response.Header().Values("Set-Cookie"), response.Body.String())
	}

	response = httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/server/preferences/sync/import?theme=light", nil))
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/preferences/sync?consent_required=1" {
		t.Fatalf("blocked link import = %d, Location %q", response.Code, response.Header().Get("Location"))
	}
	if response.Body.Len() != 0 || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("blocked link import body/cache-control = %q / %q", response.Body.String(), response.Header().Get("Cache-Control"))
	}
}

func TestPreferenceSyncPageUsesLocalizedLabels(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/server/preferences/sync?lang=fr", nil)
	response := httptest.NewRecorder()
	testHandler(t).Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("French sync page status = %d", response.Code)
	}
	body := response.Body.String()
	for _, expected := range []string{
		"Synchroniser les préférences",
		">Exporter</h2>",
		">Copier l’URL</button>",
		">Copier le code</button>",
		">Importer les préférences</label>",
		">Importer</button>",
	} {
		if !strings.Contains(body, expected) {
			t.Errorf("French sync page is missing %q", expected)
		}
	}
	for _, untranslated := range []string{">Export</h2>", ">Copy URL</button>", ">Copy code</button>", ">Import preferences</label>", ">Import</button>"} {
		if strings.Contains(body, untranslated) {
			t.Errorf("French sync page contains untranslated label %q", untranslated)
		}
	}
}

func TestPreferenceRedirectRejectsExternalAndSyncLoopTargets(t *testing.T) {
	for _, value := range []string{"//evil.example", `/\evil`, "https://evil.example/path", "/server/preferences", "/server/preferences/sync/import", "/bad\r\nLocation: https://evil.example"} {
		if validPreferenceRedirect(value) && !preferenceRedirectLoop(value, "") {
			t.Errorf("unsafe redirect target %q was accepted", value)
		}
	}
	for _, value := range []string{"/dict/server/preferences", "/dict/server/preferences/sync", "/dict/server/preferences/sync/import"} {
		if !preferenceRedirectLoop(value, "/dict") {
			t.Errorf("base-prefixed save route %q was accepted as a redirect", value)
		}
	}
}

func TestPreferenceSaveUsesSpecRedirectDefaultAndCarriesCancelTarget(t *testing.T) {
	app := testHandler(t)
	handler := app.Handler()
	page := httptest.NewRecorder()
	handler.ServeHTTP(page, httptest.NewRequest(http.MethodGet, "/server/preferences?redirect=%2Fsearch%3Fterm%3Dword", nil))
	body := page.Body.String()
	for _, expected := range []string{`name="redirect" value="/search?term=word"`, `class="btn btn-secondary" href="/search?term=word"`} {
		if !strings.Contains(body, expected) {
			t.Errorf("preferences page missing redirect contract markup %q", expected)
		}
	}

	form := url.Values{"csrf_token": {testSignedCSRF("")}, "theme": {"light"}}
	request := httptest.NewRequest(http.MethodPost, "/server/preferences", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", "http://example.com")
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.AddCookie(&http.Cookie{Name: csrfTokenCookieName, Value: testSignedCSRF("")})
	request.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.PathEscape(`{"essential":true,"preferences":true,"analytics":false,"timestamp":1704067200}`)})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/" || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("preference save without a redirect = %d %q, Cache-Control %q", response.Code, response.Header().Get("Location"), response.Header().Get("Cache-Control"))
	}
}

func TestPreferenceWebSaveAndSyncEmptySubmissionsRedirect(t *testing.T) {
	handler := testHandler(t).Handler()
	for _, test := range []struct {
		path string
		body string
		want string
	}{
		{path: "/server/preferences", body: "csrf_token=" + testSignedCSRF(""), want: "/"},
		{path: "/server/preferences/sync", body: "csrf_token=" + testSignedCSRF(""), want: "/server/preferences/sync"},
		{path: "/server/preferences/sync", body: "csrf_token=" + testSignedCSRF("") + "&code=%21%21%21", want: "/server/preferences/sync"},
	} {
		request := httptest.NewRequest(http.MethodPost, test.path, strings.NewReader(test.body))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.Header.Set("Origin", "http://example.com")
		request.Header.Set("Sec-Fetch-Site", "same-origin")
		request.AddCookie(&http.Cookie{Name: csrfTokenCookieName, Value: testSignedCSRF("")})
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusSeeOther || response.Header().Get("Location") != test.want || response.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("POST %s with %q = %d %q, Cache-Control %q", test.path, test.body, response.Code, response.Header().Get("Location"), response.Header().Get("Cache-Control"))
		}
	}
}

func TestPreferenceSyncPostRequiresValidCSRF(t *testing.T) {
	handler := testHandler(t).Handler()
	for _, test := range []struct {
		name   string
		body   string
		cookie string
	}{
		{name: "missing token", body: "theme=light"},
		{name: "mismatched token", body: "csrf_token=other&theme=light", cookie: "token"},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "/server/preferences/sync", strings.NewReader(test.body))
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			request.Header.Set("Origin", "http://example.com")
			request.Header.Set("Sec-Fetch-Site", "same-origin")
			if test.cookie != "" {
				request.AddCookie(&http.Cookie{Name: csrfTokenCookieName, Value: test.cookie})
			}
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != http.StatusForbidden {
				t.Fatalf("invalid CSRF response = %d, want 403", response.Code)
			}
			cookies := response.Result().Cookies()
			if response.Header().Get("Location") != "" || len(cookies) != 1 || cookies[0].Name != csrfTokenCookieName || !validSignedCSRFToken([]byte(strings.Repeat("k", 32)), cookies[0].Value) {
				t.Fatalf("invalid CSRF response did not issue a fresh signed token: Location %q cookies %v", response.Header().Get("Location"), cookies)
			}
		})
	}
}

func TestPreferenceImportIsAdditiveAndIgnoresOversizedCode(t *testing.T) {
	handler := testHandler(t).Handler()
	consent := url.PathEscape(`{"essential":true,"preferences":true,"analytics":false,"timestamp":1}`)
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/preferences/sync/import?lang=fr", nil)
	request.AddCookie(&http.Cookie{Name: "theme", Value: "light"})
	request.AddCookie(&http.Cookie{Name: "cookie_consent", Value: consent})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	var payload struct {
		Data struct {
			Theme   string   `json:"theme"`
			Lang    string   `json:"lang"`
			Applied []string `json:"applied"`
			Ignored []string `json:"ignored"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusOK || payload.Data.Theme != "light" || payload.Data.Lang != "fr" || len(payload.Data.Applied) != 1 || payload.Data.Applied[0] != "lang" || len(payload.Data.Ignored) != 0 {
		t.Fatalf("additive preference import = %d %+v", response.Code, payload.Data)
	}
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == "theme" && cookie.MaxAge < 0 {
			t.Fatal("additive import deleted an existing theme cookie")
		}
	}

	request = httptest.NewRequest(http.MethodGet, "/api/v1/server/preferences/sync/import?code="+strings.Repeat("a", 2049), nil)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), `"code"`) || strings.Contains(response.Body.String(), `"ignored":["code"]`) {
		t.Fatalf("oversized import code response = %d %s", response.Code, response.Body.String())
	}
}

func TestPreferenceAPISaveIgnoresControlCodeAndUsesTrustedProxyHTTPS(t *testing.T) {
	app := testHandler(t)
	app.SetCORSSettings(CORSSettings{TrustedProxies: []string{"10.0.0.2"}})
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/preferences", strings.NewReader(`{"theme":"dark","code":"theme=light"}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", "https://example.com")
	request.Header.Set("X-Forwarded-Proto", "https")
	request.RemoteAddr = "10.0.0.2:1234"
	request.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.PathEscape(`{"essential":true,"preferences":true,"analytics":false,"timestamp":1}`)})
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("trusted-proxy preference save = %d %s", response.Code, response.Body.String())
	}
	var payload struct {
		Data struct {
			Applied []string `json:"applied"`
			Ignored []string `json:"ignored"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if len(payload.Data.Applied) != 1 || payload.Data.Applied[0] != "theme" || len(payload.Data.Ignored) != 0 {
		t.Fatalf("API save applied/ignored control code: %+v", payload.Data)
	}
	foundSecureTheme := false
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == "theme" && cookie.Value == "dark" {
			foundSecureTheme = cookie.Secure && cookie.HttpOnly && cookie.Path == "/" && cookie.MaxAge == 31536000 && cookie.SameSite == http.SameSiteLaxMode
		}
	}
	if !foundSecureTheme {
		t.Fatal("trusted-proxy HTTPS preference cookie lacks secure contract attributes")
	}
}

func TestPreferenceAPISaveIgnoresEveryWebControlField(t *testing.T) {
	form := url.Values{
		"theme":               {"light"},
		"csrf_token":          {"web-token"},
		"code":                {"theme=dark"},
		"redirect":            {"/server/preferences"},
		"action":              {"reset"},
		"consent_form":        {"1"},
		"consent_preferences": {"on"},
		"consent_analytics":   {"on"},
		"ccpa_opt_out":        {"on"},
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/preferences", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.PathEscape(`{"essential":true,"preferences":true,"analytics":false,"timestamp":1}`)})
	response := httptest.NewRecorder()
	testHandler(t).Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("API preference save with web controls = %d %s", response.Code, response.Body.String())
	}
	var payload struct {
		Data struct {
			Applied []string `json:"applied"`
			Ignored []string `json:"ignored"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if len(payload.Data.Applied) != 1 || payload.Data.Applied[0] != "theme" || len(payload.Data.Ignored) != 0 {
		t.Fatalf("API controls affected preference result: applied=%v ignored=%v", payload.Data.Applied, payload.Data.Ignored)
	}
}

func TestPreferenceAPISaveRejectsWhenNoValueIsValid(t *testing.T) {
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/preferences", strings.NewReader(`{"theme":"invalid"}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	testHandler(t).Handler().ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("invalid API save status = %d", response.Code)
	}
	var payload map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil || payload["ok"] != false {
		t.Fatalf("invalid API save response = %s", response.Body.String())
	}
}

func TestPreferenceAPISaveReportsNonStringValuesAsIgnored(t *testing.T) {
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/preferences", strings.NewReader(`{"theme":"light","dict_pref_sort":7}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	testHandler(t).Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("mixed API save status = %d, body %q", response.Code, response.Body.String())
	}
	var payload struct {
		Data struct {
			Applied         []string `json:"applied"`
			Ignored         []string `json:"ignored"`
			ConsentRequired bool     `json:"consent_required"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if len(payload.Data.Applied) != 0 || len(payload.Data.Ignored) != 2 || payload.Data.Ignored[0] != "dict_pref_sort" || payload.Data.Ignored[1] != "theme" || !payload.Data.ConsentRequired {
		t.Fatalf("mixed API save result = %+v", payload.Data)
	}
}

func TestPreferenceAPISaveOpenAPIDocumentsPartialPreferenceFields(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/swagger", nil)
	response := httptest.NewRecorder()
	testHandler(t).Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("OpenAPI status = %d", response.Code)
	}
	var document map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &document); err != nil {
		t.Fatal(err)
	}
	paths := document["paths"].(map[string]any)
	preferences := paths["/api/v1/server/preferences"].(map[string]any)
	operation := preferences["post"].(map[string]any)
	body := operation["requestBody"].(map[string]any)
	content := body["content"].(map[string]any)
	jsonContent := content["application/json"].(map[string]any)
	schema := jsonContent["schema"].(map[string]any)
	if _, hasRequired := schema["required"]; hasRequired {
		t.Fatalf("partial preference request unexpectedly requires fields: %#v", schema["required"])
	}
	properties := schema["properties"].(map[string]any)
	if len(properties) != 2 || properties["theme"] == nil || properties["lang"] == nil {
		t.Fatalf("partial preference request properties = %#v", properties)
	}
	if _, hasPrefs := properties["prefs"]; hasPrefs {
		t.Fatal("request schema accepts the response-only prefs object")
	}
	patterns := schema["patternProperties"].(map[string]any)
	if patterns["^dict_pref_[a-z][a-z0-9_]{0,63}$"] == nil {
		t.Fatalf("preference-key pattern schema is missing: %#v", patterns)
	}
}

func TestPreferenceAPIImportReportsAppliedIgnoredAndConsentGate(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/preferences/sync/import?theme=light&cookie_consent=portable", nil)
	response := httptest.NewRecorder()
	testHandler(t).Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("API import status = %d", response.Code)
	}
	var payload struct {
		Data struct {
			Applied         []string `json:"applied"`
			Ignored         []string `json:"ignored"`
			ConsentRequired bool     `json:"consent_required"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if payload.Data.Applied == nil || len(payload.Data.Applied) != 0 || len(payload.Data.Ignored) != 2 || payload.Data.Ignored[0] != "cookie_consent" || payload.Data.Ignored[1] != "theme" || !payload.Data.ConsentRequired {
		t.Fatalf("API import result = %+v", payload.Data)
	}
}

func TestPreferenceValidationCanonicalizesLanguageAndRejectsUnlistedCookies(t *testing.T) {
	if !validPreferenceField("theme", "auto") || validPreferenceField("theme", "darkish") {
		t.Fatal("theme validation is incorrect")
	}
	if !validPreferenceField("lang", "FR-ca") {
		t.Fatal("supported base language fallback was rejected")
	}
	if value, ok := canonicalPreferenceLanguage("FR-ca"); !ok || value != "fr" {
		t.Fatalf("canonical language = %q, %t", value, ok)
	}
	for _, field := range []string{"cookie_consent", "dict_build", "owner_token", "dict_pref_Upper"} {
		if validPreferenceField(field, "anything") {
			t.Errorf("excluded preference field %q was accepted", field)
		}
	}
}

func TestPreferenceExportIsStableAndExcludesConsentAndCredentials(t *testing.T) {
	app := testHandler(t)
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/preferences/sync", nil)
	request.AddCookie(&http.Cookie{Name: "theme", Value: "light"})
	request.AddCookie(&http.Cookie{Name: "lang", Value: "fr"})
	request.AddCookie(&http.Cookie{Name: "dict_pref_sort", Value: "name"})
	request.AddCookie(&http.Cookie{Name: "cookie_consent", Value: "secret"})
	request.AddCookie(&http.Cookie{Name: "dict_build", Value: "build"})
	request.AddCookie(&http.Cookie{Name: "owner_token", Value: "credential"})
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("export status = %d", response.Code)
	}
	body := response.Body.String()
	if strings.Contains(body, "secret") || strings.Contains(body, "credential") || strings.Contains(body, "dict_build") {
		t.Fatalf("export included excluded state: %s", body)
	}
	var payload struct {
		Data struct {
			Code string `json:"code"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	decoded, err := base64.RawURLEncoding.DecodeString(payload.Data.Code)
	if err != nil || string(decoded) != "dict_pref_sort=name&lang=fr&theme=light" {
		t.Fatalf("export code %q decodes to %q, err=%v", payload.Data.Code, decoded, err)
	}
}

func TestPreferenceSyncRoundTripExportImportPreservesGuestCookies(t *testing.T) {
	app := testHandler(t)
	exported := httptest.NewRequest(http.MethodGet, "/api/v1/server/preferences/sync", nil)
	exported.AddCookie(&http.Cookie{Name: "theme", Value: "light"})
	exported.AddCookie(&http.Cookie{Name: "lang", Value: "fr"})
	exported.AddCookie(&http.Cookie{Name: "dict_pref_sort", Value: "name"})
	exportResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(exportResponse, exported)
	if exportResponse.Code != http.StatusOK {
		t.Fatalf("export status = %d", exportResponse.Code)
	}
	var exportPayload struct {
		Data struct {
			Code string `json:"code"`
		} `json:"data"`
	}
	if err := json.Unmarshal(exportResponse.Body.Bytes(), &exportPayload); err != nil {
		t.Fatal(err)
	}
	if exportPayload.Data.Code == "" {
		t.Fatal("export returned an empty preference code")
	}

	query := url.Values{"code": {exportPayload.Data.Code}}
	importRequest := httptest.NewRequest(http.MethodGet, "/api/v1/server/preferences/sync/import?"+query.Encode(), nil)
	consent := url.PathEscape(`{"essential":true,"preferences":true,"analytics":false,"timestamp":1}`)
	importRequest.AddCookie(&http.Cookie{Name: "cookie_consent", Value: consent})
	importResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(importResponse, importRequest)
	if importResponse.Code != http.StatusOK {
		t.Fatalf("import status = %d, body %q", importResponse.Code, importResponse.Body.String())
	}
	var importPayload struct {
		Data struct {
			Theme   string            `json:"theme"`
			Lang    string            `json:"lang"`
			Prefs   map[string]string `json:"prefs"`
			Applied []string          `json:"applied"`
			Ignored []string          `json:"ignored"`
		} `json:"data"`
	}
	if err := json.Unmarshal(importResponse.Body.Bytes(), &importPayload); err != nil {
		t.Fatal(err)
	}
	if importPayload.Data.Theme != "light" || importPayload.Data.Lang != "fr" || importPayload.Data.Prefs["sort"] != "name" {
		t.Fatalf("round-trip state = %+v", importPayload.Data)
	}
	if len(importPayload.Data.Applied) != 3 || len(importPayload.Data.Ignored) != 0 {
		t.Fatalf("round-trip fields applied=%v ignored=%v", importPayload.Data.Applied, importPayload.Data.Ignored)
	}
	importedCookies := make(map[string]string)
	for _, cookie := range importResponse.Result().Cookies() {
		importedCookies[cookie.Name] = cookie.Value
	}
	for name, expected := range map[string]string{"theme": "light", "lang": "fr", "dict_pref_sort": "name"} {
		if importedCookies[name] != expected {
			t.Errorf("imported cookie %s = %q, want %q", name, importedCookies[name], expected)
		}
	}
}

func TestPreferenceImportHeadMatchesGetWithoutWritingCookies(t *testing.T) {
	handler := testHandler(t).Handler()
	consent := url.PathEscape(`{"essential":true,"preferences":true,"analytics":false,"timestamp":1}`)
	for _, path := range []string{
		"/server/preferences/sync/import?theme=light",
		"/api/v1/server/preferences/sync/import?theme=light",
	} {
		getResponse := httptest.NewRecorder()
		getRequest := httptest.NewRequest(http.MethodGet, path, nil)
		getRequest.AddCookie(&http.Cookie{Name: "cookie_consent", Value: consent})
		handler.ServeHTTP(getResponse, getRequest)
		if getResponse.Code < http.StatusOK || getResponse.Code > http.StatusSeeOther {
			t.Fatalf("GET %s status = %d, body %q", path, getResponse.Code, getResponse.Body.String())
		}
		if len(getResponse.Result().Cookies()) == 0 {
			t.Fatalf("GET %s did not write the imported preference", path)
		}

		headResponse := httptest.NewRecorder()
		headRequest := httptest.NewRequest(http.MethodHead, path, nil)
		headRequest.AddCookie(&http.Cookie{Name: "cookie_consent", Value: consent})
		handler.ServeHTTP(headResponse, headRequest)
		if headResponse.Code != getResponse.Code || headResponse.Body.Len() != 0 {
			t.Errorf("HEAD %s = status %d, body %q; GET status %d", path, headResponse.Code, headResponse.Body.String(), getResponse.Code)
		}
		if headResponse.Header().Get("Set-Cookie") != "" {
			t.Errorf("HEAD %s wrote a cookie: %v", path, headResponse.Header().Values("Set-Cookie"))
		}
		if headResponse.Header().Get("Location") != getResponse.Header().Get("Location") {
			t.Errorf("HEAD %s Location = %q, GET = %q", path, headResponse.Header().Get("Location"), getResponse.Header().Get("Location"))
		}
	}
}
