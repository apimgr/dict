package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/apimgr/dict/src/common/i18n"
	"github.com/apimgr/dict/src/dictionary"
)

func testHandler(t *testing.T) *Server {
	t.Helper()
	catalog, err := dictionary.New()
	if err != nil {
		t.Fatal(err)
	}
	return &Server{Catalog: catalog, DICT: catalog}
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
			Title       string `json:"title"`
			Description string `json:"description"`
			Actions     []struct {
				ID      string `json:"id"`
				Label   string `json:"label"`
				URL     string `json:"url"`
				Primary bool   `json:"primary"`
			} `json:"actions"`
			Sections []json.RawMessage `json:"sections"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if !result.OK || result.Data.Title == "" || result.Data.Description == "" || result.Data.Sections == nil || len(result.Data.Actions) != 1 {
		t.Fatalf("homepage response is incomplete: %s", response.Body.String())
	}
	action := result.Data.Actions[0]
	if action.ID != "search" || action.URL != "/search?lang=fr" || action.Label != "Rechercher dans les dictionnaires" || !action.Primary {
		t.Fatalf("homepage action is incorrect: %#v", action)
	}
	request = httptest.NewRequest("GET", "/?lang=fr", nil)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	for _, markup := range []string{`class="site-main page-home"`, `class="page-header text-center"`, `class="page-title">` + result.Data.Title, `class="page-lead">` + result.Data.Description, `class="btn btn-primary btn-lg" id="homepage-action-search" href="/search?lang=fr">` + action.Label + `</a>`} {
		if !strings.Contains(response.Body.String(), markup) {
			t.Errorf("localized homepage is missing %q", markup)
		}
	}
}

func TestHomepageLocaleKeysExistInEveryShippedLanguage(t *testing.T) {
	for _, language := range i18n.Supported() {
		request := httptest.NewRequest("GET", "/?lang="+language.Language, nil)
		messages := i18n.Resolve(request).Messages
		for _, key := range []string{"homepage.title", "homepage.description", "homepage.actions.search.label", "access.skip_main", "access.skip_navigation", "offline.title", "offline.heading", "offline.message", "offline.unavailable_title", "offline.unavailable_heading", "offline.unavailable_message", "offline.back", "update.available", "update.now", "update.later"} {
			if messages[key] == "" {
				t.Errorf("homepage or offline translation %q is missing for %s", key, language.Language)
			}
		}
		if messages["homepage.title"] != messages["home.title"] || messages["homepage.description"] != messages["home.tagline"] {
			t.Errorf("homepage translation changed existing localized meaning for %s", language.Language)
		}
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
	if response.Header().Get("Vary") != "Cookie, Accept-Language" || response.Header().Get("Cache-Control") != "no-store" {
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
	request := httptest.NewRequest("GET", "/service-worker.js", nil)
	response := httptest.NewRecorder()
	server := testHandler(t)
	server.AssetStamp = "1.2.3-abcdef12-1733270400"
	handler := server.Handler()
	handler.ServeHTTP(response, request)
	if response.Code != 200 {
		t.Fatalf("service worker status = %d", response.Code)
	}
	for _, marker := range []string{"dict-cache-", "const CACHE_VERSION = '1.2.3-abcdef12-1733270400';", "cache.addAll(PRECACHE_ASSETS)", "OFFLINE_VARIANT", "clientMetadataKey(clientId, 'variant')", "clientMetadataKey(clientId, 'strings')", "event.clientId", "__offline/", "rest.slice(slash) + storedURL.search", "X-Offline-Cache", "async function fetchNavigation(request)", "const deadline = Date.now() + NAV_TIMEOUT_MS;", "const remaining = deadline - Date.now();", "return withTimeout(fetch(request), remaining);", "self.navigator.onLine === false", "color-scheme", "http-equiv", "Back to the requested page", "SKIP_WAITING"} {
		if !strings.Contains(response.Body.String(), marker) {
			t.Errorf("service worker is missing %q", marker)
		}
	}

	request = httptest.NewRequest("GET", "/static/app.js", nil)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	for _, marker := range []string{"updateAccepted = true", "hasDirtyForm()", "status-banner status-info", "controllerchange"} {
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

func TestStylesUseSharedFontTokens(t *testing.T) {
	request := httptest.NewRequest("GET", "/static/site.css", nil)
	response := httptest.NewRecorder()
	testHandler(t).Handler().ServeHTTP(response, request)
	if response.Code != 200 {
		t.Fatalf("stylesheet status = %d", response.Code)
	}
	for _, marker := range []string{"--font-sans:", "--font-mono:", "--font-serif:", "font-family: var(--font-mono)"} {
		if !strings.Contains(response.Body.String(), marker) {
			t.Errorf("stylesheet is missing shared font token %q", marker)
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
	for _, content := range []string{"self-hosted replacement", "RFC 2229", "/server/help", "/dictionaries/eng-fra/source"} {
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
	for _, content := range []string{"GET /api/v1/dictionaries?language=en", "GET /api/v1/definitions?term=hello", "GET /api/v1/matches?term=hello&amp;strategy=prefix", "GET /api/v1/entries?database=eng-fra&amp;headword=hello", "DEFINE ! &quot;hello&quot;", "/server/docs/swagger", "service de dictionnaire externe"} {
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
	request := httptest.NewRequest("GET", "/api/v1/graphql?query=%7B%20dictionaries(language%3A%20%22en%22)%20%7B%20name%20license%20%7D%20%7D", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != 200 {
		t.Fatalf("GraphQL status = %d: %s", response.Code, response.Body.String())
	}
	var result struct {
		Data   map[string][]map[string]string `json:"data"`
		Errors []json.RawMessage              `json:"errors"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if len(result.Errors) != 0 || len(result.Data["dictionaries"]) == 0 {
		t.Fatalf("unexpected GraphQL result: %s", response.Body.String())
	}
	request = httptest.NewRequest("POST", "/api/v1/graphql", strings.NewReader(`{"query":"{ definitions(term: \"to\", database: \"eng-fra\") { database headword source } }"}`))
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != 200 || !strings.Contains(response.Body.String(), `"headword":"to"`) {
		t.Fatalf("GraphQL definition lookup failed: %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest("GET", "/api/v1/server/swagger", nil)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	var document struct {
		Paths      map[string]map[string]map[string]interface{} `json:"paths"`
		Components struct {
			Schemas map[string]struct {
				Required []string `json:"required"`
			} `json:"schemas"`
		} `json:"components"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &document); err != nil {
		t.Fatal(err)
	}
	for _, contract := range []struct{ path, field string }{{"/api/v1/homepage", "-"}, {"/api/v1/dictionaries", "dictionaries"}, {"/api/v1/definitions", "definitions"}, {"/api/v1/matches", "matches"}, {"/api/v1/entries", "entries"}} {
		get := document.Paths[contract.path]["get"]
		if get["x-graphql-field"] != contract.field {
			t.Errorf("%s GraphQL field = %v, want %s", contract.path, get["x-graphql-field"], contract.field)
		}
	}
	for _, field := range []string{"title", "description", "actions", "sections"} {
		if !contains(document.Components.Schemas["Homepage"].Required, field) {
			t.Errorf("OpenAPI Homepage schema does not require %q", field)
		}
	}
	for _, field := range []string{"id", "label", "url", "primary"} {
		if !contains(document.Components.Schemas["HomepageAction"].Required, field) {
			t.Errorf("OpenAPI HomepageAction schema does not require %q", field)
		}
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
		PrivacyContent: "<script>unsafe</script>",
		TermsContent:   "<b>operator terms</b>",
		ContactName:    "Dictionary Operator",
		ContactEmail:   "operator@example.test",
		DataSold:       true,
		StoredOnServer: true,
		Retention:      "30 days",
		Sharing:        []string{"lookup terms: shared with host"},
		Cookies:        []string{"Essential: language preference"},
		ThirdParty:     []string{"name: Example; data_sent: request IP"},
	})
	handler := app.Handler()
	for _, check := range []struct{ path, content string }{
		{"/server/privacy", "&lt;script&gt;unsafe&lt;/script&gt;"},
		{"/server/privacy", "30 days"},
		{"/server/privacy", "personal-data sales are enabled"},
		{"/server/privacy", "Personal data may be stored on this server."},
		{"/server/privacy", "lookup terms: shared with host"},
		{"/server/privacy", "Essential: language preference"},
		{"/server/privacy", "name: Example; data_sent: request IP"},
		{"/server/terms", "&lt;b&gt;operator terms&lt;/b&gt;"},
		{"/server/contact", "Dictionary Operator"},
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
	app.SetPageSettings(PageSettings{TermsContent: "updated operator terms"})
	request := httptest.NewRequest("GET", "/server/terms", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if !strings.Contains(response.Body.String(), "updated operator terms") {
		t.Fatal("updated policy settings were not used by the existing handler")
	}
}

func TestPolicyAndContactPagesHaveUsefulDefaults(t *testing.T) {
	handler := testHandler(t).Handler()
	for _, check := range []struct{ path, content string }{
		{"/server/privacy?lang=fr", "Traitement des recherches"},
		{"/server/terms", "source license"},
		{"/server/contact", "No public contact address has been configured"},
	} {
		request := httptest.NewRequest("GET", check.path, nil)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != 200 || !strings.Contains(response.Body.String(), check.content) {
			t.Errorf("%s status/body did not contain %q", check.path, check.content)
		}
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
		{"/locales/ar.json", 200, "\"direction\":\"rtl\""},
		{"/server/docs/swagger", 200, "swagger-ui-bundle.js"},
		{"/server/docs/graphql", 200, "graphiql.min.js"},
		{"/api/v1/dictionaries?content_type=unknown", 200, "[]"},
		{"/api/v1/definitions", 400, "error.term_required"},
		{"/api/v1/matches?term=x&database=missing", 404, "error.unknown_database"},
		{"/api/v1/entries?database=eng-fra", 400, "error.entry_required"},
		{"/api/v1/sources/unknown/archive", 404, "404 page not found"},
		{"/dictionaries/missing/source", 404, "404 page not found"},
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

func TestGraphQLRejectsInvalidRequests(t *testing.T) {
	server := testHandler(t)
	handler := server.Handler()
	request := httptest.NewRequest("POST", "/api/v1/graphql", strings.NewReader("{}"))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != 400 {
		t.Fatalf("missing query status = %d", response.Code)
	}
	request = httptest.NewRequest("GET", "/api/v1/graphql?query=%7B%20missing%20%7D", nil)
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
