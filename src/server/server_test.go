package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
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

	for _, target := range []string{"/static/../secret", "/static/%2e%2e/secret"} {
		request := httptest.NewRequest(http.MethodGet, target, nil)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusBadRequest {
			t.Errorf("path %q status = %d, want 400", target, response.Code)
		}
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
	if action.ID != "search" || action.URL != "/search?lang=fr" || action.Label != "Rechercher dans les dictionnaires" || action.Primary {
		t.Fatalf("homepage action is incorrect: %#v", action)
	}
	request = httptest.NewRequest("GET", "/?lang=fr", nil)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	for _, markup := range []string{`class="site-main page-home"`, `class="page-header page-header--hero text-center stack"`, `class="page-title">` + result.Data.Title, `class="page-lead">` + result.Data.Description, `class="search-form search-form--lead" role="search" method="get" action="/search"`, `name="q" type="search"`, `class="btn btn-secondary btn-lg" id="homepage-action-search" href="/search?lang=fr">` + action.Label + `</a>`} {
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
		for _, key := range []string{"homepage.title", "homepage.description", "homepage.actions.search.label", "search.reset", "search.results_count", "access.skip_main", "access.skip_navigation", "offline.title", "offline.heading", "offline.message", "offline.unavailable_title", "offline.unavailable_heading", "offline.unavailable_message", "offline.back", "update.available", "update.now", "update.later"} {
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
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if strings.Contains(response.Body.String(), "example.test") || strings.Contains(response.Body.String(), "other.test") {
		t.Fatalf("overlay request exposed clearnet origins: %s", response.Body.String())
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
		{path: "/search", form: url.Values{"term": {"hello world"}, "database": {"eng-fra"}, "strategy": {"prefix"}, "lang": {"fr"}}, want: []string{"term=hello+world", "database=eng-fra", "strategy=prefix", "lang=fr"}},
		{path: "/dictionaries", form: url.Values{"language": {"en"}, "content_type": {"dictionary"}, "lang": {"fr"}}, want: []string{"language=en", "content_type=dictionary", "lang=fr"}},
	} {
		request := httptest.NewRequest(http.MethodPost, check.path, strings.NewReader(check.form.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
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

func TestThemePreferencesRequireCSRFAndSetCookie(t *testing.T) {
	handler := testHandler(t).Handler()
	get := httptest.NewRecorder()
	handler.ServeHTTP(get, httptest.NewRequest(http.MethodGet, "/?lang=en", nil))
	csrf := get.Result().Cookies()
	var token string
	for _, cookie := range csrf {
		if cookie.Name == "theme_csrf" {
			token = cookie.Value
		}
	}
	if token == "" {
		t.Fatal("page did not set CSRF cookie")
	}
	request := httptest.NewRequest(http.MethodPost, "/server/preferences", strings.NewReader("csrf_token="+url.QueryEscape(token)+"&submit_id="+strings.Repeat("a", 64)+"&theme=light&return_to=%2Fsearch%3Flang%3Den"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", "http://example.com")
	request.AddCookie(&http.Cookie{Name: "theme_csrf", Value: token})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/search?lang=en" {
		t.Fatalf("preference response = %d %q", response.Code, response.Header().Get("Location"))
	}
	found := false
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == "theme" && cookie.Value == "light" {
			found = true
		}
	}
	if !found {
		t.Fatal("theme cookie was not set")
	}
}

func TestThemePreferenceSubmitIDReplaysOriginalResult(t *testing.T) {
	handler := testHandler(t).Handler()
	page := httptest.NewRecorder()
	handler.ServeHTTP(page, httptest.NewRequest(http.MethodGet, "/?lang=en", nil))
	csrf := ""
	for _, cookie := range page.Result().Cookies() {
		if cookie.Name == "theme_csrf" {
			csrf = cookie.Value
		}
	}
	submitID := htmlInputValue(t, page.Body.String(), "submit_id")
	if csrf == "" {
		t.Fatal("page did not set CSRF cookie")
	}
	post := func(theme string) *httptest.ResponseRecorder {
		form := url.Values{"csrf_token": {csrf}, "submit_id": {submitID}, "theme": {theme}, "return_to": {"/search?lang=en"}}
		request := httptest.NewRequest(http.MethodPost, "/server/preferences", strings.NewReader(form.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.Header.Set("Origin", "http://example.com")
		request.AddCookie(&http.Cookie{Name: "theme_csrf", Value: csrf})
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		return response
	}
	first := post("light")
	second := post("dark")
	for _, response := range []*httptest.ResponseRecorder{first, second} {
		if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/search?lang=en" {
			t.Fatalf("submit result = %d %q", response.Code, response.Header().Get("Location"))
		}
		found := false
		for _, cookie := range response.Result().Cookies() {
			if cookie.Name == "theme" && cookie.Value == "light" {
				found = true
			}
		}
		if !found {
			t.Fatalf("submit result did not replay the first theme: %v", response.Result().Cookies())
		}
	}
}

func TestSubmitCacheLimitRejectsNewIDsButKeepsReplayResults(t *testing.T) {
	app := testHandler(t)
	app.SetPageSettings(PageSettings{SubmitCacheLimit: 1})
	handler := app.Handler()
	page := httptest.NewRecorder()
	handler.ServeHTTP(page, httptest.NewRequest(http.MethodGet, "/", nil))
	token := ""
	for _, cookie := range page.Result().Cookies() {
		if cookie.Name == "theme_csrf" {
			token = cookie.Value
		}
	}
	firstID := htmlInputValue(t, page.Body.String(), "submit_id")
	if token == "" {
		t.Fatal("page did not set CSRF cookie")
	}
	post := func(id, theme string) *httptest.ResponseRecorder {
		form := url.Values{"csrf_token": {token}, "submit_id": {id}, "theme": {theme}, "return_to": {"/"}}
		request := httptest.NewRequest(http.MethodPost, "/server/preferences", strings.NewReader(form.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.Header.Set("Origin", "http://example.com")
		request.AddCookie(&http.Cookie{Name: "theme_csrf", Value: token})
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		return response
	}
	if response := post(firstID, "light"); response.Code != http.StatusSeeOther {
		t.Fatalf("first submit status = %d", response.Code)
	}
	secondID, err := newSubmitID()
	if err != nil {
		t.Fatal(err)
	}
	if response := post(secondID, "dark"); response.Code != http.StatusServiceUnavailable {
		t.Fatalf("new submit at capacity status = %d, want %d", response.Code, http.StatusServiceUnavailable)
	}
	replay := post(firstID, "dark")
	if replay.Code != http.StatusSeeOther {
		t.Fatalf("replay status = %d, want %d", replay.Code, http.StatusSeeOther)
	}
	for _, cookie := range replay.Result().Cookies() {
		if cookie.Name == "theme" && cookie.Value == "light" {
			return
		}
	}
	t.Fatal("replay at capacity did not return the original result")
}

func htmlInputValue(t *testing.T, body, name string) string {
	t.Helper()
	marker := `name="` + name + `" value="`
	start := strings.Index(body, marker)
	if start < 0 {
		t.Fatalf("page does not contain hidden %s field", name)
	}
	start += len(marker)
	end := strings.IndexByte(body[start:], '"')
	if end < 0 {
		t.Fatalf("hidden %s field has no closing quote", name)
	}
	return body[start : start+end]
}

func TestRenderedThemeToggleUsesCurrentThemeAndNextMode(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.AddCookie(&http.Cookie{Name: "theme", Value: "light"})
	response := httptest.NewRecorder()
	testHandler(t).Handler().ServeHTTP(response, request)
	for _, expected := range []string{`class="theme-light"`, `name="theme" value="auto"`, `name="csrf_token"`, `data-form-error`, `Could not save your preference`, `Change color theme`} {
		if !strings.Contains(response.Body.String(), expected) {
			t.Errorf("rendered page missing %q: %s", expected, response.Body.String())
		}
	}
}

func TestThemePreferencesRejectMissingCSRF(t *testing.T) {
	response := httptest.NewRecorder()
	testHandler(t).Handler().ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/server/preferences", strings.NewReader("theme=light")))
	if response.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d", response.Code, http.StatusForbidden)
	}
}

func TestThemePreferencesRejectMissingSubmitID(t *testing.T) {
	handler := testHandler(t).Handler()
	page := httptest.NewRecorder()
	handler.ServeHTTP(page, httptest.NewRequest(http.MethodGet, "/", nil))
	var token string
	for _, cookie := range page.Result().Cookies() {
		if cookie.Name == "theme_csrf" {
			token = cookie.Value
		}
	}
	form := url.Values{"csrf_token": {token}, "theme": {"light"}, "return_to": {"/"}}
	request := httptest.NewRequest(http.MethodPost, "/server/preferences", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", "http://example.com")
	request.AddCookie(&http.Cookie{Name: "theme_csrf", Value: token})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want %d", response.Code, http.StatusBadRequest)
	}
}

func TestThemePreferencesRejectCrossOrigin(t *testing.T) {
	handler := testHandler(t).Handler()
	page := httptest.NewRecorder()
	handler.ServeHTTP(page, httptest.NewRequest(http.MethodGet, "/", nil))
	var token string
	for _, cookie := range page.Result().Cookies() {
		if cookie.Name == "theme_csrf" {
			token = cookie.Value
		}
	}
	request := httptest.NewRequest(http.MethodPost, "/server/preferences", strings.NewReader("csrf_token="+url.QueryEscape(token)+"&theme=light"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", "http://attacker.example")
	request.AddCookie(&http.Cookie{Name: "theme_csrf", Value: token})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d", response.Code, http.StatusForbidden)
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
	for _, route := range []string{"/debug/pprof", "/debug/vars", "/debug/memory", "/debug/goroutines"} {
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
