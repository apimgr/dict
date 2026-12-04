package server

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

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
	for _, content := range []string{`href="/dictionaries?content_type=dictionary&amp;lang=fr&amp;language=cs"`, `href="/search?lang=es"`, `aria-label="Navegación principal"`} {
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
		Paths map[string]map[string]map[string]interface{} `json:"paths"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &document); err != nil {
		t.Fatal(err)
	}
	for _, contract := range []struct{ path, field string }{{"/api/v1/dictionaries", "dictionaries"}, {"/api/v1/definitions", "definitions"}, {"/api/v1/matches", "matches"}, {"/api/v1/entries", "entries"}} {
		get := document.Paths[contract.path]["get"]
		if get["x-graphql-field"] != contract.field {
			t.Errorf("%s GraphQL field = %v, want %s", contract.path, get["x-graphql-field"], contract.field)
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
