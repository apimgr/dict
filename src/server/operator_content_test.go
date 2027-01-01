package server

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestOperatorContentLanguageFormatAndSanitization(t *testing.T) {
	server := testHandler(t)
	server.SetPageSettings(PageSettings{OperatorContent: map[string]OperatorContent{
		"about": {
			Format: "md",
			Body:   "# Default",
			BodyByLanguage: map[string]string{
				"fr": "## Bonjour\n\n<script>alert(1)</script>Texte",
			},
		},
	}})
	request := httptest.NewRequest("GET", "/server/about", nil)
	request.Header.Set("Accept-Language", "fr")
	body, format, ok := server.operatorSource(request, "about")
	if !ok || format != "md" || !strings.Contains(body, "Bonjour") {
		t.Fatalf("localized source = (%q, %q, %t)", body, format, ok)
	}
	rendered := string(server.operatorHTML(request, "about"))
	if !strings.Contains(rendered, "<h3>Bonjour</h3>") || strings.Contains(rendered, "<script") || strings.Contains(rendered, "alert(1)") {
		t.Fatalf("unsafe or incorrectly headed operator HTML: %s", rendered)
	}
}

func TestOperatorContentDefaultsAndRejectsInvalidInputs(t *testing.T) {
	server := testHandler(t)
	server.SetPageSettings(PageSettings{OperatorContent: map[string]OperatorContent{
		"header": {Body: "<h1>Header</h1><script>bad()</script>"},
		"terms":  {Format: "unknown", Body: "invalid"},
	}})
	request := httptest.NewRequest("GET", "/server/terms", nil)
	if body := string(server.operatorHTML(request, "header")); !strings.Contains(body, "<h3>Header</h3>") || strings.Contains(body, "<script") {
		t.Fatalf("header format default or sanitizer failed: %s", body)
	}
	if body := string(server.operatorHTML(request, "terms")); body != "" {
		t.Fatalf("invalid format did not fall back to built-in content: %s", body)
	}
}

func TestOperatorHTMLRelevelsHeadingsAndEscapesText(t *testing.T) {
	server := testHandler(t)
	server.AppName = "Example & Co"
	server.SetPageSettings(PageSettings{OperatorContent: map[string]OperatorContent{
		"about": {Format: "html", Body: "<h1>Start</h1><h4>Deeper</h4><script>bad()</script>"},
		"terms": {Format: "txt", Body: "By {project_name}.\n\nSecond paragraph."},
	}})
	request := httptest.NewRequest("GET", "/server/about", nil)
	about := string(server.operatorHTML(request, "about"))
	if !strings.Contains(about, "<h3>Start</h3><h4>Deeper</h4>") || strings.Contains(about, "<script") || strings.Contains(about, "bad()") {
		t.Fatalf("HTML headings or sanitization failed: %s", about)
	}
	terms := string(server.operatorHTML(request, "terms"))
	if !strings.Contains(terms, "<p>By Example &amp; Co.</p><p>Second paragraph.</p>") {
		t.Fatalf("text paragraphs or placeholder escaping failed: %s", terms)
	}
}

func TestOperatorHeaderAndFooterRenderOnPublicAndHealthPages(t *testing.T) {
	server := testHandler(t)
	server.SetPageSettings(PageSettings{OperatorContent: map[string]OperatorContent{
		"header": {Format: "html", Body: `<span class="operator-header">Notice</span>`},
		"footer": {Format: "html", Body: `<p class="operator-footer">{project_name}</p>`},
	}})
	for _, path := range []string{"/server/about", "/server/healthz"} {
		response := httptest.NewRecorder()
		server.Handler().ServeHTTP(response, httptest.NewRequest("GET", path, nil))
		body := response.Body.String()
		headerStart := strings.Index(body, `<header class="site-header">`)
		headerEnd := strings.Index(body, `</header>`)
		operatorHeader := strings.Index(body, `class="operator-header"`)
		if response.Code != 200 || headerStart < 0 || headerEnd < headerStart || operatorHeader < headerStart || operatorHeader > headerEnd {
			t.Fatalf("%s did not render operator content in the shared header: status=%d", path, response.Code)
		}
		if !strings.Contains(body, `class="footer-custom"><p class="operator-footer">dict</p>`) {
			t.Fatalf("%s did not render the canonical operator footer", path)
		}
	}
}

func TestOperatorPageContentAppearsInHTTPAndGraphQLAPIs(t *testing.T) {
	server := testHandler(t)
	server.SetPageSettings(PageSettings{OperatorContent: map[string]OperatorContent{
		"about":   {Format: "md", Body: "# Operator About"},
		"privacy": {Format: "html", Body: "<p>Operator extension</p>"},
	}})
	handler := server.Handler()
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest("GET", "/api/v1/server/about", nil))
	if response.Code != 200 || !strings.Contains(response.Body.String(), `"markdown":"# Operator About"`) {
		t.Fatalf("about API did not preserve Markdown source: %d %s", response.Code, response.Body.String())
	}
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest("GET", "/api/v1/server/privacy", nil))
	if response.Code != 200 || !strings.Contains(response.Body.String(), `"extension":"\u003cp\u003eOperator extension\u003c/p\u003e"`) || strings.Contains(response.Body.String(), `"paragraphs":[]`) {
		t.Fatalf("privacy API did not expose sanitized extension: %d %s", response.Code, response.Body.String())
	}
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest("GET", "/api/v1/server/graphql?query=%7BaboutPage%7Bmarkdown%20html%20text%20extension%7D%7D", nil))
	if response.Code != 200 || !strings.Contains(response.Body.String(), `"markdown":"# Operator About"`) {
		t.Fatalf("GraphQL did not expose operator source fields: %d %s", response.Code, response.Body.String())
	}
}

func TestAboutPageIncludesOwnerDirectedBrandArtworkAttribution(t *testing.T) {
	server := testHandler(t)
	handler := server.Handler()

	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest("GET", "/server/about?lang=en", nil))
	if response.Code != 200 || !strings.Contains(response.Body.String(), "Original content") || !strings.Contains(response.Body.String(), "released under the MIT license") {
		t.Fatalf("about page omitted original artwork attribution: status=%d body=%s", response.Code, response.Body.String())
	}

	response = httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest("GET", "/api/v1/server/about?lang=en", nil))
	if response.Code != 200 || !strings.Contains(response.Body.String(), `"title":"Original content"`) || !strings.Contains(response.Body.String(), "owner-directed original project content") {
		t.Fatalf("about API omitted original artwork attribution: status=%d body=%s", response.Code, response.Body.String())
	}
}
