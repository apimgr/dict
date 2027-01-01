package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/apimgr/dict/src/common/i18n"
)

func TestDocumentationPagesKeepInteractiveToolsInAccessibleCards(t *testing.T) {
	for _, test := range []struct {
		path       string
		headingID  string
		toolID     string
		lead       string
	}{
		{path: "/server/docs/swagger", headingID: "swagger-tool-heading", toolID: "swagger-ui", lead: "swagger.intro"},
		{path: "/server/docs/graphql", headingID: "graphql-tool-heading", toolID: "graphiql", lead: "graphql.intro"},
	} {
		t.Run(test.path, func(t *testing.T) {
			response := httptest.NewRecorder()
			testHandler(t).Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, test.path, nil))
			body := response.Body.String()
			for _, required := range []string{
				`<p class="page-lead">`,
				`aria-labelledby="` + test.headingID + `"`,
				`id="` + test.headingID + `"`,
				`id="` + test.toolID + `"`,
				`<noscript>`,
			} {
				if !strings.Contains(body, required) {
					t.Errorf("documentation page is missing %q", required)
				}
			}
			if strings.Index(body, `aria-labelledby="`+test.headingID+`"`) > strings.Index(body, `id="`+test.toolID+`"`) {
				t.Fatal("interactive tool appears before its labelled card")
			}
		})
	}
}

func TestTextBrowserDocumentationPagesRenderUsableFallbacksWithoutToolScripts(t *testing.T) {
	for _, test := range []struct {
		path        string
		toolScript  string
		fallback    string
	}{
		{path: "/server/docs/swagger", toolScript: "/static/swagger-ui/swagger-ui-bundle.js", fallback: `class="result-list"`},
		{path: "/server/docs/graphql", toolScript: "/static/graphiql/graphiql.min.js", fallback: `id="graphql-nojs-query"`},
	} {
		t.Run(test.path, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, test.path, nil)
			request.Header.Set("User-Agent", "Lynx/2.9")
			response := httptest.NewRecorder()
			testHandler(t).Handler().ServeHTTP(response, request)
			body := response.Body.String()
			if response.Code != http.StatusOK {
				t.Fatalf("status = %d", response.Code)
			}
			if strings.Contains(body, test.toolScript) {
				t.Errorf("text-browser response includes interactive tool script %q", test.toolScript)
			}
			if !strings.Contains(body, test.fallback) {
				t.Errorf("text-browser response is missing fallback %q", test.fallback)
			}
		})
	}
}

func TestMCPHelpAndGraphiQLAccessibilityLabelsUseRequestLocale(t *testing.T) {
	for _, test := range []struct {
		language       string
		mcpHeading     string
		mcpCopy        string
		queryEditor    string
		responseEditor string
	}{
		{language: "en", mcpHeading: "What this is", mcpCopy: "Copy endpoint", queryEditor: "GraphQL query editor", responseEditor: "GraphQL response editor"},
		{language: "ar", mcpHeading: "ما هذه الخدمة", mcpCopy: "نسخ نقطة النهاية", queryEditor: "محرر استعلام GraphQL", responseEditor: "محرر استجابة GraphQL"},
		{language: "de", mcpHeading: "Überblick", mcpCopy: "Endpunkt kopieren", queryEditor: "GraphQL-Abfrageeditor", responseEditor: "GraphQL-Antworteditor"},
		{language: "es", mcpHeading: "Qué es", mcpCopy: "Copiar punto de conexión", queryEditor: "Editor de consultas GraphQL", responseEditor: "Editor de respuestas GraphQL"},
		{language: "fr", mcpHeading: "Présentation", mcpCopy: "Copier le point de terminaison", queryEditor: "Éditeur de requête GraphQL", responseEditor: "Éditeur de réponse GraphQL"},
		{language: "it", mcpHeading: "Panoramica", mcpCopy: "Copia endpoint", queryEditor: "Editor delle query GraphQL", responseEditor: "Editor delle risposte GraphQL"},
	} {
		t.Run(test.language, func(t *testing.T) {
			handler := testHandler(t).Handler()
			mcpResponse := httptest.NewRecorder()
			handler.ServeHTTP(mcpResponse, httptest.NewRequest(http.MethodGet, "/server/help/mcp?lang="+test.language, nil))
			mcpBody := mcpResponse.Body.String()
			for _, required := range []string{test.mcpHeading, test.mcpCopy} {
				if !strings.Contains(mcpBody, required) {
					t.Errorf("MCP page is missing localized text %q", required)
				}
			}
			toolSummary := i18n.Text(test.language, "swagger.operation.getHomepage.summary")
			if !strings.Contains(mcpBody, toolSummary) {
				t.Errorf("MCP page is missing localized tool summary %q", toolSummary)
			}

			graphqlResponse := httptest.NewRecorder()
			handler.ServeHTTP(graphqlResponse, httptest.NewRequest(http.MethodGet, "/server/docs/graphql?lang="+test.language, nil))
			graphqlBody := graphqlResponse.Body.String()
			for _, required := range []string{
				`data-documentation-label="` + i18n.Text(test.language, "graphql.editor.documentation") + `"`,
				`data-query-editor-label="` + test.queryEditor + `"`,
				`data-response-editor-label="` + test.responseEditor + `"`,
				`data-scroll-region-label="` + i18n.Text(test.language, "graphql.editor.scroll_region") + `"`,
				i18n.Text(test.language, "docs.javascript_required"),
			} {
				if !strings.Contains(graphqlBody, required) {
					t.Errorf("GraphiQL page is missing localized editor label %q", required)
				}
			}
		})
	}
}
