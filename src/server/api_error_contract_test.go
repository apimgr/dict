package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestUnsupportedMediaTypeUsesCanonicalAPIError(t *testing.T) {
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/preferences/tokens", strings.NewReader("{}"))
	request.Header.Set("Content-Type", "text/plain")
	response := httptest.NewRecorder()
	if decodeLinkedTokenJSON(response, request, &linkedTokenCreateRequest{}) {
		t.Fatal("unsupported media type was accepted")
	}
	assertCanonicalAPIError(t, response, http.StatusUnsupportedMediaType, "UNSUPPORTED_MEDIA_TYPE", "Unsupported media type")
}

func TestOversizedOwnerTokenRequestUsesCanonicalContentTooLargeError(t *testing.T) {
	body := `{"name":"` + strings.Repeat("a", 9<<10) + `"}`
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/preferences/tokens", strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	if decodeLinkedTokenJSON(response, request, &linkedTokenCreateRequest{}) {
		t.Fatal("oversized token request was accepted")
	}
	assertCanonicalAPIError(t, response, http.StatusRequestEntityTooLarge, "CONTENT_TOO_LARGE", "Request body exceeds the maximum allowed size")
}

func TestAPIErrorMessagesUseRequestedLanguageInJSONAndText(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/search?lang=fr", nil)
	response := httptest.NewRecorder()
	apiError(response, request, http.StatusBadRequest, "error.invalid_request")
	assertCanonicalAPIError(t, response, http.StatusBadRequest, "BAD_REQUEST", "La requête est invalide.")

	request = httptest.NewRequest(http.MethodGet, "/api/v1/server/search?lang=fr", nil)
	request.Header.Set("Accept", "text/plain")
	response = httptest.NewRecorder()
	apiError(response, request, http.StatusBadRequest, "error.invalid_request")
	if response.Code != http.StatusBadRequest || response.Header().Get("Content-Type") != "text/plain; charset=utf-8" {
		t.Fatalf("localized text error = %d %q %q", response.Code, response.Header().Get("Content-Type"), response.Body.String())
	}
	if got := response.Body.String(); got != "ERROR: BAD_REQUEST: La requête est invalide.\n" {
		t.Fatalf("localized text error body = %q", got)
	}
}

func TestLocalizedHTTPErrorUsesCanonicalEnvelopeForJSONRoutes(t *testing.T) {
	for _, target := range []string{
		"/api/v1/dictionaries?lang=fr",
		"/server/help?lang=fr",
	} {
		request := httptest.NewRequest(http.MethodGet, target, nil)
		if strings.HasPrefix(target, "/server/") {
			request.Header.Set("Accept", "application/json")
		}
		response := httptest.NewRecorder()
		localizedHTTPError(response, request, "error.invalid_request", http.StatusBadRequest)
		assertCanonicalAPIError(t, response, http.StatusBadRequest, "BAD_REQUEST", "La requête est invalide.")
	}
}

func TestAPIErrorUnknownMessageFallsBackToLocalizedUnavailable(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/search?lang=fr", nil)
	response := httptest.NewRecorder()
	apiError(response, request, http.StatusBadRequest, "error.not_in_catalog")
	assertCanonicalAPIError(t, response, http.StatusBadRequest, "BAD_REQUEST", "Le service est temporairement indisponible.")
}

func TestMCPUnparsedHTTPErrorsUseLocalizedCanonicalEnvelope(t *testing.T) {
	server := &Server{}

	methodRequest := httptest.NewRequest(http.MethodGet, "/api/v1/server/mcp?lang=fr", nil)
	methodResponse := httptest.NewRecorder()
	server.mcpHandler(methodResponse, methodRequest)
	assertCanonicalAPIError(t, methodResponse, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Méthode non autorisée")

	server.SetCORSSettings(CORSSettings{Policy: "*", PublicDomains: []string{"dict.example.test"}, ListenPort: 8080})
	originRequest := httptest.NewRequest(http.MethodPost, "/api/v1/server/mcp?lang=fr", nil)
	originRequest.Header.Set("Origin", "https://attacker.other.test")
	originResponse := httptest.NewRecorder()
	server.mcpHandler(originResponse, originRequest)
	assertCanonicalAPIError(t, originResponse, http.StatusForbidden, "FORBIDDEN", "Accès refusé.")

	unauthorizedRequest := httptest.NewRequest(http.MethodPost, "/api/v1/server/mcp?lang=fr", nil)
	unauthorizedResponse := httptest.NewRecorder()
	server.mcpHandler(unauthorizedResponse, unauthorizedRequest)
	assertCanonicalAPIError(t, unauthorizedResponse, http.StatusUnauthorized, "UNAUTHORIZED", "Une authentification est requise.")

	server.SetOperatorToken("adm_0123456789abcdefghijklmnopqrstuv", true)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/mcp?lang=fr", strings.NewReader("{"))
	request.Header.Set("Authorization", "Bearer adm_0123456789abcdefghijklmnopqrstuv")
	response := httptest.NewRecorder()
	server.mcpHandler(response, request)
	assertCanonicalAPIError(t, response, http.StatusBadRequest, "BAD_REQUEST", "La requête est invalide.")
}

func TestOpenAPIAddsCanonicalSchemasToUndocumentedErrorBodies(t *testing.T) {
	graphResponse := map[string]interface{}{"schema": map[string]interface{}{"$ref": "#/components/schemas/GraphQLResponse"}}
	document := map[string]interface{}{
		"paths": map[string]interface{}{
			"/tokens/{token_id}": map[string]interface{}{
				"patch": map[string]interface{}{
					"operationId": "updateLinkedOwnerToken",
					"responses": map[string]interface{}{
						"401": map[string]interface{}{"description": "Authentication required"},
						"409": map[string]interface{}{"description": "Token name already exists"},
					},
				},
			},
			"/reports/{name}": map[string]interface{}{
				"post": map[string]interface{}{
					"operationId": "postBrowserReport",
					"responses":   map[string]interface{}{"429": map[string]interface{}{"description": "Rate limited"}},
				},
			},
			"/graphql": map[string]interface{}{
				"post": map[string]interface{}{
					"operationId": "postVersionedGraphQL",
					"responses": map[string]interface{}{"400": map[string]interface{}{
						"description": "Malformed GraphQL request",
						"content":     map[string]interface{}{"application/graphql-response+json": graphResponse},
					}},
				},
			},
		},
	}

	ensureCanonicalOpenAPIErrorResponses(document)
	paths := document["paths"].(map[string]interface{})
	responses := paths["/tokens/{token_id}"].(map[string]interface{})["patch"].(map[string]interface{})["responses"].(map[string]interface{})
	for _, code := range []string{"401", "409"} {
		response := responses[code].(map[string]interface{})
		content := response["content"].(map[string]interface{})
		mediaType := content["application/json"].(map[string]interface{})
		schema := mediaType["schema"].(map[string]interface{})
		if schema["$ref"] != "#/components/schemas/Error" {
			t.Errorf("token operation %s error schema = %#v", code, schema)
		}
	}
	reportResponse := paths["/reports/{name}"].(map[string]interface{})["post"].(map[string]interface{})["responses"].(map[string]interface{})["429"].(map[string]interface{})
	if _, ok := reportResponse["content"]; ok {
		t.Fatalf("browser report 429 acquired a body: %#v", reportResponse["content"])
	}
	graphqlContent := paths["/graphql"].(map[string]interface{})["post"].(map[string]interface{})["responses"].(map[string]interface{})["400"].(map[string]interface{})["content"].(map[string]interface{})
	graphqlMediaType, ok := graphqlContent["application/graphql-response+json"].(map[string]interface{})
	if !ok || graphqlMediaType["schema"].(map[string]interface{})["$ref"] != "#/components/schemas/GraphQLResponse" {
		t.Fatalf("GraphQL protocol error content changed: %#v", graphqlContent)
	}
}

func assertCanonicalAPIError(t *testing.T, response *httptest.ResponseRecorder, status int, code, message string) {
	t.Helper()
	if response.Code != status {
		t.Fatalf("status = %d, want %d: %s", response.Code, status, response.Body.String())
	}
	var envelope struct {
		OK      bool   `json:"ok"`
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode API error: %v; body=%s", err, response.Body.String())
	}
	if envelope.OK || envelope.Error != code || envelope.Message != message {
		t.Fatalf("API error = %#v, want ok=false error=%q message=%q", envelope, code, message)
	}
}
