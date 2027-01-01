package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDictionarySourceReadMatchesRESTAndGraphQL(t *testing.T) {
	handler := testHandler(t).Handler()
	sourceKey := "freedict-eng-fra-0.1.6"

	request := httptest.NewRequest(http.MethodGet, "/api/v1/sources?source="+sourceKey, nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "\"key\":\""+sourceKey+"\"") {
		t.Fatalf("REST source response = %d %s", response.Code, response.Body.String())
	}

	body := "{\"query\":\"{ dictionarySource(source: \\\"freedict-eng-fra-0.1.6\\\") { key name license } }\"}"
	request = httptest.NewRequest(http.MethodPost, "/api/v1/server/graphql", strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "\"key\":\""+sourceKey+"\"") {
		t.Fatalf("GraphQL source response = %d %s", response.Code, response.Body.String())
	}
}
