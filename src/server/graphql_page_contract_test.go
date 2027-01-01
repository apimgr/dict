package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestGraphQLPublicPageOptionalFieldsMatchRESTContract(t *testing.T) {
	server := testHandler(t)
	handler := server.Handler()

	rest := httptest.NewRecorder()
	handler.ServeHTTP(rest, httptest.NewRequest(http.MethodGet, "/api/v1/server/about", nil))
	if rest.Code != http.StatusOK || strings.Contains(rest.Body.String(), `"markdown"`) || strings.Contains(rest.Body.String(), `"html"`) || strings.Contains(rest.Body.String(), `"text"`) {
		t.Fatalf("REST optional page fields were not omitted: status=%d body=%s", rest.Code, rest.Body.String())
	}

	graphqlResponse := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/graphql", strings.NewReader(`{"query":"{ aboutPage { title markdown html text } }"}`))
	request.Header.Set("Content-Type", "application/json")
	handler.ServeHTTP(graphqlResponse, request)
	if graphqlResponse.Code != http.StatusOK {
		t.Fatalf("GraphQL optional page fields caused an execution error: status=%d body=%s", graphqlResponse.Code, graphqlResponse.Body.String())
	}
	var graphResult struct {
		Errors []json.RawMessage                 `json:"errors"`
		Data   map[string]map[string]interface{} `json:"data"`
	}
	if err := json.Unmarshal(graphqlResponse.Body.Bytes(), &graphResult); err != nil {
		t.Fatalf("decode GraphQL response: %v; body=%s", err, graphqlResponse.Body.String())
	}
	if len(graphResult.Errors) != 0 {
		t.Fatalf("GraphQL optional page fields caused an execution error: %s", graphqlResponse.Body.String())
	}
	for _, field := range []string{"markdown", "html", "text"} {
		if value, exists := graphResult.Data["aboutPage"][field]; !exists || value != nil {
			t.Errorf("GraphQL optional field %q = %#v (present=%t), want null: %s", field, value, exists, graphqlResponse.Body.String())
		}
	}
}

func TestHelpPageAPIExamplesUseCanonicalVersionedRoutes(t *testing.T) {
	server := testHandler(t)
	response := httptest.NewRecorder()
	server.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/"+apiVersion+"/server/help", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("help API status = %d: %s", response.Code, response.Body.String())
	}
	var result struct {
		Data struct {
			Sections []struct {
				Examples []struct {
					Request string `json:"request"`
				} `json:"examples"`
			} `json:"sections"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatalf("decode help API response: %v", err)
	}
	want := []string{
		"GET /api/" + apiVersion + "/dictionaries?language=en",
		"GET /api/" + apiVersion + "/definitions?term=hello",
		"GET /api/" + apiVersion + "/matches?term=hello&strategy=prefix",
		"GET /api/" + apiVersion + "/entries?database=eng-fra&headword=hello",
	}
	var got []string
	for _, section := range result.Data.Sections {
		for _, example := range section.Examples {
			if strings.HasPrefix(example.Request, "GET /api/") {
				got = append(got, example.Request)
			}
		}
	}
	if len(got) != len(want) {
		t.Fatalf("help API examples = %#v, want %#v", got, want)
	}
	for index := range want {
		if got[index] != want[index] {
			t.Errorf("help API example %d = %q, want canonical route %q", index, got[index], want[index])
		}
	}
}
