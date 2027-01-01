package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestReadGraphRequestRequiresVariablesObject(t *testing.T) {
	tests := []struct {
		name      string
		method    string
		target    string
		body      string
		valid     bool
		wantValue string
	}{
		{name: "GET omitted", method: http.MethodGet, target: "/api/v1/server/graphql?query=%7Bhealth%7Bstatus%7D%7D", valid: true},
		{name: "GET object", method: http.MethodGet, target: "/api/v1/server/graphql?query=%7Bhealth%7Bstatus%7D%7D&variables=%7B%22lang%22%3A%22en%22%7D", valid: true, wantValue: "en"},
		{name: "GET null", method: http.MethodGet, target: "/api/v1/server/graphql?query=%7Bhealth%7Bstatus%7D%7D&variables=null"},
		{name: "GET array", method: http.MethodGet, target: "/api/v1/server/graphql?query=%7Bhealth%7Bstatus%7D%7D&variables=%5B%5D"},
		{name: "GET empty", method: http.MethodGet, target: "/api/v1/server/graphql?query=%7Bhealth%7Bstatus%7D%7D&variables="},
		{name: "POST omitted", method: http.MethodPost, target: "/api/v1/server/graphql", body: `{"query":"{ health { status } }"}`, valid: true},
		{name: "POST object", method: http.MethodPost, target: "/api/v1/server/graphql", body: `{"query":"{ health { status } }","variables":{"lang":"en"}}`, valid: true, wantValue: "en"},
		{name: "POST null", method: http.MethodPost, target: "/api/v1/server/graphql", body: `{"query":"{ health { status } }","variables":null}`},
		{name: "POST array", method: http.MethodPost, target: "/api/v1/server/graphql", body: `{"query":"{ health { status } }","variables":[]}`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(test.method, test.target, strings.NewReader(test.body))
			if test.method == http.MethodPost {
				request.Header.Set("Content-Type", "application/json")
			}
			parsed, err := readGraphRequest(httptest.NewRecorder(), request)
			if !test.valid {
				if err == nil || err.Error() != "variables must be a JSON object" {
					t.Fatalf("readGraphRequest error = %v, want JSON-object validation error", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("readGraphRequest returned an error: %v", err)
			}
			if test.wantValue != "" && parsed.Variables["lang"] != test.wantValue {
				t.Fatalf("variables = %#v, want lang=%q", parsed.Variables, test.wantValue)
			}
		})
	}
}

func TestGraphQLInvalidVariablesUseGraphQLTransportError(t *testing.T) {
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/graphql", strings.NewReader(`{"query":"{ health { status } }","variables":null}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	(&Server{}).graphqlHandler(response, request)
	if response.Code != http.StatusBadRequest || response.Header().Get("Content-Type") != "application/graphql-response+json; charset=utf-8" {
		t.Fatalf("invalid variables response = %d %#v %s", response.Code, response.Header(), response.Body.String())
	}
	if !strings.Contains(response.Body.String(), `"code":"BAD_REQUEST","status":400`) {
		t.Fatalf("invalid variables error extensions = %s", response.Body.String())
	}
}
