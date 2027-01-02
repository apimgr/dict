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

func TestPrivacyPageRESTGraphQLAndConditionalControls(t *testing.T) {
	server := testHandler(t)
	settings := server.Pages
	settings.StoredOnServer = true
	settings.Retention = "30 days"
	settings.Sharing = []PrivacySharing{{Condition: "analytics", When: "with consent", Data: "page views"}}
	settings.ThirdParty = []PrivacyThirdPartyService{
		{Name: "Safe Service", Purpose: "Analytics", DataSent: "Page views", PolicyURL: "https://provider.example/privacy"},
		{Name: "Unsafe Service", Purpose: "Invalid URL check", DataSent: "Nothing", PolicyURL: "javascript:alert(1)"},
	}
	settings.ContactDPOEmail = "privacy@example.test"
	server.SetPageSettings(settings)
	handler := server.Handler()

	rest := httptest.NewRecorder()
	handler.ServeHTTP(rest, httptest.NewRequest(http.MethodGet, "/api/v1/server/privacy", nil))
	if rest.Code != http.StatusOK {
		t.Fatalf("privacy API status = %d: %s", rest.Code, rest.Body.String())
	}
	var result pageContentResponse
	if err := json.Unmarshal(rest.Body.Bytes(), &result); err != nil {
		t.Fatalf("decode privacy API response: %v", err)
	}
	page := result.Data
	if page.Summary == nil || page.Cookies == nil || page.Data == nil || page.Tracking == nil || page.Retention == nil || page.ThirdParty == nil || page.CCPA == nil || page.Content == nil {
		t.Fatalf("privacy API omitted structured fields: %s", rest.Body.String())
	}
	if page.Summary.DataSold || page.CCPA.Applicable || page.Retention.Period != "30 days" || len(page.Data.Sharing) != 1 || len(page.ThirdParty.Services) != 2 {
		t.Fatalf("privacy API values do not match configured policy: %#v", page)
	}
	if page.ThirdParty.Services[1].PolicyURL != "" {
		t.Fatalf("unsafe policy URL was exposed in privacy API: %q", page.ThirdParty.Services[1].PolicyURL)
	}
	wantSections := []string{"Summary", "Cookie Policy", "Data We Collect", "How We Use Your Data", "Data security", "Data storage and sharing", "Data Retention", "Third-party services", "Your rights and choices", "California Privacy Rights (CCPA)", "Manage cookie preferences", "Privacy contact"}
	sectionTitles := make(map[string]bool, len(page.Sections))
	for _, section := range page.Sections {
		sectionTitles[section.Title] = true
	}
	for _, title := range wantSections {
		if !sectionTitles[title] {
			t.Errorf("privacy API omitted section %q; titles=%v", title, sectionTitles)
		}
	}

	html := httptest.NewRecorder()
	handler.ServeHTTP(html, httptest.NewRequest(http.MethodGet, "/server/privacy", nil))
	if html.Code != http.StatusOK || strings.Contains(html.Body.String(), `id="ccpa-opt-out"`) || !strings.Contains(html.Body.String(), `mailto:privacy@example.test`) || !strings.Contains(html.Body.String(), "configured this instance not to sell") {
		t.Fatalf("not-sold privacy page has incorrect controls/contact: status=%d body=%s", html.Code, html.Body.String())
	}
	if strings.Contains(html.Body.String(), `href="javascript:alert(1)"`) || !strings.Contains(html.Body.String(), `href="https://provider.example/privacy"`) {
		t.Fatalf("privacy page did not omit unsafe policy URL or retain HTTPS link: %s", html.Body.String())
	}

	settings.DataSold = true
	server.SetPageSettings(settings)
	soldREST := httptest.NewRecorder()
	handler.ServeHTTP(soldREST, httptest.NewRequest(http.MethodGet, "/api/v1/server/privacy", nil))
	if soldREST.Code != http.StatusOK {
		t.Fatalf("sold privacy API status = %d: %s", soldREST.Code, soldREST.Body.String())
	}
	if err := json.Unmarshal(soldREST.Body.Bytes(), &result); err != nil || result.Data.CCPA == nil || !result.Data.CCPA.Applicable {
		t.Fatalf("sold privacy API did not mark CCPA applicable: err=%v body=%s", err, soldREST.Body.String())
	}
	soldHTML := httptest.NewRecorder()
	handler.ServeHTTP(soldHTML, httptest.NewRequest(http.MethodGet, "/server/privacy", nil))
	if soldHTML.Code != http.StatusOK || !strings.Contains(soldHTML.Body.String(), `id="ccpa-opt-out"`) || !strings.Contains(soldHTML.Body.String(), `name="csrf_token"`) {
		t.Fatalf("sold privacy page omitted CSRF-protected CCPA control: status=%d body=%s", soldHTML.Code, soldHTML.Body.String())
	}

	graphql := httptest.NewRecorder()
	query := `{"query":"{ privacyPage { summary { dataSold } ccpa { applicable userOptedOut } thirdParty { services { policyUrl } } sections { title items } } }"}`
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/graphql", strings.NewReader(query))
	request.Header.Set("Content-Type", "application/json")
	handler.ServeHTTP(graphql, request)
	if graphql.Code != http.StatusOK || !strings.Contains(graphql.Body.String(), `"dataSold":true`) || !strings.Contains(graphql.Body.String(), `"applicable":true`) || !strings.Contains(graphql.Body.String(), "Third-party services") || strings.Contains(graphql.Body.String(), "javascript:alert(1)") {
		t.Fatalf("GraphQL privacy projection differs from REST data: status=%d body=%s", graphql.Code, graphql.Body.String())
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
