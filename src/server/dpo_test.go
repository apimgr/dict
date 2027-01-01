package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestDPOAPIFallsBackToGeneralContactAndUsesRequestOrigin(t *testing.T) {
	app := testHandler(t)
	app.SetPageSettings(PageSettings{ContactDPOName: "Privacy Office", ContactEmail: "privacy@example.test"})
	app.PublicDomains = []string{"dict.example.test"}
	app.SetCORSSettings(CORSSettings{PublicDomains: app.PublicDomains, ListenPort: 8080})
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/server/dpo", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/server/dpo = %d: %s", response.Code, response.Body.String())
	}
	var envelope struct {
		OK   bool        `json:"ok"`
		Data dpoResponse `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	if !envelope.OK || envelope.Data.Name != "Privacy Office" || envelope.Data.Email != "privacy@example.test" {
		t.Fatalf("DPO response = %#v", envelope)
	}
	if envelope.Data.PrivacyURL == nil || *envelope.Data.PrivacyURL != "http://dict.example.test:8080/server/privacy" {
		t.Fatalf("privacy_url = %#v", envelope.Data.PrivacyURL)
	}
}

func TestDPOPageLinksToSecurityWhenNoContactEmailResolves(t *testing.T) {
	app := testHandler(t)
	app.SetPageSettings(PageSettings{ContactDPOName: "Privacy Office"})
	app.SetCORSSettings(CORSSettings{PublicDomains: []string{"dict.example.test"}, ListenPort: 8080})
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/server/dpo", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("GET /server/dpo = %d: %s", response.Code, response.Body.String())
	}
	for _, want := range []string{"Privacy Office", `href="/server/privacy"`, `href="/server/security"`} {
		if !strings.Contains(response.Body.String(), want) {
			t.Errorf("DPO page omitted %q", want)
		}
	}
	if strings.Contains(response.Body.String(), "/server/contact") {
		t.Fatal("DPO page linked to the contact form")
	}
}

func TestDPOGraphQLFieldReturnsContractData(t *testing.T) {
	app := testHandler(t)
	app.SetPageSettings(PageSettings{ContactDPOEmail: "dpo@example.test"})
	app.SetCORSSettings(CORSSettings{PublicDomains: []string{"dict.example.test"}, ListenPort: 8080})
	query := url.QueryEscape("{ dpo { name email privacyUrl } }")
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/graphql?query="+query, nil))
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"email":"dpo@example.test"`) || !strings.Contains(response.Body.String(), `"privacyUrl":"http://dict.example.test:8080/server/privacy"`) {
		t.Fatalf("GraphQL DPO response = %d: %s", response.Code, response.Body.String())
	}
}
