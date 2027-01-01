package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestGeoIPPolicyBlocksUsesIndependentCountryUnknownAndTorModes(t *testing.T) {
	tests := []struct {
		name    string
		policy  GeoIPPolicySettings
		country string
		tor     bool
		want    bool
	}{
		{name: "default known country allowed", country: "CN"},
		{name: "deny list blocks", policy: GeoIPPolicySettings{DenyCountries: []string{"CN"}}, country: "CN", want: true},
		{name: "allow list blocks absent country", policy: GeoIPPolicySettings{AllowCountries: []string{"US", "CA"}}, country: "CN", want: true},
		{name: "allow list wins over deny", policy: GeoIPPolicySettings{AllowCountries: []string{"CN"}, DenyCountries: []string{"CN"}}, country: "CN"},
		{name: "unknown allowed independently", policy: GeoIPPolicySettings{AllowCountries: []string{"US"}}, country: ""},
		{name: "unknown can be denied", policy: GeoIPPolicySettings{UnknownBehavior: "block"}, country: "", want: true},
		{name: "tor allowed independently", policy: GeoIPPolicySettings{AllowCountries: []string{"US"}}, country: "CN", tor: true},
		{name: "tor can be denied", policy: GeoIPPolicySettings{TorBehavior: "block"}, tor: true, want: true},
	}
	for _, test := range tests {
		if got := geoIPPolicyBlocks(test.policy, test.country, test.tor); got != test.want {
			t.Errorf("%s: geoIPPolicyBlocks() = %t, want %t", test.name, got, test.want)
		}
	}
}

func TestTorRequestUsesOnlyActiveExactHost(t *testing.T) {
	app := &Server{}
	app.SetTorHealth(true, true, "healthy", "examplehiddenservice.onion", true)
	for _, test := range []struct {
		host string
		want bool
	}{
		{"examplehiddenservice.onion", true},
		{"examplehiddenservice.onion:80", true},
		{"otherhiddenservice.onion", false},
		{"examplehiddenservice.onion.example.net", false},
	} {
		request := httptest.NewRequest("GET", "http://"+test.host+"/", nil)
		request.Header.Set("X-Forwarded-Host", "examplehiddenservice.onion")
		if got := app.isTorRequest(request); got != test.want {
			t.Errorf("host %q: isTorRequest() = %t, want %t", test.host, got, test.want)
		}
	}
	app.SetTorHealth(true, false, "unavailable", "examplehiddenservice.onion", true)
	request := httptest.NewRequest("GET", "http://examplehiddenservice.onion/", nil)
	if app.isTorRequest(request) {
		t.Fatal("inactive Tor hostname was classified as a Tor request")
	}
}

func TestHandlerAppliesGeoIPPolicyToTorRequests(t *testing.T) {
	app := &Server{}
	app.SetTorHealth(true, true, "healthy", "examplehiddenservice.onion", true)
	app.SetGeoIPPolicy(GeoIPPolicySettings{TorBehavior: "block"})

	request := httptest.NewRequest(http.MethodGet, "http://examplehiddenservice.onion/api/v1/server/healthz", nil)
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)

	if response.Code != http.StatusForbidden {
		t.Fatalf("Tor request status = %d, want %d", response.Code, http.StatusForbidden)
	}
}
