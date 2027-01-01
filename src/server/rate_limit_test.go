package server

import (
	"net/http"
	"net/url"
	"testing"
	"time"
)

func TestStrictRateLimitCoversOwnerTokenOperations(t *testing.T) {
	settings := RateLimitSettings{StrictRequests: 7, StrictWindow: 15 * time.Minute}
	strictRoutes := []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/server/preferences/token/create"},
		{http.MethodPost, "/server/preferences/token/restore"},
		{http.MethodPost, "/server/preferences/token/reveal"},
		{http.MethodPost, "/server/preferences/token/rotate"},
		{http.MethodPost, "/server/preferences/token/revoke"},
		{http.MethodPost, "/server/preferences/tokens/token-123/reveal"},
		{http.MethodPost, "/server/preferences/tokens/token-123/rotate"},
		{http.MethodPost, "/api/v1/server/preferences/tokens/primary"},
		{http.MethodDelete, "/api/v1/server/preferences/tokens/primary"},
		{http.MethodPost, "/api/v1/server/preferences/tokens/token-123/reveal"},
		{http.MethodPost, "/api/v1/server/preferences/tokens/token-123/rotate"},
		{http.MethodPost, "/api/v1/server/auth/check"},
	}
	for _, route := range strictRoutes {
		route := route
		t.Run(route.method+" "+route.path, func(t *testing.T) {
			request := &http.Request{Method: route.method, URL: mustRateLimitURL(route.path)}
			class, limit, window := classifyRateLimit(request, settings)
			if class != "strict" || limit != settings.StrictRequests || window != settings.StrictWindow {
				t.Fatalf("classification = %q, %d, %s; want strict, %d, %s", class, limit, window, settings.StrictRequests, settings.StrictWindow)
			}
		})
	}
}

func TestOrdinaryRoutesDoNotUseStrictRateLimit(t *testing.T) {
	settings := RateLimitSettings{
		ReadRequests: 120, ReadWindow: time.Minute,
		WriteRequests: 10, WriteWindow: time.Minute,
		StrictRequests: 7, StrictWindow: 15 * time.Minute,
	}
	for _, route := range []struct {
		method string
		path   string
		want   string
	}{
		{http.MethodGet, "/api/v1/dictionaries", "read"},
		{http.MethodPost, "/api/v1/server/preferences", "write"},
		{http.MethodDelete, "/api/v1/server/preferences/tokens/token-123", "write"},
	} {
		request := &http.Request{Method: route.method, URL: mustRateLimitURL(route.path)}
		class, _, _ := classifyRateLimit(request, settings)
		if class != route.want {
			t.Errorf("%s %s class = %q, want %q", route.method, route.path, class, route.want)
		}
	}
}

func mustRateLimitURL(path string) *url.URL {
	parsed, err := url.Parse(path)
	if err != nil {
		panic(err)
	}
	return parsed
}

func TestMCPTokenPrefixBudgetComparisonUsesConstantTimeRule(t *testing.T) {
	configured := "adm_0123456789abcdefghijklmnopqrstuv"
	for _, test := range []struct {
		name      string
		candidate string
		want      bool
	}{
		{name: "matching prefix", candidate: "adm_0123-invalid", want: true},
		{name: "different prefix", candidate: "adm_9999-invalid", want: false},
		{name: "short configured token", candidate: "adm_0123-invalid", want: false},
		{name: "short candidate", candidate: "adm_012", want: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			configuredValue := configured
			if test.name == "short configured token" {
				configuredValue = "short"
			}
			if got := matchesTokenPrefix(configuredValue, test.candidate); got != test.want {
				t.Fatalf("matchesTokenPrefix() = %t, want %t", got, test.want)
			}
		})
	}
}
