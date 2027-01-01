package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRobotsUsesConfiguredRulesAndAbsoluteSitemapURL(t *testing.T) {
	app := testHandler(t)
	app.PublicDomains = []string{"dict.example.test"}
	app.SetCORSSettings(CORSSettings{PublicDomains: app.PublicDomains, ListenPort: 8080})
	app.SetRobotsSettings(RobotsSettings{Allow: []string{"/", "/api"}, Deny: []string{"/server/admin"}})
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/robots.txt", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("GET /robots.txt = %d: %s", response.Code, response.Body.String())
	}
	if got := response.Header().Get("Content-Type"); !strings.Contains(got, "text/plain") {
		t.Fatalf("robots content type = %q", got)
	}
	for _, want := range []string{"User-agent: *\n", "Allow: /\n", "Allow: /api\n", "Disallow: /server/admin\n", "Sitemap: http://dict.example.test:8080/sitemap.xml\n"} {
		if !strings.Contains(response.Body.String(), want) {
			t.Errorf("robots.txt omitted %q: %s", want, response.Body.String())
		}
	}
}

func TestRobotsRulesArePathBoundedAndDenyWins(t *testing.T) {
	settings := RobotsSettings{Allow: []string{"/", "/public"}, Deny: []string{"/private"}}
	for path, want := range map[string]bool{
		"/": true, "/public/page": true, "/publicity": true,
		"/private": false, "/private/page": false, "/privateer": true,
	} {
		if got := robotsPathAllowed(path, settings); got != want {
			t.Errorf("robotsPathAllowed(%q) = %v, want %v", path, got, want)
		}
	}
}
