package server

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

func TestSitemapListsOnlyPublicFrontendPagesWithAbsoluteURLs(t *testing.T) {
	app := testHandler(t)
	app.PublicDomains = []string{"dict.example.test"}
	app.SetCORSSettings(CORSSettings{PublicDomains: app.PublicDomains, ListenPort: 8080})
	handler := app.Handler()
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/sitemap.xml", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("GET /sitemap.xml = %d: %s", response.Code, response.Body.String())
	}
	if got := response.Header().Get("Content-Type"); !strings.Contains(got, "application/xml") {
		t.Fatalf("sitemap content type = %q", got)
	}
	for _, want := range []string{
		`<loc>http://dict.example.test:8080/</loc>`,
		`<loc>http://dict.example.test:8080/server/help</loc>`,
		`<loc>http://dict.example.test:8080/server/docs/swagger</loc>`,
		`<loc>http://dict.example.test:8080/server/docs/graphql</loc>`,
	} {
		if !strings.Contains(response.Body.String(), want) {
			t.Errorf("sitemap omitted %q: %s", want, response.Body.String())
		}
	}
	if sources := app.Catalog.Sources(); len(sources) > 0 {
		want := `<loc>http://dict.example.test:8080/dictionaries/` + sources[0].Key + `/source</loc>`
		if !strings.Contains(response.Body.String(), want) {
			t.Errorf("sitemap omitted public source resource %q", want)
		}
		if !strings.Contains(response.Body.String(), `<priority>0.6</priority>`) {
			t.Error("sitemap omitted the project resource priority")
		}
	}
	for _, forbidden := range []string{"/api/", "/server/contact", "/server/healthz", "/server/preferences"} {
		if strings.Contains(response.Body.String(), forbidden) {
			t.Errorf("sitemap included forbidden route %q", forbidden)
		}
	}
}

func TestSitemapExcludesEnabledHealthAlias(t *testing.T) {
	app := testHandler(t)
	app.HealthzRootEnabled = true
	if _, ok := app.sitemapPaths()["/healthz"]; ok {
		t.Fatal("sitemap paths include the enabled health alias")
	}
}

func TestUnsplitSitemapChildReturnsNotFound(t *testing.T) {
	app := testHandler(t)
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/sitemap-1.xml", nil))
	if response.Code != http.StatusNotFound {
		t.Fatalf("GET /sitemap-1.xml = %d, want 404", response.Code)
	}
}

func TestSitemapPathRangeSplitsAtProtocolLimit(t *testing.T) {
	paths := make([]string, sitemapMaxURLs+1)
	for i := range paths {
		paths[i] = "/page-" + strconv.Itoa(i)
	}
	first, ok := sitemapPathRange(paths, 1)
	if !ok || len(first) != sitemapMaxURLs || first[0] != paths[0] || first[len(first)-1] != paths[sitemapMaxURLs-1] {
		t.Fatalf("first sitemap part has invalid bounds: ok=%v len=%d", ok, len(first))
	}
	second, ok := sitemapPathRange(paths, 2)
	if !ok || len(second) != 1 || second[0] != paths[sitemapMaxURLs] {
		t.Fatalf("second sitemap part has invalid bounds: ok=%v len=%d", ok, len(second))
	}
	for _, number := range []int{0, 3} {
		if part, ok := sitemapPathRange(paths, number); ok || part != nil {
			t.Errorf("sitemap part %d = (%d paths, %v), want (nil, false)", number, len(part), ok)
		}
	}
}

func TestSitemapFileCountUsesCeiling(t *testing.T) {
	for _, test := range []struct{ urls, files int }{{0, 0}, {1, 1}, {sitemapMaxURLs, 1}, {sitemapMaxURLs + 1, 2}, {2 * sitemapMaxURLs, 2}} {
		if got := sitemapFileCount(test.urls); got != test.files {
			t.Errorf("sitemapFileCount(%d) = %d, want %d", test.urls, got, test.files)
		}
	}
}

func TestSitemapHonorsRobotsAllowAndDenyRules(t *testing.T) {
	app := testHandler(t)
	app.SetRobotsSettings(RobotsSettings{Allow: []string{"/"}, Deny: []string{"/server/docs"}})
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/sitemap.xml", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("GET /sitemap.xml = %d", response.Code)
	}
	if strings.Contains(response.Body.String(), "/server/docs/") {
		t.Fatalf("sitemap contains a route denied by robots.txt: %s", response.Body.String())
	}
}

func TestSitemapIncludesPageImagesAndUsesConfiguredFileLimit(t *testing.T) {
	app := testHandler(t)
	app.PublicDomains = []string{"dict.example.test"}
	app.SetPageSettings(PageSettings{SitemapMaxURLs: 2, SitemapIncludeImages: true, SEOOpenGraphEnabled: true})
	handler := app.Handler()
	index := httptest.NewRecorder()
	handler.ServeHTTP(index, httptest.NewRequest(http.MethodGet, "/sitemap.xml", nil))
	if index.Code != http.StatusOK || !strings.Contains(index.Body.String(), "<sitemapindex") || !strings.Contains(index.Body.String(), "/sitemap-1.xml") {
		t.Fatalf("configured sitemap index = %d: %s", index.Code, index.Body.String())
	}
	part := httptest.NewRecorder()
	handler.ServeHTTP(part, httptest.NewRequest(http.MethodGet, "/sitemap-1.xml", nil))
	if part.Code != http.StatusOK {
		t.Fatalf("GET /sitemap-1.xml = %d: %s", part.Code, part.Body.String())
	}
	body := part.Body.String()
	for _, expected := range []string{
		`xmlns:image="http://www.google.com/schemas/sitemap-image/1.1"`,
		`<image:loc>http://dict.example.test/static/branding/og/1200x630</image:loc>`,
	} {
		if !strings.Contains(body, expected) {
			t.Errorf("image sitemap omitted %q: %s", expected, body)
		}
	}
	if got := strings.Count(body, `<url>`); got > 2 {
		t.Errorf("configured sitemap child has %d URL entries, want at most 2", got)
	}
}

func TestSitemapOmitsImageNamespaceByDefault(t *testing.T) {
	app := testHandler(t)
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/sitemap.xml", nil))
	if strings.Contains(response.Body.String(), "xmlns:image=") || strings.Contains(response.Body.String(), "<image:image>") {
		t.Fatalf("default sitemap unexpectedly includes image entries: %s", response.Body.String())
	}
}
