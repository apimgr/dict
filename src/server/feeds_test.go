package server

import (
	"encoding/xml"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestEmptySyndicationFeedsAreValidAndUseAbsoluteURLs(t *testing.T) {
	app := testHandler(t)
	app.PublicDomains = []string{"dict.example.test"}
	app.SetCORSSettings(CORSSettings{PublicDomains: app.PublicDomains, ListenPort: 8080})
	app.SetPageSettings(PageSettings{SEOFeedTitle: "Reference & Lexicon"})
	handler := app.Handler()

	for _, test := range []struct {
		path, contentType, emptyMarker, wantURL string
	}{
		{"/feed.xml", "application/atom+xml", "<entry>", "http://dict.example.test:8080/feed.xml"},
		{"/rss.xml", "application/rss+xml", "<item>", "http://dict.example.test:8080/rss.xml"},
	} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, test.path, nil))
		if response.Code != http.StatusOK {
			t.Fatalf("GET %s = %d: %s", test.path, response.Code, response.Body.String())
		}
		if got := response.Header().Get("Content-Type"); !strings.Contains(got, test.contentType) {
			t.Errorf("GET %s content type = %q", test.path, got)
		}
		if !strings.Contains(response.Body.String(), test.wantURL) || !strings.Contains(response.Body.String(), "Reference &amp; Lexicon") || strings.Contains(response.Body.String(), test.emptyMarker) {
			t.Errorf("GET %s did not return a valid empty feed with absolute URLs: %s", test.path, response.Body.String())
		}
		var document struct {
			XMLName xml.Name
		}
		if err := xml.Unmarshal(response.Body.Bytes(), &document); err != nil {
			t.Errorf("GET %s returned invalid XML: %v", test.path, err)
		}
		if response.Header().Get("ETag") == "" || response.Header().Get("Last-Modified") == "" || response.Header().Get("Cache-Control") != "public, max-age=300" {
			t.Errorf("GET %s is missing public conditional-cache headers", test.path)
		}

		headRequest := httptest.NewRequest(http.MethodHead, test.path, nil)
		headResponse := httptest.NewRecorder()
		handler.ServeHTTP(headResponse, headRequest)
		if headResponse.Code != http.StatusOK || headResponse.Body.Len() != 0 || headResponse.Header().Get("Content-Length") != response.Header().Get("Content-Length") {
			t.Errorf("HEAD %s response = status %d, body %d bytes, content length %q", test.path, headResponse.Code, headResponse.Body.Len(), headResponse.Header().Get("Content-Length"))
		}

		conditionalRequest := httptest.NewRequest(http.MethodGet, test.path, nil)
		conditionalRequest.Header.Set("If-None-Match", response.Header().Get("ETag"))
		conditionalResponse := httptest.NewRecorder()
		handler.ServeHTTP(conditionalResponse, conditionalRequest)
		if conditionalResponse.Code != http.StatusNotModified || conditionalResponse.Body.Len() != 0 {
			t.Errorf("If-None-Match GET %s response = status %d, body %d bytes", test.path, conditionalResponse.Code, conditionalResponse.Body.Len())
		}

		modifiedRequest := httptest.NewRequest(http.MethodGet, test.path, nil)
		modifiedRequest.Header.Set("If-Modified-Since", response.Header().Get("Last-Modified"))
		modifiedResponse := httptest.NewRecorder()
		handler.ServeHTTP(modifiedResponse, modifiedRequest)
		if modifiedResponse.Code != http.StatusNotModified || modifiedResponse.Body.Len() != 0 {
			t.Errorf("If-Modified-Since GET %s response = status %d, body %d bytes", test.path, modifiedResponse.Code, modifiedResponse.Body.Len())
		}
	}
}

func TestSitemapDoesNotListSyndicationFeeds(t *testing.T) {
	app := testHandler(t)
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/sitemap.xml", nil))
	if strings.Contains(response.Body.String(), "/feed.xml") || strings.Contains(response.Body.String(), "/rss.xml") {
		t.Fatalf("sitemap advertised a feed route: %s", response.Body.String())
	}
}

func TestFeedSettingsUseDocumentedDefaults(t *testing.T) {
	app := testHandler(t)
	app.SetPageSettings(PageSettings{SEOFeedMaxItems: 201})
	settings := app.currentPageSettings()
	if settings.SEOFeedMaxItems != 50 {
		t.Fatalf("invalid feed item limit defaulted to %d, want 50", settings.SEOFeedMaxItems)
	}
	app.SetPageSettings(PageSettings{SEOFeedMaxItems: 200})
	if settings = app.currentPageSettings(); settings.SEOFeedMaxItems != 200 {
		t.Fatalf("valid maximum feed item limit = %d, want 200", settings.SEOFeedMaxItems)
	}
}
