package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestFrontendContentNegotiationRendersHTMLAsText(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte("<main><h1>About</h1><p>Plain page content.</p><form><button>Submit</button></form></main>"))
	})
	request := httptest.NewRequest(http.MethodGet, "/server/about", nil)
	request.Header.Set("User-Agent", "curl/8.0")
	request.Header.Set("Accept", "*/*")
	response := httptest.NewRecorder()
	frontendContentNegotiation(next).ServeHTTP(response, request)

	if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "text/plain; charset=utf-8" {
		t.Fatalf("response = %d %q", response.Code, response.Header().Get("Content-Type"))
	}
	if !strings.Contains(response.Body.String(), "ABOUT") || !strings.Contains(response.Body.String(), "Plain page content.") {
		t.Fatalf("plain response omitted page text: %q", response.Body.String())
	}
	if strings.Contains(response.Body.String(), "Submit") || strings.Contains(response.Body.String(), "<main>") {
		t.Fatalf("plain response retained HTML or form content: %q", response.Body.String())
	}
}

func TestFrontendContentNegotiationMapsJSONPagesToAPITwins(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/server/about" {
			t.Errorf("mapped path = %q", r.URL.Path)
		}
		if r.URL.Query().Get("lang") != "fr" {
			t.Errorf("mapped query = %q", r.URL.RawQuery)
		}
		if r.Header.Get("Accept") != "application/json" {
			t.Errorf("mapped Accept = %q", r.Header.Get("Accept"))
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_, _ = w.Write([]byte("{\"ok\":true,\"data\":{\"page\":\"about\"}}\n"))
	})
	request := httptest.NewRequest(http.MethodGet, "/server/about?lang=fr", nil)
	request.Header.Set("Accept", "application/json")
	response := httptest.NewRecorder()
	frontendContentNegotiation(next).ServeHTTP(response, request)

	if response.Code != http.StatusOK || !strings.Contains(response.Header().Get("Content-Type"), "application/json") || !strings.Contains(response.Body.String(), "\"page\":\"about\"") {
		t.Fatalf("response = %d %q %q", response.Code, response.Header().Get("Content-Type"), response.Body.String())
	}
}

func TestFrontendResponseFormatUsesClientClassAfterExplicitAccept(t *testing.T) {
	for _, test := range []struct {
		name, accept, userAgent, want string
	}{
		{"browser default", "*/*", "Mozilla/5.0", "html"},
		{"curl default", "*/*", "curl/8.0", "text"},
		{"client default", "*/*", "dict-cli/1.0", "json"},
		{"text browser", "text/html", "lynx/2.9", "html"},
		{"explicit JSON", "application/json", "curl/8.0", "json"},
		{"explicit text", "text/plain", "Mozilla/5.0", "text"},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "/", nil)
			request.Header.Set("Accept", test.accept)
			request.Header.Set("User-Agent", test.userAgent)
			if got := frontendResponseFormat(request); got != test.want {
				t.Fatalf("format = %q, want %q", got, test.want)
			}
		})
	}
}
