package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCheckAutodiscoverRequiresProjectIdentity(t *testing.T) {
	for _, response := range []string{
		`{"ok":true,"data":{"name":"dict"}}`,
		`{"ok":true,"data":{"name":"other"}}`,
		`{"ok":false,"data":{"name":"dict"}}`,
	} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if got := r.Header.Get("Accept-Language"); got != "fr" {
				t.Errorf("Accept-Language = %q; want fr", got)
			}
			if r.URL.Path != "/api/autodiscover" {
				t.Errorf("autodiscover path = %q", r.URL.Path)
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprint(w, response)
		}))
		parsed, err := url.Parse(server.URL)
		if err != nil {
			server.Close()
			t.Fatal(err)
		}
		err = checkAutodiscover(parsed, time.Second, "fr")
		server.Close()
		if response == `{"ok":true,"data":{"name":"dict"}}` && err != nil {
			t.Fatalf("valid discovery document rejected: %v", err)
		}
		if response != `{"ok":true,"data":{"name":"dict"}}` && err == nil {
			t.Fatalf("invalid discovery document accepted: %s", response)
		}
	}
}

func TestCheckAutodiscoverUsesResponseCache(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("Cache-Control", "max-age=60")
		_, _ = fmt.Fprint(w, `{"ok":true,"data":{"name":"dict"}}`)
	}))
	defer server.Close()
	parsed, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	cache := responseCacheConfig{enabled: true, directory: filepath.Join(t.TempDir(), "http"), ttl: time.Minute, maxBytes: 1024}
	for range 2 {
		if err := checkAutodiscoverWithCache(parsed, time.Second, cache, "en"); err != nil {
			t.Fatal(err)
		}
	}
	if calls != 1 {
		t.Fatalf("discovery requests = %d; want 1", calls)
	}
}

func TestResolveServerSkipsInvalidConfiguredServerAndUsesOfficialSite(t *testing.T) {
	t.Setenv("DICT_SERVER_URL", "")
	t.Setenv("DOMAIN", "")
	t.Setenv("PORT", "")
	var calls int
	valid := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		_, _ = fmt.Fprint(w, `{"ok":true,"data":{"name":"dict"}}`)
	}))
	defer valid.Close()
	invalid := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, `{"ok":true,"data":{"name":"other"}}`)
	}))
	defer invalid.Close()

	resolved, err := resolveServer("", false, invalid.URL, valid.URL, "en")
	if err != nil {
		t.Fatal(err)
	}
	if resolved.url == nil || resolved.source != "OfficialSite" || resolved.url.String() != valid.URL || len(resolved.attempts) != 2 || calls != 1 {
		t.Fatalf("resolved server = %+v; calls to OfficialSite = %d", resolved, calls)
	}

	if _, err := resolveServer(invalid.URL, true, "", valid.URL, "en"); err == nil {
		t.Fatal("invalid explicit server was accepted or skipped")
	}
	if _, err := resolveServer("", true, "", valid.URL, "en"); err == nil {
		t.Fatal("empty explicit server was accepted or skipped")
	}
}

func TestAutodiscoveryHTTPFailureUsesSelectedLocaleAndPreservesStatus(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer server.Close()
	parsed, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	err = checkAutodiscover(parsed, time.Second, "fr")
	if err == nil || !strings.Contains(err.Error(), "découverte du serveur a renvoyé le statut HTTP 503") {
		t.Fatalf("checkAutodiscover error = %v; want localized HTTP status", err)
	}
}

func TestDomainServerURLSupportsHostAndFullURL(t *testing.T) {
	for _, check := range []struct{ domain, port, want string }{
		{"example.test", "80", "http://example.test:80"},
		{"example.test", "8443", "https://example.test:8443"},
		{"example.test", "8080,8443", "https://example.test:8443"},
		{"https://example.test/base", "80", "https://example.test/base"},
		{"", "8080", ""},
	} {
		if got := domainServerURL(check.domain, check.port); got != check.want {
			t.Errorf("domainServerURL(%q, %q) = %q; want %q", check.domain, check.port, got, check.want)
		}
	}
}
