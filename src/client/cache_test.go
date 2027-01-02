package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseClientCacheDurationSupportsDocumentedBareMinutes(t *testing.T) {
	for _, test := range []struct {
		value string
		want  time.Duration
	}{
		{value: "5", want: 5 * time.Minute},
		{value: "0", want: 0},
		{value: "8s", want: 8 * time.Second},
	} {
		got, err := parseClientCacheDuration(test.value)
		if err != nil || got != test.want {
			t.Errorf("parseClientCacheDuration(%q) = %s, %v; want %s", test.value, got, err, test.want)
		}
	}
}

func TestParseClientCacheDurationRejectsFractionalValues(t *testing.T) {
	if _, err := parseClientCacheDuration("1.5"); err == nil {
		t.Fatal("parseClientCacheDuration accepted a fractional duration")
	}
}

func TestResponseCacheStoresAndRevalidatesEntries(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if requests == 1 {
			w.Header().Set("Cache-Control", "max-age=60")
			w.Header().Set("ETag", `"v1"`)
			_, _ = io.WriteString(w, "first")
			return
		}
		if r.Header.Get("If-None-Match") != `"v1"` {
			t.Errorf("conditional request omitted ETag: %q", r.Header.Get("If-None-Match"))
		}
		w.WriteHeader(http.StatusNotModified)
	}))
	defer server.Close()
	parsed, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	settings := responseCacheConfig{enabled: true, directory: filepath.Join(t.TempDir(), "http"), ttl: time.Minute, maxBytes: 1024}
	client := &http.Client{Timeout: time.Second}
	request := func() string {
		t.Helper()
		response, err := settings.do(client, cacheTestRequest(t, parsed.String(), ""), 0, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = response.Body.Close() }()
		body, err := io.ReadAll(response.Body)
		if err != nil {
			t.Fatal(err)
		}
		return string(body)
	}
	if got := request(); got != "first" {
		t.Fatalf("initial body = %q", got)
	}
	if got := request(); got != "first" || requests != 1 {
		t.Fatalf("fresh cache body = %q, requests = %d", got, requests)
	}
	entries, err := os.ReadDir(settings.directory)
	if err != nil || len(entries) != 1 {
		t.Fatalf("cache entries = %d, err = %v", len(entries), err)
	}
	entryInfo, err := entries[0].Info()
	if err != nil {
		t.Fatal(err)
	}
	if entryInfo.Mode().Perm() != 0600 {
		t.Fatalf("cache file mode = %v", entryInfo.Mode().Perm())
	}
	settings.ttl = time.Nanosecond
	path := filepath.Join(settings.directory, entries[0].Name())
	entry, err := settings.read(path)
	if err != nil {
		t.Fatal(err)
	}
	entry.FreshUntil = time.Now().Add(-time.Second).UnixNano()
	if err := settings.write(path, *entry); err != nil {
		t.Fatal(err)
	}
	if got := request(); got != "first" || requests != 2 {
		t.Fatalf("revalidated body = %q, requests = %d", got, requests)
	}
}

func TestResponseCachePartitionsTokensAndHonorsNoStore(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if strings.Contains(r.Header.Get("Authorization"), "no-store") {
			w.Header().Set("Cache-Control", "no-store")
		}
		_, _ = io.WriteString(w, r.Header.Get("Authorization"))
	}))
	defer server.Close()
	parsed, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	settings := responseCacheConfig{enabled: true, directory: filepath.Join(t.TempDir(), "http"), ttl: time.Minute, maxBytes: 1024}
	client := &http.Client{Timeout: time.Second}
	for _, token := range []string{"Bearer one", "Bearer two", "Bearer no-store"} {
		response, err := settings.do(client, cacheTestRequest(t, parsed.String(), token), 0, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_ = response.Body.Close()
	}
	if requests != 3 {
		t.Fatalf("distinct token requests = %d, want 3", requests)
	}
	entries, err := os.ReadDir(settings.directory)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("stored entries = %d, want two cached tokens and no no-store response", len(entries))
	}
}

func TestParseClientCacheSize(t *testing.T) {
	for _, test := range []struct {
		value string
		want  int64
	}{
		{value: "100MB", want: 100 << 20},
		{value: "2KB", want: 2 << 10},
		{value: "3B", want: 3},
	} {
		got, err := parseClientCacheSize(test.value)
		if err != nil || got != test.want {
			t.Errorf("parseClientCacheSize(%q) = %d, %v; want %d", test.value, got, err, test.want)
		}
	}
	if _, err := parseClientCacheSize("0MB"); err == nil {
		t.Fatal("zero cache size was accepted")
	}
}

func cacheTestRequest(t *testing.T, target, authorization string) *http.Request {
	t.Helper()
	request, err := http.NewRequest(http.MethodGet, target, nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Accept-Language", "en")
	request.Header.Set("Authorization", authorization)
	return request
}
