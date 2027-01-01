package blocklist

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestBlocklistSourceURLsVerified(t *testing.T) {
	manager, err := New(t.TempDir(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Timeout: 10 * time.Second}
	for _, source := range manager.Sources() {
		t.Run(source.ID, func(t *testing.T) {
			request, err := http.NewRequest(http.MethodHead, source.URL, nil)
			if err != nil {
				t.Fatal(err)
			}
			response, err := client.Do(request)
			if err != nil {
				var urlError *url.Error
				if errors.As(err, &urlError) {
					t.Skipf("source probe unavailable without network: %v", err)
				}
				t.Fatal(err)
			}
			status := response.StatusCode
			_ = response.Body.Close()
			if status == http.StatusMethodNotAllowed || status == http.StatusNotImplemented {
				request, err = http.NewRequest(http.MethodGet, source.URL, nil)
				if err != nil {
					t.Fatal(err)
				}
				request.Header.Set("Range", "bytes=0-0")
				response, err = client.Do(request)
				if err != nil {
					t.Skipf("source range probe unavailable without network: %v", err)
				}
				status = response.StatusCode
				_ = response.Body.Close()
			}
			if status == http.StatusNotFound || status == http.StatusGone {
				t.Fatalf("blocklist source %s is gone: HTTP %d for %s", source.ID, status, source.URL)
			}
		})
	}
}

func TestBlocklistUpdateValidatesSourcesAndKeepsLastGoodCopy(t *testing.T) {
	for _, source := range []Source{{ID: "Upper", Type: "ip", URL: "https://example.test/list"}, {ID: "bad", Type: "domain", URL: "http://example.test/list"}, {ID: "bad_format", Type: "domain", URL: "https://example.test/list", Format: "hosts"}} {
		if _, err := New(t.TempDir(), []Source{source}, nil); err == nil {
			t.Errorf("New accepted invalid source %#v", source)
		}
	}
	directory := t.TempDir()
	manager, err := New(directory, []Source{{ID: "custom", Type: "ip", URL: "https://list.test/feed", Enabled: true}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls++; _, _ = w.Write([]byte("8.8.8.0/24\n")) }))
	defer server.Close()
	manager.sources[1].URL = server.URL
	manager.client = server.Client()
	manager.now = func() time.Time { return time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC) }
	if err := manager.UpdateSource(context.Background(), "custom", false); err != nil {
		t.Fatal(err)
	}
	if err := manager.UpdateSource(context.Background(), "custom", false); err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("hourly throttle allowed %d downloads, want one", calls)
	}
	if _, matched := manager.MatchIP(netip.MustParseAddr("8.8.8.8")); !matched {
		t.Fatal("verified downloaded IP range was not active")
	}
	path := filepath.Join(directory, "custom.txt")
	previous, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls++; _, _ = w.Write([]byte("not an ip\n")) })
	manager.now = func() time.Time { return time.Date(2026, 12, 30, 14, 0, 0, 0, time.UTC) }
	if err := manager.UpdateSource(context.Background(), "custom", true); err == nil {
		t.Fatal("invalid source was reported as a successful update")
	}
	if calls != 2 {
		t.Fatalf("forced refresh did not bypass the hourly throttle, calls = %d", calls)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(previous) {
		t.Fatalf("failed update replaced last-good data: %q", after)
	}
	if manager.Check("custom") != "degraded" {
		t.Fatalf("transient update status = %q, want degraded", manager.Check("custom"))
	}
}

func TestManualRefreshForceBypassesThrottleAndUpdatesOnlyRequestedSource(t *testing.T) {
	directory := t.TempDir()
	manager, err := New(directory, []Source{
		{ID: "first", Type: "ip", URL: "https://first.test/feed", Enabled: true},
		{ID: "second", Type: "ip", URL: "https://second.test/feed", Enabled: true},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		_, _ = w.Write([]byte("8.8.8.0/24\n"))
	}))
	defer server.Close()
	manager.sources[1].URL = server.URL
	manager.client = server.Client()
	manager.now = func() time.Time { return time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC) }
	if err := manager.UpdateSource(context.Background(), "first", false); err != nil {
		t.Fatal(err)
	}
	if err := manager.UpdateSource(context.Background(), "first", false); err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("ordinary refresh bypassed hourly throttle: calls = %d, want 1", calls)
	}
	if err := manager.UpdateSource(context.Background(), "first", true); err != nil {
		t.Fatalf("manual forced refresh failed: %v", err)
	}
	if calls != 2 {
		t.Fatalf("manual refresh did not bypass hourly throttle: calls = %d, want 2", calls)
	}
	if _, err := os.Stat(filepath.Join(directory, "second.txt")); !os.IsNotExist(err) {
		t.Fatalf("manual refresh changed another source: stat error = %v", err)
	}
}

func TestBlocklistParsingDropsPrivateTrustedAndInvalidEntries(t *testing.T) {
	source := Source{ID: "custom", Type: "ip", URL: "https://example.test", Format: "plain"}
	trusted := []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}
	entries, skipped, err := parse([]byte("10.0.0.0/8\n198.51.100.8\n::ffff:10.1.2.3/128\n8.8.8.8 ignored text\ninvalid\n"), source, trusted)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Prefix.String() != "8.8.8.8/32" || skipped != 4 {
		t.Fatalf("entries=%v skipped=%d", entries, skipped)
	}
	for _, layout := range []struct{ format, contents, expected string }{{"hosts", "203.0.113.7 bad.example alt.example\n", "203.0.113.7/32"}, {"cidr", "8.8.8.0/24 # comment\n", "8.8.8.0/24"}} {
		entries, _, err := parse([]byte(layout.contents), Source{ID: "x", Type: "ip", Format: layout.format}, nil)
		if err != nil || len(entries) != 1 || entries[0].Prefix.String() != layout.expected {
			t.Errorf("format %s entries=%v err=%v", layout.format, entries, err)
		}
	}
}

func TestBlocklistDomainNormalizationAndWildcardBoundaries(t *testing.T) {
	manager, err := New(t.TempDir(), []Source{{ID: "domains", Type: "domain", URL: "https://example.test", Enabled: true}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	entries, _, err := parse([]byte("example.com\n*.sub.example.com\n*.com\nhttps://ignored.test/path\n"), manager.sources[1], nil)
	if err != nil {
		t.Fatal(err)
	}
	manager.states["domains"] = sourceState{entries: entries, updated: time.Now(), status: "ok"}
	for _, test := range []struct {
		target string
		want   bool
	}{{"https://EXAMPLE.com.:443/path", true}, {"http://www.example.com/", false}, {"https://x.sub.example.com/", true}, {"https://sub.example.com/", false}, {"https://other.com/", false}, {"https://8.8.8.8/", false}} {
		if got := func() bool { _, matched := manager.MatchDomain(test.target); return matched }(); got != test.want {
			t.Errorf("MatchDomain(%q)=%t want %t", test.target, got, test.want)
		}
	}
	if _, _, err := parse([]byte(strings.Repeat("\n", 3)), manager.sources[1], nil); err == nil {
		t.Fatal("empty list passed update validation")
	}
}

func TestBlocklistSourceFailureRemainsDegradedAndDetailCarriesReason(t *testing.T) {
	manager, err := New(t.TempDir(), []Source{{ID: "source", Type: "ip", URL: "https://list.example/feeds?credential=private", Enabled: true}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	manager.states["source"] = sourceState{entries: []Entry{{Prefix: netip.MustParsePrefix("8.8.8.8/32")}}, updated: time.Now().UTC(), status: "ok"}
	_ = manager.fail("source", "gone", &statusError{code: http.StatusGone})
	detail, ok := manager.Detail("source")
	if !ok || detail.Status != "degraded" || detail.LastError != "gone: HTTP 410" || !strings.Contains(detail.URL, "credential=xxxxx") || strings.Contains(detail.URL, "private") {
		t.Fatalf("unexpected failed source detail %#v", detail)
	}
}

func TestBlocklistFreshnessDegradesAfter72HoursAndKeepsLastGoodMatches(t *testing.T) {
	manager, err := New(t.TempDir(), []Source{{ID: "source", Type: "ip", URL: "https://list.example/feed", Enabled: true}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	updated := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	manager.states["source"] = sourceState{entries: []Entry{{Prefix: netip.MustParsePrefix("8.8.8.8/32")}}, updated: updated, status: "ok"}
	manager.now = func() time.Time { return updated.Add(MaxAge + time.Second) }
	if manager.Check("source") != "degraded" {
		t.Fatalf("stale source status = %q, want degraded", manager.Check("source"))
	}
	if source, matched := manager.MatchIP(netip.MustParseAddr("8.8.8.8")); !matched || source != "source" {
		t.Fatal("stale last-good source stopped matching")
	}
}

func TestBlocklistDownloadEnforcesTransferredAndExpandedLimits(t *testing.T) {
	if _, err := readBounded(strings.NewReader("12345"), 4); err == nil || err.Error() != "too_large" {
		t.Fatalf("transferred size limit error = %v", err)
	}
	if _, err := readBounded(strings.NewReader("12345"), 4); err == nil || err.Error() != "too_large" {
		t.Fatalf("expanded size limit error = %v", err)
	}
	if classify(&statusError{code: http.StatusGone}) != "gone" {
		t.Fatal("HTTP 410 was not classified as gone")
	}
	if classify(&statusError{code: http.StatusForbidden}) != "configuration" {
		t.Fatal("HTTP 403 was not classified as configuration failure")
	}
	if retryable(&statusError{code: http.StatusTooManyRequests}) == false || retryable(&statusError{code: http.StatusInternalServerError}) {
		t.Fatal("HTTP retry scope does not match the standard retry set")
	}
}
