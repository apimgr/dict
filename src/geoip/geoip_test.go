package geoip

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSourcesMatchCanonicalIPLocationDBAssets(t *testing.T) {
	want := []struct {
		id, file, kind, check string
	}{
		{"asn", "origin-asn.mmdb", "ASN (compat=GeoLite2-ASN)", "geoip_asn"},
		{"country", "user-country.mmdb", "Country (compat=GeoLite2-Country)", "geoip_country"},
		{"city_ipv4", "dbip-city-ipv4.mmdb", "city ipv4", "geoip_city_ipv4"},
		{"city_ipv6", "dbip-city-ipv6.mmdb", "city ipv6", "geoip_city_ipv6"},
	}
	sources := Sources()
	if len(sources) != len(want) {
		t.Fatalf("Sources() returned %d records, want %d", len(sources), len(want))
	}
	for index, source := range sources {
		if source.ID != want[index].id || source.File != want[index].file || source.DatabaseType != want[index].kind || source.HealthKey != want[index].check {
			t.Errorf("source %d = %#v, want id=%q file=%q type=%q health=%q", index, source, want[index].id, want[index].file, want[index].kind, want[index].check)
		}
		if source.URL != "https://github.com/sapics/ip-location-db/releases/download/latest/"+source.File {
			t.Errorf("source %q URL = %q", source.ID, source.URL)
		}
	}
}

func TestMissingDatabasesAreDegradedAndFailOpen(t *testing.T) {
	directory := t.TempDir()
	manager, err := New(filepath.Join(directory, "security", "geoip"))
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.Load(); err == nil {
		t.Fatal("Load() with missing sources did not report unavailable databases")
	}
	checks := manager.Checks()
	for _, source := range Sources() {
		if checks[source.HealthKey] != "degraded" {
			t.Errorf("check %q = %q, want degraded", source.HealthKey, checks[source.HealthKey])
		}
	}
	if country, available, err := manager.LookupCountry(mustParseAddress(t, "8.8.8.8")); err == nil || available || country != "" {
		t.Fatalf("missing-country lookup = (%q, %t, %v), want unavailable", country, available, err)
	}
}

func TestPublicAddressFilterExcludesPrivateAndInternalRanges(t *testing.T) {
	for _, value := range []string{"10.0.0.1", "fd00::1", "127.0.0.1", "::1", "169.254.0.1", "fe80::1", "0.0.0.0"} {
		if isPublicAddress(mustParseAddress(t, value)) {
			t.Errorf("%s was classified public", value)
		}
	}
	for _, value := range []string{"8.8.8.8", "2001:4860:4860::8888"} {
		if !isPublicAddress(mustParseAddress(t, value)) {
			t.Errorf("%s was classified internal", value)
		}
	}
}

func TestExpiredMarkerAgeIsBeyondGeoIPFreshnessWindow(t *testing.T) {
	if MaxAge != 21*24*time.Hour {
		t.Fatalf("MaxAge = %s, want 21 days", MaxAge)
	}
}

func TestRemoteDatabaseURLsAreAvailable(t *testing.T) {
	client := &http.Client{Timeout: 30 * time.Second}
	for _, source := range Sources() {
		source := source
		t.Run(source.ID, func(t *testing.T) {
			request, err := http.NewRequestWithContext(context.Background(), http.MethodHead, source.URL, nil)
			if err != nil {
				t.Fatalf("invalid GeoIP source URL %q: %v", source.URL, err)
			}
			request.Header.Set("User-Agent", "dict-geoip-source-url-check/1")
			response, err := client.Do(request)
			if err != nil {
				message := fmt.Sprintf("SKIP: network unavailable while checking GeoIP source %s at %s: %v", source.ID, source.URL, err)
				_, _ = fmt.Fprintln(os.Stderr, message)
				t.Skip(message)
			}
			status := response.StatusCode
			_ = response.Body.Close()
			if status == http.StatusNotFound || status == http.StatusGone {
				t.Fatalf("GeoIP source %s URL is gone: %s returned HTTP %d", source.ID, source.URL, status)
			}
			if status < http.StatusBadRequest {
				return
			}
			request, err = http.NewRequestWithContext(context.Background(), http.MethodGet, source.URL, nil)
			if err != nil {
				t.Fatalf("invalid GeoIP source URL %q: %v", source.URL, err)
			}
			request.Header.Set("Range", "bytes=0-15")
			request.Header.Set("User-Agent", "dict-geoip-source-url-check/1")
			response, err = client.Do(request)
			if err != nil {
				t.Fatalf("check GeoIP source %s at %s with ranged GET: %v", source.ID, source.URL, err)
			}
			status = response.StatusCode
			_, _ = io.CopyN(io.Discard, response.Body, 16)
			_ = response.Body.Close()
			if status == http.StatusNotFound || status == http.StatusGone {
				t.Fatalf("GeoIP source %s URL is gone: %s returned HTTP %d", source.ID, source.URL, status)
			}
			if status == http.StatusUnauthorized || status == http.StatusForbidden || status == http.StatusMethodNotAllowed || status == http.StatusNotImplemented {
				t.Skipf("SKIP: GeoIP source %s requires credentials or a different method; HTTP %d does not mean the source is gone", source.ID, status)
			}
			if status >= http.StatusInternalServerError || status == http.StatusTooManyRequests {
				t.Skipf("SKIP: GeoIP source %s is transiently unavailable; HTTP %d", source.ID, status)
			}
			if status >= http.StatusBadRequest {
				t.Fatalf("GeoIP source %s returned HTTP %d to HEAD and ranged GET", source.ID, status)
			}
		})
	}
}

func mustParseAddress(t *testing.T, value string) netip.Addr {
	t.Helper()
	address, err := netip.ParseAddr(value)
	if err != nil {
		t.Fatal(err)
	}
	return address
}
