package server

import (
	"net/http/httptest"
	"testing"
)

func TestNormalizedClientAddress(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{"192.0.2.1", "192.0.2.1"},
		{"192.0.2.1:8080", "192.0.2.1"},
		{"::ffff:192.0.2.1", "192.0.2.1"},
		{"[2001:DB8::1]:443", "2001:db8::1"},
		{"2001:0db8:0000:0000:0000:0000:0000:0001", "2001:db8::1"},
		{"fe80::1%eth0", "fe80::1"},
	}
	for _, test := range tests {
		t.Run(test.input, func(t *testing.T) {
			got := normalizedClientAddress(test.input)
			if !got.IsValid() || got.String() != test.want {
				t.Fatalf("normalizedClientAddress(%q) = %q, want %q", test.input, got, test.want)
			}
		})
	}
	if got := normalizedClientAddress("not-an-ip"); got.IsValid() {
		t.Fatalf("invalid address normalized to %q", got)
	}
}

func TestReportClientIPRequiresExplicitTrustedProxyAndWalksChain(t *testing.T) {
	request := httptest.NewRequest("GET", "http://dict.example/", nil)
	request.RemoteAddr = "203.0.113.10:443"
	request.Header.Set("X-Forwarded-For", "1.2.3.4, 203.0.113.9")
	if got := reportClientIP(request, CORSSettings{}); got != "203.0.113.10" {
		t.Fatalf("untrusted peer client IP = %q, want peer", got)
	}
	settings := CORSSettings{TrustedProxies: []string{"203.0.113.10"}}
	if got := reportClientIP(request, settings); got != "203.0.113.9" {
		t.Fatalf("client IP = %q, want rightmost untrusted hop", got)
	}
	request.Header.Set("X-Forwarded-For", "203.0.113.9, 198.51.100.7")
	settings.TrustedProxies = []string{"203.0.113.10", "198.51.100.0/24"}
	if got := reportClientIP(request, settings); got != "203.0.113.9" {
		t.Fatalf("client IP = %q, want left untrusted hop", got)
	}
}

func TestReportClientIPForwardedIPv6AndPinnedHeader(t *testing.T) {
	request := httptest.NewRequest("GET", "http://dict.example/", nil)
	request.RemoteAddr = "[2001:db8::6]:443"
	request.Header.Set("Forwarded", `for="[2001:db8::5]:4711"`)
	settings := CORSSettings{TrustedProxies: []string{"2001:db8::6/128"}}
	if got := reportClientIP(request, settings); got != "2001:db8::5" {
		t.Fatalf("client IP = %q, want normalized IPv6 hop", got)
	}
	request.Header.Set("Forwarded", "for=203.0.113.4")
	request.Header.Set("X-Real-IP", "203.0.113.8")
	settings.IPHeader = "x-real-ip"
	if got := reportClientIP(request, settings); got != "203.0.113.8" {
		t.Fatalf("pinned client IP = %q, want X-Real-IP", got)
	}
}

func TestReportClientIPAutoFallsThroughInvalidHeader(t *testing.T) {
	request := httptest.NewRequest("GET", "http://dict.example/", nil)
	request.RemoteAddr = "10.0.0.1:443"
	request.Header.Set("X-Forwarded-For", "not-an-ip")
	request.Header.Set("Forwarded", "for=203.0.113.9")
	settings := CORSSettings{TrustedProxies: []string{"10.0.0.1"}}
	if got := reportClientIP(request, settings); got != "203.0.113.9" {
		t.Fatalf("client IP = %q, want fallback Forwarded value", got)
	}
}

func TestAlwaysTrustedProxyRangesAndListenerSubnets(t *testing.T) {
	for _, peer := range []string{
		"127.0.0.2", "10.2.3.4", "172.20.1.2", "192.168.1.2", "169.254.3.4",
		"::1", "fd12:3456::1", "fe80::1234",
	} {
		if !trustedProxyPeer(peer, CORSSettings{}) {
			t.Errorf("always-trusted peer %q was rejected", peer)
		}
	}
	for _, test := range []struct {
		listen string
		peer   string
		want   bool
	}{
		{"203.0.113.1", "203.0.113.254", true},
		{"203.0.113.1", "203.0.114.2", false},
		{"2001:db8:1:2::1", "2001:db8:1:2::beef", true},
		{"2001:db8:1:2::1", "2001:db8:1:3::beef", false},
		{"0.0.0.0", "203.0.113.5", false},
	} {
		got := trustedProxyPeer(test.peer, CORSSettings{ListenAddress: test.listen})
		if got != test.want {
			t.Errorf("trustedProxyPeer(%q, listen %q) = %t, want %t", test.peer, test.listen, got, test.want)
		}
	}
}
