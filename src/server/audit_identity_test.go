package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestTorBackendHandlerReadsOnlyLowCircuitIDBytes(t *testing.T) {
	request := httptest.NewRequest("GET", "http://exampleabcdefghijklmnop.onion/server/healthz", nil)
	request.RemoteAddr = "[fc00:1:2:3:4:5:1122:3344]:80"
	var got string
	handler := TorBackendHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = auditClientIdentity(r, CORSSettings{})
	}))
	handler.ServeHTTP(httptest.NewRecorder(), request)
	if got != "tor:287454020" {
		t.Fatalf("Tor backend audit identity = %q, want tor:287454020", got)
	}
}

func TestAuditClientIdentityUsesTorSentinelForLoopbackOnionRequests(t *testing.T) {
	request := httptest.NewRequest("POST", "http://exampleabcdefghijklmnop.onion/server/consent", nil)
	request.RemoteAddr = "127.0.0.1:9050"
	var got string
	TorBackendHandler(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		got = auditClientIdentity(r, CORSSettings{})
	})).ServeHTTP(httptest.NewRecorder(), request)
	if got != "tor" {
		t.Fatalf("Tor audit identity = %q, want sentinel tor", got)
	}
}

func TestAuditClientIdentityUsesTrustedTorCircuitContext(t *testing.T) {
	request := httptest.NewRequest("POST", "http://exampleabcdefghijklmnop.onion/server/consent", nil)
	request.RemoteAddr = "127.0.0.1:9050"
	request = request.WithContext(withTorCircuitID(request.Context(), 4294967295))
	if got := auditClientIdentity(request, CORSSettings{}); got != "tor:4294967295" {
		t.Fatalf("Tor audit identity = %q, want tor:4294967295", got)
	}
}

func TestAuditClientIdentityUsesTorSentinelForBackendRequestsWithClearnetHost(t *testing.T) {
	request := httptest.NewRequest("POST", "https://dict.example/server/contact", nil)
	request.RemoteAddr = "127.0.0.1:9050"
	var got string
	TorBackendHandler(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		got = auditClientIdentity(r, CORSSettings{})
	})).ServeHTTP(httptest.NewRecorder(), request)
	if got != "tor" {
		t.Fatalf("Tor backend audit identity = %q, want sentinel tor", got)
	}
}

func TestAuditClientIdentityKeepsClearnetAddress(t *testing.T) {
	request := httptest.NewRequest("POST", "https://dict.example/server/consent", nil)
	request.RemoteAddr = "203.0.113.7:443"
	if got := auditClientIdentity(request, CORSSettings{}); got != "203.0.113.7" {
		t.Fatalf("clearnet audit identity = %q, want client address", got)
	}
}

func TestAuditClientIdentityDoesNotTreatRemoteOnionHostAsTor(t *testing.T) {
	request := httptest.NewRequest("POST", "http://exampleabcdefghijklmnop.onion/server/consent", nil)
	request.RemoteAddr = "203.0.113.7:443"
	if got := auditClientIdentity(request, CORSSettings{}); got != "203.0.113.7" {
		t.Fatalf("non-loopback onion-host audit identity = %q, want client address", got)
	}
}
