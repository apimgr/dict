package acme

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHTTP01ChallengeUsesHandlerAndCleansUp(t *testing.T) {
	challenges := NewChallenges()
	provider := challenges.HTTP01()
	if err := provider.Present(context.Background(), "Example.COM.", "token-123", "token-123.key-auth"); err != nil {
		t.Fatal(err)
	}
	handler := challenges.HTTPHandler(http.NotFoundHandler())
	request := httptest.NewRequest(http.MethodGet, "http://example.com/.well-known/acme-challenge/token-123", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Body.String() != "token-123.key-auth" {
		t.Fatalf("challenge response = %d %q", response.Code, response.Body.String())
	}
	request.Host = "unrelated.example"
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("wrong-host response status = %d", response.Code)
	}
	if err := provider.CleanUp(context.Background(), "example.com", "token-123", "token-123.key-auth"); err != nil {
		t.Fatal(err)
	}
	request.Host = "example.com"
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("cleaned challenge response status = %d", response.Code)
	}
}

func TestTLSALPNChallengeOnlyOverridesMatchingProtocol(t *testing.T) {
	challenges := NewChallenges()
	provider := challenges.TLSALPN01()
	if err := provider.Present(context.Background(), "example.com", "token-456", "token-456.key-auth"); err != nil {
		t.Fatal(err)
	}
	hello := &tls.ClientHelloInfo{ServerName: "example.com", SupportedProtos: []string{"acme-tls/1"}}
	certificate, err := challenges.TLSCertificate(hello, nil)
	if err != nil || certificate == nil {
		t.Fatalf("TLS-ALPN challenge certificate = %v, %v", certificate, err)
	}
	fallback := &tls.Certificate{}
	got, err := challenges.TLSCertificate(&tls.ClientHelloInfo{ServerName: "example.com"}, func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		return fallback, nil
	})
	if err != nil || got != fallback {
		t.Fatalf("ordinary TLS certificate = %v, %v", got, err)
	}
	if err := provider.CleanUp(context.Background(), "example.com", "token-456", "token-456.key-auth"); err != nil {
		t.Fatal(err)
	}
	got, err = challenges.TLSCertificate(hello, nil)
	if err != nil || got != nil {
		t.Fatalf("cleaned TLS challenge certificate = %v, %v", got, err)
	}
}
