package acme

import (
	"os"
	"strings"
	"testing"
)

func TestNewDNSProviderRestoresProcessEnvironment(t *testing.T) {
	const key = "CF_DNS_API_TOKEN"
	if err := os.Setenv(key, "original-value"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Unsetenv(key) })

	provider, err := NewDNSProvider("cloudflare", map[string]string{key: "temporary-value"})
	if err != nil {
		t.Fatalf("construct DNS provider: %v", err)
	}
	if provider == nil {
		t.Fatal("DNS provider is nil")
	}
	if got := os.Getenv(key); got != "original-value" {
		t.Fatalf("environment value after provider construction = %q", got)
	}
}

func TestNewDNSProviderDoesNotExposeCredentialValues(t *testing.T) {
	const secret = "sensitive-dns-value"
	_, err := NewDNSProvider("not-a-provider", map[string]string{"SAMPLE_API_TOKEN": secret})
	if err == nil {
		t.Fatal("unknown DNS provider was accepted")
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("provider error exposed a credential: %v", err)
	}
}

func TestNewDNSProviderRejectsKeyFilePath(t *testing.T) {
	_, err := NewDNSProvider("rfc2136", map[string]string{"DNSUPDATE_TSIG_FILE": "/run/secrets/dns.conf"})
	if err == nil || strings.Contains(err.Error(), "/run/secrets/dns.conf") {
		t.Fatalf("key file path validation error = %v", err)
	}
}
