package config

import "testing"

func TestBlocklistConfigurationValidatesExactSourcesAndHTTPSURLs(t *testing.T) {
	valid := []any{map[string]any{"id": "operator_feed", "type": "domain", "url": "https://lists.example/domains.txt", "format": "auto", "enabled": true}}
	if !validBlocklistSources(valid) {
		t.Fatal("valid blocklist source was rejected")
	}
	for _, invalid := range []any{
		[]any{map[string]any{"id": "firehol_level1", "type": "ip", "url": "https://lists.example/ip.txt", "format": "plain", "enabled": true}},
		[]any{map[string]any{"id": "operator_feed", "type": "domain", "url": "http://lists.example/domains.txt", "format": "auto", "enabled": true}},
		[]any{map[string]any{"id": "bad id", "type": "ip", "url": "https://lists.example/ip.txt", "format": "plain", "enabled": true}},
		[]any{map[string]any{"id": "domain_hosts", "type": "domain", "url": "https://lists.example/domains.txt", "format": "hosts", "enabled": true}},
		[]any{map[string]any{"id": "extra_field", "type": "ip", "url": "https://lists.example/ip.txt", "format": "auto", "enabled": true, "comment": "not allowed"}},
	} {
		if validBlocklistSources(invalid) {
			t.Errorf("invalid blocklist source was accepted: %#v", invalid)
		}
	}
}
