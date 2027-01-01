package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPeekStartupReadsRawProtocolListenerFromMergedFiles(t *testing.T) {
	directory := t.TempDir()
	if err := os.MkdirAll(filepath.Join(directory, "server.d"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "server.yml"), []byte("dictd:\n  enabled: true\n  address: 127.0.0.1\n  port: 80\nupdate:\n  branch: beta\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "server.d", "10-listener.yml"), []byte("dictd:\n  port: 443\n"), 0600); err != nil {
		t.Fatal(err)
	}
	peek, err := PeekStartup(directory, Defaults())
	if err != nil {
		t.Fatalf("peek startup config: %v", err)
	}
	if !peek.DICTEnabled || peek.DICTAddress != "127.0.0.1" || peek.DICTPort != 443 || peek.UpdateBranch != "beta" {
		t.Fatalf("early peek = DICT enabled %t address %q port %d, update branch %q", peek.DICTEnabled, peek.DICTAddress, peek.DICTPort, peek.UpdateBranch)
	}
}

func TestPeekStartupForModeSkipsPermissionOnlyKeysForUser(t *testing.T) {
	directory := t.TempDir()
	content := "log:\n  audit:\n    group: operators\n    file: custom-audit.log\nssl:\n  letsencrypt:\n    dns_credentials:\n      DNSUPDATE_TSIG_FILE: /root/dns.conf\n"
	if err := os.WriteFile(filepath.Join(directory, "server.yml"), []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	peek, err := PeekStartupForMode(directory, Defaults(), false)
	if err != nil {
		t.Fatalf("peek user startup config: %v", err)
	}
	if peek.AuditGroup != "" || peek.AuditFile != "audit.log" || peek.DNSKeyFile != "" {
		t.Fatalf("user mode read permission-only keys: group=%q file=%q DNS=%q", peek.AuditGroup, peek.AuditFile, peek.DNSKeyFile)
	}
}
