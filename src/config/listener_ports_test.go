package config

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestListenerPorts(t *testing.T) {
	tests := []struct {
		name  string
		value any
		http  int
		https int
		valid bool
	}{
		{name: "numeric single", value: 8080, http: 8080, valid: true},
		{name: "string single", value: "8080", http: 8080, valid: true},
		{name: "dual", value: "8080,8443", http: 8080, https: 8443, valid: true},
		{name: "same port", value: "8080,8080"},
		{name: "zero", value: "0"},
		{name: "too large", value: "80,65536"},
		{name: "extra value", value: "80,443,8443"},
		{name: "empty value", value: "80,"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			httpPort, httpsPort, err := ListenerPorts(test.value)
			if (err == nil) != test.valid || test.valid && (httpPort != test.http || httpsPort != test.https) {
				t.Fatalf("ListenerPorts(%v) = %d, %d, %v", test.value, httpPort, httpsPort, err)
			}
		})
	}
}

func TestInitialConfigPersistsDualListenerPorts(t *testing.T) {
	directory := t.TempDir()
	manager, err := NewManager(directory, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	manager.SetInitialPortSpec("8080,8443")
	if _, err := manager.Load(); err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(filepath.Join(directory, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(contents), "port: 8080,8443") && !strings.Contains(string(contents), "port: \"8080,8443\"") {
		t.Fatalf("initial server.yml does not preserve dual listener ports: %s", contents)
	}
}

func TestUnknownHTTPSPortIsRemovedWithOriginalBackup(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "server.yml")
	original := []byte("server:\n  port: 8080\n  https_port: 8443\n")
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}
	settings, err := LoadFiles(directory, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	if httpPort, httpsPort, err := ListenerPorts(settings["server"].(map[string]any)["port"]); err != nil || httpPort != 8080 || httpsPort != 0 {
		t.Fatalf("effective ports = %d,%d (%v), want 8080,0", httpPort, httpsPort, err)
	}
	if contents, err := os.ReadFile(path); err != nil || strings.Contains(string(contents), "https_port") {
		t.Fatalf("unknown setting remains in server.yml: %q (%v)", contents, err)
	}
	backup, err := os.ReadFile(path + ".bak")
	if err != nil || !bytes.Equal(backup, original) {
		t.Fatalf("unknown-setting backup = %q (%v)", backup, err)
	}
}
