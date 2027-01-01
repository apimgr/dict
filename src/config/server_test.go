package config

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestLoadParsesServerOptionsAndResolvesPaths(t *testing.T) {
	root := t.TempDir()
	pathOptions := map[string]string{
		"--config": filepath.Join(root, "config"),
		"--data":   filepath.Join(root, "data"),
		"--cache":  filepath.Join(root, "cache"),
		"--log":    filepath.Join(root, "log"),
		"--backup": filepath.Join(root, "backup"),
	}
	args := []string{
		"--config", pathOptions["--config"], "--data", pathOptions["--data"],
		"--cache", pathOptions["--cache"], "--log", pathOptions["--log"],
		"--backup", pathOptions["--backup"], "--port", "8080", "--dict-port=2628",
		"--debug", "--daemon", "--baseurl", "/lexicon", "--maintenance", "scheduler", "list",
	}
	cfg, err := Load(args)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Paths.Config != pathOptions["--config"] || cfg.Paths.Data != pathOptions["--data"] {
		t.Fatalf("resolved paths = %#v", cfg.Paths)
	}
	if cfg.HTTPPort != "8080" || cfg.DICTPort != 2628 || !cfg.Debug || !cfg.Daemon || cfg.BaseURL != "/lexicon" {
		t.Fatalf("parsed server options = %#v", cfg)
	}
	if cfg.Maintenance != "scheduler" || len(cfg.Positionals) != 1 || cfg.Positionals[0] != "list" {
		t.Fatalf("maintenance command = %q, args %#v", cfg.Maintenance, cfg.Positionals)
	}
	if !cfg.Visited["port"] || !cfg.Visited["dict-port"] || cfg.Settings.String("server.address", "") == "" {
		t.Fatalf("parsed configuration is incomplete: %#v", cfg)
	}
}

func TestLoadReturnsUsageErrorForInvalidArguments(t *testing.T) {
	_, err := Load([]string{"--not-a-server-option"})
	if _, ok := err.(UsageError); !ok {
		t.Fatalf("invalid argument error type = %T, want UsageError", err)
	}
}

func TestLoadDefersFileBackedConfiguration(t *testing.T) {
	root := t.TempDir()
	configDirectory := filepath.Join(root, "config")
	cfg, err := Load([]string{"--config", configDirectory})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Settings.String("server.address", "") == "" {
		t.Fatal("configuration defaults were not built")
	}
	if _, err := os.Stat(filepath.Join(configDirectory, "server.yml")); !os.IsNotExist(err) {
		t.Fatalf("config.Load read or created server.yml: stat error = %v", err)
	}
}

func TestServerConfigSectionsCoverEveryDefaultSection(t *testing.T) {
	defaults := Defaults()
	sections, err := SectionsFromValues(defaults)
	if err != nil {
		t.Fatal(err)
	}
	sectionValues := sections.AsMap()
	if len(sectionValues) != len(defaults) {
		t.Fatalf("section count = %d, default section count = %d", len(sectionValues), len(defaults))
	}
	for name, value := range defaults {
		section, ok := sectionValues[name]
		defaultSection, isMap := value.(map[string]any)
		if !ok || !isMap || !reflect.DeepEqual(map[string]any(section), defaultSection) {
			t.Errorf("section %q is missing or differs from Defaults()", name)
		}
	}
}
