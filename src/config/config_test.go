package config

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLoadMergesFilesInPrecedenceOrder(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, filepath.Join(dir, "server.yml"), "server:\n  address: 127.0.0.1\n  port: 6000\nweb:\n  labels: [one, two]\n")
	writeConfig(t, filepath.Join(dir, "server.d", "20-web.yml"), "server:\n  port: 6200\nweb:\n  labels: [three]\n")
	writeConfig(t, filepath.Join(dir, "server.d", "10-web.yml"), "server:\n  port: 6100\nweb:\n  enabled: true\n")
	writeConfig(t, filepath.Join(dir, "secrets.yml"), "server:\n  port: 6300\n")

	settings, err := Load(dir, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	if got := settings.Int("server.port", 0); got != 6300 {
		t.Fatalf("server.port = %d, want secrets.yml value 6300", got)
	}
	if got := settings.String("server.address", ""); got != "127.0.0.1" {
		t.Fatalf("server.address = %q", got)
	}
	if value, ok := settings["web"].(map[string]any)["enabled"].(bool); !ok || !value {
		t.Fatal("earlier drop-in map key was not preserved")
	}
	labels := settings["web"].(map[string]any)["labels"].([]any)
	if len(labels) != 1 || labels[0] != "three" {
		t.Fatalf("web.labels = %#v, want replaced list [three]", labels)
	}
}

func TestEmptyAndInvalidOverridesFallThroughUnlessEmptyIsConfigured(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, filepath.Join(dir, "server.yml"), "server:\n  address: 127.0.0.1\n  port: 6100\n  database:\n    url: file:/base.db\nbranding:\n  content:\n    privacy: base policy\nweb:\n  labels: [base]\n")
	writeConfig(t, filepath.Join(dir, "server.d", "10-overrides.yml"), "server:\n  address: \"\"\n  port: invalid\n  database:\n    url: \"\"\nbranding:\n  content:\n    privacy: \"\"\nweb:\n  labels: []\n")
	settings, err := Load(dir, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	if got := settings.String("server.address", ""); got != "127.0.0.1" {
		t.Errorf("empty address = %q, want lower-layer value", got)
	}
	if got := settings.Int("server.port", 0); got != 6100 {
		t.Errorf("invalid port = %d, want lower-layer value", got)
	}
	if got := settings.String("server.branding.content.privacy", "missing"); got != "" {
		t.Errorf("explicit empty privacy content = %q, want empty configured value", got)
	}
	if got := settings.String("server.database.url", ""); got != "file:/base.db" {
		t.Errorf("empty database URL = %q, want lower-layer value", got)
	}
	labels := settings["web"].(map[string]any)["labels"].([]any)
	if len(labels) != 1 || labels[0] != "base" {
		t.Errorf("empty labels = %#v, want lower-layer list", labels)
	}
}

func TestLegacyDropinDirectoryMigratesWithoutChangingContents(t *testing.T) {
	dir := t.TempDir()
	legacy := filepath.Join(dir, "yaml.d", "10-legacy.yml")
	writeConfig(t, legacy, "dictd:\n  port: 6322\n")
	settings, err := Load(dir, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	if got := settings.Int("dictd.port", 0); got != 6322 {
		t.Fatalf("migrated dictd.port = %d", got)
	}
	if _, err := os.Stat(filepath.Join(dir, "yaml.d")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("legacy directory remains after migration: %v", err)
	}
	if content, err := os.ReadFile(filepath.Join(dir, "server.d", "10-legacy.yml")); err != nil || string(content) != "dictd:\n  port: 6322\n" {
		t.Fatalf("migrated drop-in content = %q, %v", content, err)
	}
}

func TestInitOnlyEnvironmentSeedsFirstRunAndNotSubsequentLoads(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("APPLICATION_NAME", "Lexical Library")
	t.Setenv("DATABASE_URL", "libsql://reader:password@db.turso.io")
	t.Setenv("SMTP_PASSWORD", "mail-secret")
	manager, err := NewManager(dir, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	settings, err := manager.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got := settings.String("server.branding.title", ""); got != "Lexical Library" {
		t.Fatalf("seeded title = %q", got)
	}
	if got := settings.String("server.database.url", ""); got != os.Getenv("DATABASE_URL") {
		t.Fatal("database URL was not seeded")
	}
	if got := settings.String("server.database.driver", ""); got != "libsql" {
		t.Fatalf("database driver = %q, want libsql", got)
	}
	serverFile, err := os.ReadFile(filepath.Join(dir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(serverFile), "password") {
		t.Fatal("database credential was written to server.yml")
	}
	secretsFile, err := os.ReadFile(filepath.Join(dir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(secretsFile), "password") || !strings.Contains(string(secretsFile), "mail-secret") {
		t.Fatal("credentials were not written to secrets.yml")
	}
	t.Setenv("APPLICATION_NAME", "Ignored Later")
	settings, err = manager.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got := settings.String("server.branding.title", ""); got != "Lexical Library" {
		t.Fatalf("later init-only env changed saved title to %q", got)
	}
}

func TestLoadNullAndDuplicateFallThroughToLowerLayer(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, filepath.Join(dir, "server.yml"), "server:\n  address: 127.0.0.1\n  port: 6200\n")
	writeConfig(t, filepath.Join(dir, "server.d", "10-invalid.yml"), "server:\n  address: null\n  port: 6100\n  port: 6000\n")
	settings, err := Load(dir, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	if got := settings.String("server.address", ""); got != "127.0.0.1" {
		t.Fatalf("null server.address = %q, want lower-layer value", got)
	}
	if got := settings.Int("server.port", 0); got != 6200 {
		t.Fatalf("duplicate server.port = %d, want lower-layer value", got)
	}
}

func TestLoadIgnoresUnparseableDropIn(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, filepath.Join(dir, "server.yml"), "server:\n  port: 6200\n")
	writeConfig(t, filepath.Join(dir, "server.d", "10-invalid.yml"), "server: [unterminated\n")
	settings, err := Load(dir, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	if got := settings.Int("server.port", 0); got != 6200 {
		t.Fatalf("server.port = %d, want last valid value 6200", got)
	}
}

func TestLoadValidatesKnownValuesAgainstDefaults(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, filepath.Join(dir, "server.yml"), "server:\n  port: invalid\n")
	settings, err := Load(dir, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	if got := settings.Int("server.port", 0); got != 64580 {
		t.Fatalf("invalid server.port = %d, want default", got)
	}
}

func TestOutOfRangePortsFallThroughToLowerLayer(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, filepath.Join(dir, "server.yml"), "server:\n  port: 6200\ndictd:\n  port: 2629\n")
	writeConfig(t, filepath.Join(dir, "server.d", "10-invalid-ports.yml"), "server:\n  port: 70000\ndictd:\n  port: 0\n")
	settings, err := Load(dir, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	if got := settings.Int("server.port", 0); got != 6200 {
		t.Errorf("out-of-range HTTP port = %d, want lower-layer value", got)
	}
	if got := settings.Int("dictd.port", 0); got != 2629 {
		t.Errorf("out-of-range DICT port = %d, want lower-layer value", got)
	}
}

func TestLoadAllowsOnlyDropInSymlinksInsideYamlDirectory(t *testing.T) {
	dir := t.TempDir()
	dropDir := filepath.Join(dir, "server.d")
	writeConfig(t, filepath.Join(dropDir, "target.yml"), "server:\n  port: 6123\n")
	if err := os.Symlink(filepath.Join(dropDir, "target.yml"), filepath.Join(dropDir, "10-inside.yml")); err != nil {
		t.Skipf("symlink creation is unavailable: %v", err)
	}
	external := filepath.Join(t.TempDir(), "external.yml")
	if err := os.WriteFile(external, []byte("server:\n  port: 6999\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(external, filepath.Join(dropDir, "99-outside.yml")); err != nil {
		t.Fatal(err)
	}
	settings, err := Load(dir, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	if got := settings.Int("server.port", 0); got != 6123 {
		t.Fatalf("server.port = %d, want in-tree symlink value 6123", got)
	}
}

func TestLoadCreatesPrivateFirstRunServerConfig(t *testing.T) {
	dir := t.TempDir()
	if _, err := Load(dir, Defaults()); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "server.yml")
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("server.yml mode = %04o, want 0600", info.Mode().Perm())
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(contents), "# Base configuration.") {
		t.Fatal("server.yml is missing the required header")
	}
	configDir, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if configDir.Mode().Perm() != 0700 {
		t.Fatalf("config directory mode = %04o, want 0700", configDir.Mode().Perm())
	}
	if _, err := os.Stat(filepath.Join(dir, "server.d")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("server.d should not be created on first run, stat error = %v", err)
	}
	secrets, err := os.Stat(filepath.Join(dir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if secrets.Mode().Perm() != 0600 {
		t.Fatalf("secrets.yml mode = %04o, want 0600", secrets.Mode().Perm())
	}
}

func TestManagerRetainsLastGoodFileAfterParseFailure(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, filepath.Join(dir, "server.yml"), "server:\n  port: 6123\n")
	manager, err := NewManager(dir, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	settings, err := manager.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got := settings.Int("server.port", 0); got != 6123 {
		t.Fatalf("initial server.port = %d", got)
	}
	writeConfig(t, filepath.Join(dir, "server.yml"), "server: [broken\n")
	settings, err = manager.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got := settings.Int("server.port", 0); got != 6123 {
		t.Fatalf("server.port after parse failure = %d, want last good value 6123", got)
	}
}

func TestManagerWatchReloadsConfigAndAssetChanges(t *testing.T) {
	dir := t.TempDir()
	manager, err := NewManager(dir, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Load(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	changes := make(chan int, 4)
	manager.Watch(ctx, 10*time.Millisecond, func(values Values) {
		changes <- values.Int("dictd.port", 0)
	})
	writeConfig(t, filepath.Join(dir, "server.d", "10-dictd.yml"), "dictd:\n  port: 6321\n")
	if got := awaitValue(t, changes); got != 6321 {
		t.Fatalf("reloaded dictd.port = %d, want 6321", got)
	}
	asset := filepath.Join(dir, "assets", "brand.txt")
	if err := os.MkdirAll(filepath.Dir(asset), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(asset, []byte("brand"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := awaitValue(t, changes); got != 6321 {
		t.Fatalf("asset-triggered reload changed dictd.port to %d", got)
	}
}

func awaitValue(t *testing.T, values <-chan int) int {
	t.Helper()
	select {
	case value := <-values:
		return value
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for configuration reload")
		return 0
	}
}

func TestSafeDirectoryRejectsTraversal(t *testing.T) {
	path := t.TempDir() + string(filepath.Separator) + ".." + string(filepath.Separator) + "outside"
	if _, err := safeDirectory(path); err == nil {
		t.Fatal("configuration directory traversal was accepted")
	}
}

func writeConfig(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
}
