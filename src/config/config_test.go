package config

import (
	"context"
	"errors"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/dict/src/pid"
)

func TestLoadMergesFilesInPrecedenceOrder(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, filepath.Join(dir, "server.yml"), "server:\n  address: 127.0.0.1\n  port: 6000\nweb:\n  labels: [one, two]\n")
	writeConfig(t, filepath.Join(dir, "server.d", "20-web.yml"), "server:\n  port: 6200\nweb:\n  labels: [three]\n")
	writeConfig(t, filepath.Join(dir, "server.d", "10-web.yml"), "server:\n  port: 6100\nweb:\n  enabled: true\n")
	writeConfig(t, filepath.Join(dir, "secrets.yml"), "server:\n  token: secret-token\n")

	settings, err := Load(dir, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	if got := settings.Int("server.port", 0); got != 6200 {
		t.Fatalf("server.port = %d, want highest drop-in value 6200", got)
	}
	if got := settings.String("server.token", ""); got != "secret-token" {
		t.Fatalf("server.token = %q, want credential from secrets.yml", got)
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

func TestManagerGeneratesAndReusesOperatorToken(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, filepath.Join(dir, "server.yml"), "server:\n  port: 6100\n")
	writeConfig(t, filepath.Join(dir, "secrets.yml"), "server: {}\n")
	manager, err := NewManager(dir, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	first, err := manager.Load()
	if err != nil {
		t.Fatal(err)
	}
	token := first.String("server.token", "")
	if !validServerToken(token) || !manager.ServerTokenGenerated() || !manager.ServerTokenValid() {
		t.Fatalf("generated operator token valid = %t, generated = %t", manager.ServerTokenValid(), manager.ServerTokenGenerated())
	}
	path := filepath.Join(dir, "secrets.yml")
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("secrets.yml mode = %04o, want 0600", info.Mode().Perm())
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(contents), token) {
		t.Fatal("generated operator token was not persisted in secrets.yml")
	}
	second, err := manager.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got := second.String("server.token", ""); got != token || manager.ServerTokenGenerated() || !manager.ServerTokenValid() {
		t.Fatalf("reused token valid = %t, generated = %t", manager.ServerTokenValid(), manager.ServerTokenGenerated())
	}
	writeConfig(t, path, "server:\n  token: \"\"\n")
	cleared, err := manager.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got := cleared.String("server.token", ""); got != "" || manager.ServerTokenGenerated() || manager.ServerTokenValid() {
		t.Fatalf("hot reload unexpectedly regenerated a cleared token; valid = %t, generated = %t", manager.ServerTokenValid(), manager.ServerTokenGenerated())
	}
	restarted, err := NewManager(dir, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	restartedSettings, err := restarted.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got := restartedSettings.String("server.token", ""); !validServerToken(got) || got == token || !restarted.ServerTokenGenerated() {
		t.Fatalf("restart token generated = %t, valid = %t", restarted.ServerTokenGenerated(), validServerToken(got))
	}
}

func TestManagerPreservesInvalidTokenAndUnreadableSecrets(t *testing.T) {
	t.Run("invalid token", func(t *testing.T) {
		dir := t.TempDir()
		writeConfig(t, filepath.Join(dir, "server.yml"), "server:\n  port: 6100\n")
		writeConfig(t, filepath.Join(dir, "secrets.yml"), "server:\n  token: adm_invalid\n")
		manager, err := NewManager(dir, Defaults())
		if err != nil {
			t.Fatal(err)
		}
		settings, err := manager.Load()
		if err != nil {
			t.Fatal(err)
		}
		if got := settings.String("server.token", ""); got != "adm_invalid" || manager.ServerTokenGenerated() || manager.ServerTokenValid() {
			t.Fatalf("invalid token is valid = %t, generated = %t", manager.ServerTokenValid(), manager.ServerTokenGenerated())
		}
		if got := strings.Join(manager.HealthDegradedReasons(), ","); got != "server_token_invalid" {
			t.Fatalf("health degraded reasons = %q, want server_token_invalid", got)
		}
	})

	t.Run("unparseable secrets", func(t *testing.T) {
		dir := t.TempDir()
		writeConfig(t, filepath.Join(dir, "server.yml"), "server:\n  port: 6100\n")
		secretsPath := filepath.Join(dir, "secrets.yml")
		const content = "server: [unparseable\n"
		writeConfig(t, secretsPath, content)
		manager, err := NewManager(dir, Defaults())
		if err != nil {
			t.Fatal(err)
		}
		settings, err := manager.Load()
		if err != nil {
			t.Fatal(err)
		}
		if got := settings.String("server.token", ""); got != "" || manager.ServerTokenGenerated() || manager.ServerTokenValid() {
			t.Fatalf("token after invalid secrets is valid = %t, generated = %t", manager.ServerTokenValid(), manager.ServerTokenGenerated())
		}
		if got, err := os.ReadFile(secretsPath); err != nil || string(got) != content {
			t.Fatalf("unparseable secrets changed: contents = %q, error = %v", got, err)
		}
		if got := strings.Join(manager.HealthDegradedReasons(), ","); got != "secrets_unreadable" {
			t.Fatalf("health degraded reasons = %q, want secrets_unreadable", got)
		}
	})

	t.Run("unparseable secrets after last good load", func(t *testing.T) {
		dir := t.TempDir()
		secretsPath := filepath.Join(dir, "secrets.yml")
		writeConfig(t, filepath.Join(dir, "server.yml"), "server:\n  port: 6100\n")
		writeConfig(t, secretsPath, "server:\n  token: adm_0123456789abcdefghijklmnopqrstuv\n")
		manager, err := NewManager(dir, Defaults())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := manager.Load(); err != nil {
			t.Fatal(err)
		}
		writeConfig(t, secretsPath, "server: [unparseable\n")
		settings, err := manager.Load()
		if err != nil {
			t.Fatal(err)
		}
		if got := settings.String("server.token", ""); got != "adm_0123456789abcdefghijklmnopqrstuv" || !manager.ServerTokenValid() {
			t.Fatalf("last-good token after unreadable reload = %q, valid = %t", got, manager.ServerTokenValid())
		}
		if got := strings.Join(manager.HealthDegradedReasons(), ","); got != "secrets_unreadable" {
			t.Fatalf("health degraded reasons after reload = %q, want secrets_unreadable", got)
		}
	})
}

func TestManagerMovesLegacyTokenAndPreservesSecretFileText(t *testing.T) {
	dir := t.TempDir()
	serverPath := filepath.Join(dir, "server.yml")
	secretsPath := filepath.Join(dir, "secrets.yml")
	const legacy = "# Keep this setting while migration runs.\nserver:\n  port: 6100\n  token: adm_0123456789abcdefghijklmnopqrstuv\nweb:\n  title: keep-me\n"
	const secretFile = "# Existing operator note.\nother:\n  setting: retained\nserver: {}\n"
	writeConfig(t, serverPath, legacy)
	writeConfig(t, secretsPath, secretFile)
	manager, err := NewManager(dir, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	settings, err := manager.Load()
	if err != nil {
		t.Fatal(err)
	}
	const token = "adm_0123456789abcdefghijklmnopqrstuv"
	if got := settings.String("server.token", ""); got != token {
		t.Fatalf("migrated token = %q", got)
	}
	serverContents, err := os.ReadFile(serverPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(serverContents), token) || !strings.Contains(string(serverContents), "# Keep this setting") || !strings.Contains(string(serverContents), "title: keep-me") {
		t.Fatalf("legacy source was not safely migrated: %q", serverContents)
	}
	secretContents, err := os.ReadFile(secretsPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(secretContents), token) || !strings.Contains(string(secretContents), "# Existing operator note.") || !strings.Contains(string(secretContents), "setting: retained") {
		t.Fatalf("secrets migration changed unrelated content: %q", secretContents)
	}
	backupContents, err := os.ReadFile(serverPath + ".bak")
	if err != nil || string(backupContents) != legacy {
		t.Fatalf("legacy source backup = %q, error = %v", backupContents, err)
	}
}

func TestManagerRemovesEveryLegacyTokenWhenSecretAlreadyExists(t *testing.T) {
	dir := t.TempDir()
	serverPath := filepath.Join(dir, "server.yml")
	dropinPath := filepath.Join(dir, "server.d", "20-legacy.yml")
	writeConfig(t, serverPath, "server:\n  token: adm_0123456789abcdefghijklmnopqrstuv\n  port: 6100\n")
	writeConfig(t, dropinPath, "server:\n  token: adm_abcdefghijklmnopqrstuvwxyz012345\n")
	writeConfig(t, filepath.Join(dir, "secrets.yml"), "server:\n  token: adm_0123456789ABCDEFGHIJKLMNOPQRSTUV\n")
	manager, err := NewManager(dir, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	settings, err := manager.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got := settings.String("server.token", ""); got != "adm_0123456789ABCDEFGHIJKLMNOPQRSTUV" {
		t.Fatalf("secrets token lost precedence during cleanup: %q", got)
	}
	for _, source := range []string{serverPath, dropinPath} {
		contents, err := os.ReadFile(source)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(contents), "adm_") {
			t.Errorf("legacy token remains in %s: %q", source, contents)
		}
		if _, err := os.Stat(source + ".bak"); err != nil {
			t.Errorf("backup missing for %s: %v", source, err)
		}
	}
}

func TestFlowStyleTokenChangesPreserveSiblingSettings(t *testing.T) {
	dir := t.TempDir()
	secretsPath := filepath.Join(dir, "secrets.yml")
	writeConfig(t, secretsPath, "server: {token: \"\", port: 6123}\nother: retained\n")
	if err := writeSecretToken(secretsPath, "adm_0123456789abcdefghijklmnopqrstuv"); err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(secretsPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(contents), "port: 6123") || !strings.Contains(string(contents), "other: retained") {
		t.Fatalf("flow-style token update lost sibling settings: %q", contents)
	}
	if err := removeYAMLKey(secretsPath, "server.token"); err != nil {
		t.Fatal(err)
	}
	contents, err = os.ReadFile(secretsPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(contents), "adm_0123456789") || !strings.Contains(string(contents), "port: 6123") || !strings.Contains(string(contents), "other: retained") {
		t.Fatalf("flow-style token removal lost sibling settings: %q", contents)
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

func TestFirstRunSeedsSeparateDatabaseAndCacheSettings(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("DB_TYPE", "libsql")
	t.Setenv("DATABASE_DRIVER", "sqlite")
	t.Setenv("DB_HOST", "library.turso.io")
	t.Setenv("DB_TOKEN", "database-token")
	t.Setenv("DB_PORT", "7777")
	t.Setenv("CACHE_HOST", "cache.internal")
	t.Setenv("CACHE_PORT", "6380")
	t.Setenv("CACHE_DB", "2")
	t.Setenv("CACHE_USER", "app")
	t.Setenv("CACHE_PASSWORD", "cache-password")
	manager, err := NewManager(dir, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	settings, err := manager.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got := settings.String("server.database.driver", ""); got != "libsql" {
		t.Fatalf("database driver = %q, want DB_TYPE to win", got)
	}
	if got := settings.String("server.database.url", ""); got != "libsql://library.turso.io" {
		t.Fatalf("database URL = %q, want URL built from DB_HOST", got)
	}
	if got := settings.String("server.database.token", ""); got != "database-token" {
		t.Fatal("DB_TOKEN was not saved as a secret token")
	}
	if got := settings.String("server.cache.type", ""); got != "valkey" {
		t.Fatalf("cache type = %q, want valkey from CACHE_HOST", got)
	}
	if got := settings.String("server.cache.host", ""); got != "cache.internal" {
		t.Fatalf("cache host = %q", got)
	}
	if got := settings.Int("server.cache.port", 0); got != 6380 {
		t.Fatalf("cache port = %d", got)
	}
	if got := settings.Int("server.cache.db", -1); got != 2 {
		t.Fatalf("cache database = %d", got)
	}
	if got := settings.String("server.cache.username", ""); got != "app" {
		t.Fatalf("cache username = %q", got)
	}
	if got := settings.String("server.cache.password", ""); got != "cache-password" {
		t.Fatal("cache password was not saved to secrets.yml")
	}
	serverFile, err := os.ReadFile(filepath.Join(dir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(serverFile), "database-token") || strings.Contains(string(serverFile), "cache-password") {
		t.Fatal("database or cache credential was written to server.yml")
	}
}

func TestDatabaseURLOverridesSeparateEnvironmentValues(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("DATABASE_URL", "libsql://reader:database-token@db.turso.io")
	t.Setenv("DB_TYPE", "sqlite")
	t.Setenv("DB_HOST", "/tmp/ignored.db")
	t.Setenv("DB_TOKEN", "ignored-secret")
	manager, err := NewManager(dir, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	settings, err := manager.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got := settings.String("server.database.url", ""); got != os.Getenv("DATABASE_URL") {
		t.Fatalf("database URL = %q, want DATABASE_URL", got)
	}
	if got := settings.String("server.database.driver", ""); got != "libsql" {
		t.Fatalf("database driver = %q, want inferred libsql", got)
	}
	secrets, err := os.ReadFile(filepath.Join(dir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(secrets), "ignored-secret") {
		t.Fatal("DB_TOKEN was used despite DATABASE_URL precedence")
	}
}

func TestUnsupportedDatabaseURLDoesNotSelectSQLite(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("DATABASE_URL", "postgres://db.example/library")
	manager, err := NewManager(dir, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	settings, err := manager.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got := settings.String("server.database.driver", ""); got != "unsupported" {
		t.Fatalf("database driver = %q, want rejected sentinel without SQLite fallback", got)
	}
	if got := settings.String("server.database.url", ""); got != os.Getenv("DATABASE_URL") {
		t.Fatalf("rejected database URL = %q, want retained input", got)
	}
}

func TestSQLiteDBHostBecomesFileURL(t *testing.T) {
	dir := t.TempDir()
	databasePath := filepath.Join(dir, "server.db")
	t.Setenv("DB_HOST", databasePath)
	manager, err := NewManager(filepath.Join(dir, "config"), Defaults())
	if err != nil {
		t.Fatal(err)
	}
	settings, err := manager.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got := settings.String("server.database.driver", ""); got != "sqlite" {
		t.Fatalf("database driver = %q, want sqlite inferred from absolute path", got)
	}
	if got := settings.String("server.database.url", ""); got != (&url.URL{Scheme: "file", Path: databasePath}).String() {
		t.Fatalf("database URL = %q, want file URL", got)
	}
}

func TestUnixSocketCacheURLUsesValkey(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CACHE_URL", "unix://:cache-secret@/run/valkey/valkey.sock?db=3")
	manager, err := NewManager(dir, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	settings, err := manager.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got := settings.String("server.cache.type", ""); got != "valkey" {
		t.Fatalf("cache type = %q, want valkey for unix socket URL", got)
	}
	if got := settings.String("server.cache.url", ""); got != "unix://:cache-secret@/run/valkey/valkey.sock?db=3" {
		t.Fatalf("cache URL = %q", got)
	}
}

func TestUnixSocketCacheHostKeepsSeparateCredentialsAndDatabase(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CACHE_HOST", "unix:///run/valkey/valkey.sock")
	t.Setenv("CACHE_PORT", "6380")
	t.Setenv("CACHE_DB", "3")
	t.Setenv("CACHE_USER", "dict")
	t.Setenv("CACHE_PASSWORD", "socket-secret")
	manager, err := NewManager(dir, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	settings, err := manager.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got := settings.String("server.cache.host", ""); got != "unix:///run/valkey/valkey.sock" {
		t.Fatalf("cache host = %q", got)
	}
	if got := settings.String("server.cache.url", ""); got != "" {
		t.Fatalf("cache URL = %q, want empty", got)
	}
	if got := settings.Int("server.cache.port", 0); got != 6379 {
		t.Fatalf("cache port = %d, want default because socket hosts ignore CACHE_PORT", got)
	}
	if got := settings.Int("server.cache.db", -1); got != 3 {
		t.Fatalf("cache database = %d, want 3", got)
	}
	if got := settings.String("server.cache.username", ""); got != "dict" {
		t.Fatalf("cache username = %q, want dict", got)
	}
	if got := settings.String("server.cache.password", ""); got != "socket-secret" {
		t.Fatal("cache password was not preserved as a separate secret")
	}
	serverFile, err := os.ReadFile(filepath.Join(dir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(serverFile), "socket-secret") {
		t.Fatal("cache password was written to server.yml")
	}
	if !strings.Contains(string(serverFile), "unix:///run/valkey/valkey.sock") {
		t.Fatal("cache socket host was not written to server.yml")
	}
}

func TestConnectionHasCredentialFindsPasswordOnlyUserInfo(t *testing.T) {
	for _, value := range []string{
		"valkey://:password@cache:6379/0",
		"valkey://password@cache:6379/0",
		"libsql://db.example?authToken=secret",
	} {
		if !connectionHasCredential(value) {
			t.Errorf("connectionHasCredential(%q) = false, want true", value)
		}
	}
	if connectionHasCredential("valkey://cache:6379/0") {
		t.Fatal("credential-free URL was classified as a secret")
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

func TestSecretsFileIgnoresNonCredentialKeys(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, filepath.Join(dir, "server.yml"), "server:\n  port: 6200\n")
	writeConfig(t, filepath.Join(dir, "secrets.yml"), "server:\n  port: 6300\n  database:\n    url: libsql://reader:secret@db.example\n  contact:\n    admin:\n      webhooks:\n        slack:\n          description: not a credential\n        slack_url: https://hooks.example/slack\n        slack_secret: webhook-secret\n")
	settings, err := Load(dir, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	if got := settings.Int("server.port", 0); got != 6200 {
		t.Fatalf("non-credential secret key overrode base value: port=%d", got)
	}
	if got := settings.String("server.database.url", ""); got != "libsql://reader:secret@db.example" {
		t.Fatalf("credential URL in secrets.yml = %q", got)
	}
	contact := settings["server"].(map[string]any)["contact"].(map[string]any)
	admin := contact["admin"].(map[string]any)
	webhooks := admin["webhooks"].(map[string]any)
	if _, ok := webhooks["slack"]; ok {
		t.Fatal("nested non-credential webhook settings were accepted from secrets.yml")
	}
	if webhooks["slack_url"] != "https://hooks.example/slack" || webhooks["slack_secret"] != "webhook-secret" {
		t.Fatal("webhook URL and _secret keys were not accepted from secrets.yml")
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
	writeConfig(t, filepath.Join(dir, "server.yml"), "server:\n  port: invalid\n  forms:\n    submit_cache_limit: -1\n")
	defaults := Defaults()
	settings, err := Load(dir, defaults)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := settings.Int("server.port", 0), defaults.Int("server.port", 0); got != want {
		t.Fatalf("invalid server.port = %d, want default %d", got, want)
	}
	if got, want := settings.Int("server.forms.submit_cache_limit", 0), defaults.Int("server.forms.submit_cache_limit", 0); got != want {
		t.Fatalf("invalid submit cache limit = %d, want default %d", got, want)
	}
}

func TestSubmitCacheLimitZeroDisablesTheCap(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, filepath.Join(dir, "server.yml"), "server:\n  forms:\n    submit_cache_limit: 0\n")
	settings, err := Load(dir, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	if got := settings.Int("server.forms.submit_cache_limit", -1); got != 0 {
		t.Fatalf("submit cache limit = %d, want unlimited value 0", got)
	}
}

func TestDefaultHTTPPortUsesContainerOrUnusedRandomPort(t *testing.T) {
	if got := Defaults().Int("server.port", 0); pid.IsApplicationContainer() && got != 80 {
		t.Fatalf("application container configured default = %d, want 80", got)
	} else if !pid.IsApplicationContainer() && (got < 64000 || got > 64999) {
		t.Fatalf("host configured default = %d, want 64000-64999", got)
	}
	if pid.IsApplicationContainer() {
		if got := defaultHTTPPort(); got != 80 {
			t.Fatalf("application container default port = %d, want 80", got)
		}
		return
	}
	port := randomUnusedHTTPPort()
	if port < 64000 || port > 64999 {
		t.Fatalf("random port = %d, want 64000-64999", port)
	}
	listener, err := net.Listen("tcp", net.JoinHostPort("", strconv.Itoa(port)))
	if err != nil {
		t.Fatalf("selected port %d was not unused: %v", port, err)
	}
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestInitialPortOverrideIsPersisted(t *testing.T) {
	dir := t.TempDir()
	manager, err := NewManager(dir, Values{"server": map[string]any{"address": "[::]", "port": 64580}})
	if err != nil {
		t.Fatal(err)
	}
	manager.SetInitialPort(62001)
	settings, err := manager.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got := settings.Int("server.port", 0); got != 62001 {
		t.Fatalf("first-run port = %d, want 62001", got)
	}
	reloaded, err := manager.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got := reloaded.Int("server.port", 0); got != 62001 {
		t.Fatalf("persisted port = %d, want 62001", got)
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

func TestLoadReadsDropInSymlinksOutsideServerDirectoryWithoutChangingTarget(t *testing.T) {
	dir := t.TempDir()
	dropDir := filepath.Join(dir, "server.d")
	writeConfig(t, filepath.Join(dropDir, "target.yml"), "server:\n  port: 6123\n")
	if err := os.Symlink(filepath.Join(dropDir, "target.yml"), filepath.Join(dropDir, "10-inside.yml")); err != nil {
		t.Skipf("symlink creation is unavailable: %v", err)
	}
	external := filepath.Join(t.TempDir(), "external.yml")
	if err := os.WriteFile(external, []byte("server:\n  port: 6999\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(external, filepath.Join(dropDir, "zz-outside.yml")); err != nil {
		t.Fatal(err)
	}
	settings, err := Load(dir, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	if got := settings.Int("server.port", 0); got != 6999 {
		t.Fatalf("server.port = %d, want external symlink value 6999", got)
	}
	info, err := os.Stat(external)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0644 {
		t.Fatalf("drop-in target mode = %04o, want unchanged mode 0644", info.Mode().Perm())
	}
}

func TestLoadReadsSymlinkedServerFileAndServerDirectory(t *testing.T) {
	dir := t.TempDir()
	serverTarget := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(serverTarget, []byte("server:\n  port: 6001\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(serverTarget, filepath.Join(dir, "server.yml")); err != nil {
		t.Skipf("symlink creation is unavailable: %v", err)
	}
	dropTarget := t.TempDir()
	writeConfig(t, filepath.Join(dropTarget, "20-extra.yml"), "server:\n  port: 6002\n")
	if err := os.Symlink(dropTarget, filepath.Join(dir, "server.d")); err != nil {
		t.Skipf("directory symlink creation is unavailable: %v", err)
	}
	settings, err := Load(dir, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	if got := settings.Int("server.port", 0); got != 6002 {
		t.Fatalf("server.port = %d, want value from symlinked server.d", got)
	}
	info, err := os.Stat(serverTarget)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("server.yml target mode = %04o, want repaired mode 0600", info.Mode().Perm())
	}
}

func TestLoadCreatesDanglingServerConfigSymlinkTarget(t *testing.T) {
	dir := t.TempDir()
	external := t.TempDir()
	serverTarget := filepath.Join(external, "nested", "server.yml")
	serverIntermediate := filepath.Join(t.TempDir(), "server-link")
	if err := os.Symlink(serverTarget, serverIntermediate); err != nil {
		t.Skipf("symlink creation is unavailable: %v", err)
	}
	serverLink := filepath.Join(dir, "server.yml")
	if err := os.Symlink(serverIntermediate, serverLink); err != nil {
		t.Skipf("symlink creation is unavailable: %v", err)
	}
	dropTarget := filepath.Join(external, "drop-ins", "server.d")
	dropIntermediate := filepath.Join(t.TempDir(), "drop-link")
	if err := os.Symlink(dropTarget, dropIntermediate); err != nil {
		t.Skipf("directory symlink creation is unavailable: %v", err)
	}
	dropLink := filepath.Join(dir, "server.d")
	if err := os.Symlink(dropIntermediate, dropLink); err != nil {
		t.Skipf("directory symlink creation is unavailable: %v", err)
	}
	if _, err := Load(dir, Defaults()); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{serverTarget, dropTarget} {
		if info, err := os.Stat(path); err != nil || !info.IsDir() && !info.Mode().IsRegular() {
			t.Fatalf("dangling symlink target %s was not created: info=%v err=%v", path, info, err)
		}
	}
	if info, err := os.Stat(serverTarget); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("server target mode = %v, %v; want 0600", info, err)
	}
	for _, path := range []string{serverLink, dropLink} {
		if info, err := os.Lstat(path); err != nil || info.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("app path %s was replaced instead of preserving its symlink: %v, %v", path, info, err)
		}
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
	assetTarget := t.TempDir()
	if err := os.Symlink(assetTarget, filepath.Join(dir, "assets")); err != nil {
		t.Skipf("asset directory symlink creation is unavailable: %v", err)
	}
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
	asset := filepath.Join(assetTarget, "brand.txt")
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
