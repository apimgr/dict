package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRecordAndRemoveSpecVersion(t *testing.T) {
	directory := t.TempDir()
	serverPath := filepath.Join(directory, "server.yml")
	manager, err := NewManager(directory, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.RecordSpecVersion("202701010041"); err != nil {
		t.Fatal(err)
	}
	settings, err := LoadReadOnly(directory, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	if got := settings.String("server.spec_version", ""); got != "202701010041" {
		t.Fatalf("recorded specification version = %q", got)
	}
	if err := manager.RemoveSpecVersion(); err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(serverPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(contents), "spec_version") {
		t.Fatalf("server.yml still contains specification version: %s", contents)
	}
}

func TestReadOnlyLoadsSpecVersionAlongsideOtherSettings(t *testing.T) {
	directory := t.TempDir()
	contents := "server:\n  spec_version: 202701010244\nnotify:\n  email:\n    events: []\ncontact:\n  admin:\n    email: \"\"\n"
	if err := os.WriteFile(filepath.Join(directory, "server.yml"), []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	settings, err := LoadReadOnly(directory, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	if got := settings.String("server.spec_version", ""); got != "202701010244" {
		t.Fatalf("read-only spec version = %q", got)
	}
}

func TestSpecVersionWritesThroughServerConfigSymlink(t *testing.T) {
	directory := t.TempDir()
	targetDirectory := t.TempDir()
	target := filepath.Join(targetDirectory, "server.yml")
	link := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(target, []byte("server:\n  port: 8080\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("cannot create symlink: %v", err)
	}
	manager, err := NewManager(directory, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.RecordSpecVersion("202701010041"); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Lstat(link); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("server.yml symlink was replaced: %v", err)
	}
	settings, err := LoadReadOnly(directory, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	if got := settings.String("server.spec_version", ""); got != "202701010041" {
		t.Fatalf("symlinked spec version = %q", got)
	}
	if err := manager.RemoveSpecVersion(); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Lstat(link); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("server.yml symlink was replaced while removing the record: %v", err)
	}
}

func TestResetConnectionSettingsKeepOnlyConfiguredDatabaseValues(t *testing.T) {
	directory := t.TempDir()
	if err := os.WriteFile(filepath.Join(directory, "server.yml"), []byte("db:\n  driver: postgres\n  url: ${DATABASE_URL}\n  password: ${DB_PASSWORD}\nserver:\n  port: 8080\n"), 0600); err != nil {
		t.Fatal(err)
	}
	connections, err := ReadResetConnectionSettings(directory, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteResetConnectionSettings(directory, connections); err != nil {
		t.Fatal(err)
	}
	server, err := os.ReadFile(filepath.Join(directory, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if got := string(server); got != "db:\n    driver: postgres\n    url: ${DATABASE_URL}\nserver:\n    spec_version: 0\n" {
		t.Fatalf("reset server configuration = %q", got)
	}
	secrets, err := os.ReadFile(filepath.Join(directory, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if got := string(secrets); got != "db:\n    password: ${DB_PASSWORD}\n" {
		t.Fatalf("reset secrets configuration = %q", got)
	}
	if err := CompleteResetConnectionSettings(directory, connections, "202701010244"); err != nil {
		t.Fatal(err)
	}
	server, err = os.ReadFile(filepath.Join(directory, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if got := string(server); got != "db:\n    driver: postgres\n    url: ${DATABASE_URL}\nserver:\n    spec_version: \"202701010244\"\n" {
		t.Fatalf("completed reset server configuration = %q", got)
	}
	if _, err := os.Lstat(filepath.Join(directory, "server.yml.bak")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("reset created a backup instead of completing atomically: %v", err)
	}
}

func TestResetConnectionSettingsPreserveInitOnlyDatabaseURLWithoutSavedFiles(t *testing.T) {
	t.Setenv("DATABASE_URL", "postgres://db.example.test/dict")
	connections, err := ReadResetConnectionSettings(t.TempDir(), Defaults())
	if err != nil {
		t.Fatal(err)
	}
	if got := connections.String("db.url", ""); got != "postgres://db.example.test/dict" {
		t.Fatalf("reset database URL from init-only environment = %q", got)
	}
}
