package database

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
)

func TestSnapshotSQLiteIncludesCommittedWALState(t *testing.T) {
	ctx := context.Background()
	databasePath := filepath.Join(t.TempDir(), "server.db")
	store, err := OpenSQLite(databasePath, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	if err := store.SetSecret(ctx, "snapshot_test", "committed-value"); err != nil {
		t.Fatal(err)
	}
	snapshotPath := filepath.Join(t.TempDir(), "snapshot.db")
	if err := store.SnapshotSQLite(ctx, snapshotPath); err != nil {
		t.Fatalf("SnapshotSQLite() error = %v", err)
	}
	reader, err := sql.Open("sqlite", snapshotPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reader.Close() }()
	var value string
	if err := reader.QueryRowContext(ctx, `SELECT value FROM app_secrets WHERE name = ?`, "snapshot_test").Scan(&value); err != nil {
		t.Fatal(err)
	}
	if value != "committed-value" {
		t.Fatalf("snapshot value = %q, want committed-value", value)
	}
}

func TestExportApplicationSecretsIncludesEveryRow(t *testing.T) {
	ctx := context.Background()
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	for name, value := range map[string]string{"installation_secret": "install", "cookie_signing_key_previous": "previous"} {
		if err := store.SetSecret(ctx, name, value); err != nil {
			t.Fatal(err)
		}
	}
	secrets, err := store.ExportApplicationSecrets(ctx)
	if err != nil {
		t.Fatalf("ExportApplicationSecrets() error = %v", err)
	}
	if len(secrets) < 2 || secrets["installation_secret"].Value != "install" || secrets["cookie_signing_key_previous"].Value != "previous" {
		t.Fatalf("exported secrets do not include all inserted rows: %#v", secrets)
	}
}

func TestRestoreApplicationSecretsReplacesRowsAndCanRequireEmptyStore(t *testing.T) {
	ctx := context.Background()
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	if err := store.SetSecret(ctx, "installation_secret", "live-value"); err != nil {
		t.Fatal(err)
	}
	archived := map[string]ApplicationSecret{
		"installation_secret": {Name: "installation_secret", Value: "archived-value", UpdatedAt: "2026-12-28T00:00:00Z"},
		"cookie_signing_key":  {Name: "cookie_signing_key", Value: "archived-cookie", UpdatedAt: "2026-12-28T00:00:00Z"},
	}
	if err := store.RestoreApplicationSecrets(ctx, archived, true); err != nil {
		t.Fatal(err)
	}
	secrets, err := store.ExportApplicationSecrets(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if secrets["installation_secret"].Value != "live-value" || secrets["cookie_signing_key"].Value != "" {
		t.Fatalf("only-if-empty restore changed live rows: %#v", secrets)
	}
	if err := store.RestoreApplicationSecrets(ctx, archived, false); err != nil {
		t.Fatal(err)
	}
	secrets, err = store.ExportApplicationSecrets(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if secrets["installation_secret"].Value != "archived-value" || secrets["cookie_signing_key"].Value != "archived-cookie" {
		t.Fatalf("restore did not replace archived rows: %#v", secrets)
	}
}
