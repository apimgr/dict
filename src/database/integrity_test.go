package database

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"testing"
)

func TestVerifySQLiteIntegrity(t *testing.T) {
	path := filepath.Join(t.TempDir(), "valid.db")
	store, err := OpenSQLite(path, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if err := VerifySQLiteIntegrity(context.Background(), path); err != nil {
		t.Fatalf("valid SQLite file failed integrity check: %v", err)
	}
	corruptPath := filepath.Join(t.TempDir(), "corrupt.db")
	if err := os.WriteFile(corruptPath, []byte("not a SQLite database"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := VerifySQLiteIntegrity(context.Background(), corruptPath); err == nil {
		t.Fatal("corrupt SQLite file passed integrity check")
	}
}

func TestSeedTableOrderPlacesReferencedTablesFirst(t *testing.T) {
	path := filepath.Join(t.TempDir(), "seed.db")
	store, err := OpenSQLite(path, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	source, err := sql.Open("sqlite", sqliteDSN(path, "mode=ro&_pragma=query_only(1)"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = source.Close() }()
	order, err := seedTableOrder(context.Background(), source, []string{"api_tokens", "owners"})
	if err != nil {
		t.Fatal(err)
	}
	if len(order) != 2 || order[0] != "owners" || order[1] != "api_tokens" {
		t.Fatalf("seed table order = %v", order)
	}
}

func TestSeedFromSQLiteCopiesRowsIntoEmptyRemoteStore(t *testing.T) {
	ctx := context.Background()
	sourcePath := filepath.Join(t.TempDir(), "source.db")
	source, err := OpenSQLite(sourcePath, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := source.SetSecret(ctx, "installation_secret", "archived-installation-secret"); err != nil {
		t.Fatal(err)
	}
	if err := source.Close(); err != nil {
		t.Fatal(err)
	}
	destinationPath := filepath.Join(t.TempDir(), "destination.db")
	destinationSchema, err := OpenSQLite(destinationPath, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := destinationSchema.Close(); err != nil {
		t.Fatal(err)
	}
	handle, err := sql.Open("sqlite", sqliteDSN(destinationPath, "_pragma=foreign_keys(1)"))
	if err != nil {
		t.Fatal(err)
	}
	destination := &Store{write: handle, read: handle, dialect: dialectSQLite, remote: true}
	if err := destination.EnsureSystemOwner(ctx); err != nil {
		t.Fatal(err)
	}
	if err := destination.SeedFromSQLite(ctx, sourcePath, false); err != nil {
		t.Fatalf("SeedFromSQLite() error = %v", err)
	}
	secrets, err := destination.ExportApplicationSecrets(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if secrets["installation_secret"].Value != "archived-installation-secret" {
		t.Fatalf("seeded installation secret = %#v", secrets["installation_secret"])
	}
	if err := destination.Close(); err != nil {
		t.Fatal(err)
	}
}
