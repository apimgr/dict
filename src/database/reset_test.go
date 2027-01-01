package database

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"testing"
)

func TestReadAndResetSpecVersion(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "db")
	options := DatabaseOptions{Driver: "sqlite", Directory: directory}
	versionValue := "202701010029"
	version, exists, err := ReadSpecVersion(context.Background(), options)
	if err != nil || exists || version != "" {
		t.Fatalf("initial specification state = %q, %t, %v", version, exists, err)
	}
	store, err := OpenSQLite(filepath.Join(directory, "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.RecordSpecVersion(context.Background(), versionValue); err != nil {
		_ = store.Close()
		t.Fatal(err)
	}
	if _, err := store.write.ExecContext(context.Background(), `CREATE TABLE operator_table (id INTEGER PRIMARY KEY, value TEXT NOT NULL)`); err != nil {
		_ = store.Close()
		t.Fatal(err)
	}
	if _, err := store.write.ExecContext(context.Background(), `INSERT INTO operator_table(value) VALUES('keep')`); err != nil {
		_ = store.Close()
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	version, exists, err = ReadSpecVersion(context.Background(), options)
	if err != nil || !exists || version != versionValue {
		t.Fatalf("recorded specification state = %q, %t, %v", version, exists, err)
	}
	if err := ResetDatabase(context.Background(), options); err != nil {
		t.Fatal(err)
	}
	resetDB, err := sql.Open("sqlite", filepath.Join(directory, "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resetDB.Close() }()
	var preserved string
	if err := resetDB.QueryRowContext(context.Background(), `SELECT value FROM operator_table`).Scan(&preserved); err != nil || preserved != "keep" {
		t.Fatalf("operator table was not preserved: %q, %v", preserved, err)
	}
	var tableCount int
	if err := resetDB.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'server_state'`).Scan(&tableCount); err != nil || tableCount != 0 {
		t.Fatalf("server_state table was not removed: %d, %v", tableCount, err)
	}
	version, exists, err = ReadSpecVersion(context.Background(), options)
	if err != nil || exists || version != "" {
		t.Fatalf("reset specification state = %q, %t, %v", version, exists, err)
	}
}

func TestReadSpecVersionIgnoresSQLiteFileWithoutApplicationTables(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "db")
	if err := os.MkdirAll(directory, 0700); err != nil {
		t.Fatal(err)
	}
	databasePath := filepath.Join(directory, "server.db")
	operatorDB, err := sql.Open("sqlite", databasePath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := operatorDB.ExecContext(context.Background(), `CREATE TABLE operator_table (id INTEGER PRIMARY KEY)`); err != nil {
		_ = operatorDB.Close()
		t.Fatal(err)
	}
	if err := operatorDB.Close(); err != nil {
		t.Fatal(err)
	}
	version, exists, err := ReadSpecVersion(context.Background(), DatabaseOptions{Driver: "sqlite", Directory: directory})
	if err != nil || exists || version != "" {
		t.Fatalf("operator-only SQLite file state = %q, %t, %v", version, exists, err)
	}
}

func TestReadAndResetSymlinkedSQLiteDatabase(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "external", "server.db")
	if err := os.MkdirAll(filepath.Dir(target), 0700); err != nil {
		t.Fatal(err)
	}
	store, err := OpenSQLite(target, 2)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.RecordSpecVersion(context.Background(), "202701010041"); err != nil {
		_ = store.Close()
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "server.db")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("cannot create symlink: %v", err)
	}
	options := DatabaseOptions{Driver: "sqlite", URL: link, Directory: root}
	version, exists, err := ReadSpecVersion(context.Background(), options)
	if err != nil || !exists || version != "202701010041" {
		t.Fatalf("symlinked specification state = %q, %t, %v", version, exists, err)
	}
	if err := ResetDatabase(context.Background(), options); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Lstat(link); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("database symlink was replaced: %v", err)
	}
	if _, err := os.Lstat(target); !os.IsNotExist(err) {
		t.Fatalf("linked database target was not removed: %v", err)
	}
}
