package database

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestIsDatabaseEmptyForRestoreDoesNotCreateMissingSQLiteFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.db")
	empty, err := IsDatabaseEmptyForRestore(context.Background(), DatabaseOptions{Driver: "sqlite", URL: path})
	if err != nil || !empty {
		t.Fatalf("inspection result = (%t, %v); want empty", empty, err)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("inspection created or changed the missing SQLite path: %v", err)
	}
}
