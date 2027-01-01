package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	sqlite "modernc.org/sqlite"
)

// VerifySQLiteIntegrity checks an existing SQLite file without changing its schema.
func VerifySQLiteIntegrity(ctx context.Context, path string) error {
	if !filepath.IsAbs(path) {
		return errors.New("SQLite integrity check path must be absolute")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("inspect SQLite file: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("SQLite integrity check path is not a regular file")
	}
	dsn := sqliteDSN(path, "mode=ro&_pragma=query_only(1)")
	connector, err := sqlite.NewConnector(dsn)
	if err != nil {
		return fmt.Errorf("configure SQLite integrity check: %w", err)
	}
	db := sql.OpenDB(connector)
	defer func() { _ = db.Close() }()
	if err := db.PingContext(ctx); err != nil {
		return fmt.Errorf("open SQLite file for integrity check: %w", err)
	}
	var result string
	if err := db.QueryRowContext(ctx, "PRAGMA integrity_check").Scan(&result); err != nil {
		return fmt.Errorf("run SQLite integrity check: %w", err)
	}
	if result != "ok" {
		return fmt.Errorf("SQLite integrity check failed: %s", result)
	}
	return nil
}
