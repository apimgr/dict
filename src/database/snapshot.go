package database

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// SnapshotSQLite writes a consistent SQLite snapshot, including committed WAL data.
func (s *Store) SnapshotSQLite(ctx context.Context, destination string) error {
	if s == nil || s.write == nil || s.remote || s.dialect != dialectSQLite {
		return errors.New("SQLite snapshot requires a local SQLite database")
	}
	if destination == "" || !filepath.IsAbs(destination) {
		return errors.New("SQLite snapshot path must be absolute")
	}
	if filepath.Clean(destination) == filepath.Clean(s.path) {
		return errors.New("SQLite snapshot cannot replace the live database")
	}
	if err := os.MkdirAll(filepath.Dir(destination), 0700); err != nil {
		return fmt.Errorf("create SQLite snapshot directory: %w", err)
	}
	if _, err := os.Lstat(destination); err == nil {
		return errors.New("SQLite snapshot destination already exists")
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect SQLite snapshot destination: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, err := s.write.ExecContext(ctx, "VACUUM INTO ?", destination); err != nil {
		return fmt.Errorf("create consistent SQLite snapshot: %w", err)
	}
	if err := os.Chmod(destination, 0600); err != nil {
		return fmt.Errorf("secure SQLite snapshot: %w", err)
	}
	return nil
}
