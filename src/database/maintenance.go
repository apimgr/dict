package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"
)

type MaintenanceCounts struct {
	Owners              int64
	Resources           int64
	ActiveTokens        int64
	OpenSecurityReports int64
	ComplianceEvents30d int64
	LastBackup          sql.NullInt64
}

func (s *Store) RecordBackup(ctx context.Context, filename, path string, size int64, kind, checksum string) error {
	filename = strings.TrimSpace(filename)
	if filename == "" || filepath.Base(filename) != filename || !filepath.IsAbs(path) || filepath.Base(path) != filename || size <= 0 {
		return errors.New("backup metadata requires a filename, absolute path, and positive size")
	}
	if kind == "" {
		kind = "manual"
	}
	if kind != "manual" && kind != "auto" && kind != "pre_update" {
		return errors.New("backup metadata type is invalid")
	}
	return s.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO backups(filename, filepath, size_bytes, type, checksum) VALUES(?, ?, ?, ?, ?) ON CONFLICT(filename) DO UPDATE SET filepath = excluded.filepath, size_bytes = excluded.size_bytes, type = excluded.type, created_at = strftime('%s', 'now'), checksum = excluded.checksum`, filename, path, size, kind, checksum)
		return err
	})
}

func (s *Store) LoadMaintenanceCounts(ctx context.Context, now time.Time) (MaintenanceCounts, error) {
	counts := MaintenanceCounts{}
	err := s.Read(ctx, func(ctx context.Context, db *sql.DB) error {
		queries := []struct {
			query string
			dest  *int64
			args  []any
		}{
			{query: `SELECT COUNT(*) FROM owners WHERE id <> 'system'`, dest: &counts.Owners},
			{query: `SELECT COUNT(*) FROM api_tokens WHERE revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)`, dest: &counts.ActiveTokens, args: []any{now.Unix()}},
			{query: `SELECT COUNT(*) FROM security_reports WHERE closed_at IS NULL`, dest: &counts.OpenSecurityReports},
			{query: `SELECT COUNT(*) FROM audit_log WHERE category = 'compliance' AND timestamp >= ?`, dest: &counts.ComplianceEvents30d, args: []any{now.Add(-30 * 24 * time.Hour).Unix()}},
		}
		for _, item := range queries {
			if err := db.QueryRowContext(ctx, item.query, item.args...).Scan(item.dest); err != nil {
				return err
			}
		}
		return db.QueryRowContext(ctx, `SELECT MAX(created_at) FROM backups`).Scan(&counts.LastBackup)
	})
	if err != nil {
		return MaintenanceCounts{}, fmt.Errorf("load maintenance counts: %w", err)
	}
	return counts, nil
}
