package database

import (
	"context"
	"database/sql"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

func TestRecordAuditMirrorStoresAuditIDAndMetadata(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	if err := store.RecordAuditMirror(context.Background(), "01JHZX8M3K5N7P9R2T4V6W8XY", "scheduler", "scheduler.task_failed", "error", "", "task", "disk_check", json.RawMessage(`{"task_name":"disk_check"}`), false); err != nil {
		t.Fatal(err)
	}
	var level, category, action, targetType, targetID, details string
	var success int
	if err := store.Read(context.Background(), func(ctx context.Context, db *sql.DB) error {
		return db.QueryRowContext(ctx, `SELECT level, category, action, target_type, target_id, details, success FROM audit_log ORDER BY id DESC LIMIT 1`).Scan(&level, &category, &action, &targetType, &targetID, &details, &success)
	}); err != nil {
		t.Fatal(err)
	}
	if level != "error" || category != "scheduler" || action != "scheduler.task_failed" || targetType != "task" || targetID != "disk_check" || success != 0 || !strings.Contains(details, `"audit_id":"01JHZX8M3K5N7P9R2T4V6W8XY"`) {
		t.Fatalf("audit mirror = %s %s %s %s/%s success=%d details=%s", level, category, action, targetType, targetID, success, details)
	}
}
