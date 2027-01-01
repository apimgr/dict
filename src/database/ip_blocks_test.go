package database

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"time"
)

func TestTemporaryIPBlocksPersistAndDropExpiredRowsOnLoad(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()

	ctx := context.Background()
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	block := IPBlock{
		IP: "192.0.2.10", Type: BlockTypeTemporary, Reason: "request flood",
		BlockedAt: now, ExpiresAt: timePointer(now.Add(time.Hour)), OffenseCount: 4,
	}
	if err := store.UpsertTemporaryIPBlock(ctx, block); err != nil {
		t.Fatal(err)
	}
	active, err := store.LoadTemporaryIPBlocks(ctx, now.Add(59*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if len(active) != 1 || active[0].IP != "192.0.2.10" || active[0].Reason != "request flood" || active[0].OffenseCount != 4 || !active[0].AutoBlocked {
		t.Fatalf("persisted active temporary IP blocks = %#v", active)
	}
	if active[0].ExpiresAt == nil || !active[0].ExpiresAt.Equal(now.Add(time.Hour)) {
		t.Fatalf("persisted expiry = %v, want %s", active[0].ExpiresAt, now.Add(time.Hour).Format(time.RFC3339))
	}

	active, err = store.LoadTemporaryIPBlocks(ctx, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if len(active) != 0 {
		t.Fatalf("expired temporary IP blocks remained active: %#v", active)
	}
	var rows int
	if err := store.Read(ctx, func(ctx context.Context, db *sql.DB) error {
		return db.QueryRowContext(ctx, `SELECT COUNT(*) FROM ip_blocks`).Scan(&rows)
	}); err != nil {
		t.Fatal(err)
	}
	if rows != 0 {
		t.Fatalf("expired IP block rows = %d, want 0", rows)
	}
}

func TestTemporaryIPBlockPersistenceRejectsPermanentAndNonHourBlocks(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	for _, block := range []IPBlock{
		{IP: "192.0.2.11", Type: BlockTypePermanent, Reason: "config entry", BlockedAt: now, OffenseCount: 0},
		{IP: "192.0.2.12", Type: BlockTypeTemporary, Reason: "request flood", BlockedAt: now, ExpiresAt: timePointer(now.Add(30 * time.Minute))},
	} {
		if err := store.UpsertTemporaryIPBlock(context.Background(), block); err == nil {
			t.Errorf("UpsertTemporaryIPBlock(%+v) succeeded", block)
		}
	}
}

func timePointer(value time.Time) *time.Time {
	return &value
}
