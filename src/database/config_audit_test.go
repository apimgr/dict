package database

import (
	"context"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
)

func TestRecordConfigUpdatedStoresNamesWithoutValues(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	if err := store.RecordConfigUpdated(context.Background(), "system", []string{
		"ssl.letsencrypt.dns.credentials.DNSUPDATE_TSIG_SECRET",
		"ssl.letsencrypt.dns.credentials.DNSUPDATE_TSIG_KEY",
	}); err != nil {
		t.Fatal(err)
	}
	var details string
	if err := store.Read(context.Background(), func(ctx context.Context, db *sql.DB) error {
		return db.QueryRowContext(ctx, `SELECT details FROM audit_log WHERE action = 'config.updated' ORDER BY id DESC LIMIT 1`).Scan(&details)
	}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(details, `"actor":"system"`) || !strings.Contains(details, "DNSUPDATE_TSIG_SECRET") || strings.Contains(details, "c2VjcmV0") {
		t.Fatalf("configuration audit details = %s", details)
	}
}
