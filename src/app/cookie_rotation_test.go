package app

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	auditlog "github.com/apimgr/dict/src/audit"
	"github.com/apimgr/dict/src/database"
)

func TestCookieSigningKeyRotatesWhenNinetyDaysOldAndKeepsPreviousKey(t *testing.T) {
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	ctx := context.Background()
	generated, err := store.InitializeGeneratedSecrets(ctx)
	if err != nil {
		t.Fatal(err)
	}
	oldKey := generated["cookie_signing_key"]
	auditPath := filepath.Join(t.TempDir(), "audit.log")
	logger, err := auditlog.Open(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, time.December, 28, 19, 0, 0, 0, time.UTC)
	oldUpdatedAt := now.Add(-cookieSigningKeyMaxAge).Add(-time.Second).Format(time.RFC3339)
	if err := store.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE app_secrets SET updated_at = ? WHERE name = ?`, oldUpdatedAt, "cookie_signing_key")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := runCookieSigningKeyRotation(ctx, store, nil, logger, now); err != nil {
		t.Fatal(err)
	}
	state, err := store.CookieSigningKeyState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if state.Current == oldKey || state.Previous != oldKey || state.PreviousUntil != now.Add(7*24*time.Hour).Format(time.RFC3339) || state.UpdatedAt != now.Format(time.RFC3339) {
		t.Fatal("due cookie key rotation did not retain the previous key for seven days")
	}
	auditContents, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(auditContents), `"event":"security.cookie_signing_key_rotated"`) || !strings.Contains(string(auditContents), `"source":"scheduler"`) || !strings.Contains(string(auditContents), `"reason":"scheduled 90-day rotation"`) || strings.Contains(string(auditContents), state.Current) || strings.Contains(string(auditContents), state.Previous) {
		t.Fatal("rotation audit event is incomplete or contains a signing key")
	}
	current := state.Current
	if err := runCookieSigningKeyRotation(ctx, store, nil, nil, now.Add(24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	state, err = store.CookieSigningKeyState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if state.Current != current || state.Previous != oldKey {
		t.Fatal("rotation ran again while the previous key remained valid")
	}
	if err := runCookieSigningKeyRotation(ctx, store, nil, nil, now.Add(8*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	state, err = store.CookieSigningKeyState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if state.Current != current || state.Previous != "" {
		t.Fatal("expired previous key was not retired without rotating a fresh key")
	}
}

func TestCookieSigningKeyWithUnparseableTimestampIsRotated(t *testing.T) {
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	ctx := context.Background()
	generated, err := store.InitializeGeneratedSecrets(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE app_secrets SET updated_at = ? WHERE name = ?`, "not a timestamp", "cookie_signing_key")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := runCookieSigningKeyRotation(ctx, store, nil, nil, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	state, err := store.CookieSigningKeyState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if state.Current == generated["cookie_signing_key"] || state.Previous != generated["cookie_signing_key"] {
		t.Fatal("an unparseable key age was not treated as due")
	}
}
