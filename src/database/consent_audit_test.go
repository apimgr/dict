package database

import (
	"context"
	"database/sql"
	"encoding/json"
	"path/filepath"
	"testing"
)

func TestConsentAuditStoresPolicyAndOwnerActorWithoutTouchingToken(t *testing.T) {
	ctx := context.Background()
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	issued, err := store.CreateOwnerToken(ctx, []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	ownerID, valid, err := store.ConsentOwnerID(ctx, issued.Value)
	if err != nil || !valid || ownerID != issued.OwnerID {
		t.Fatalf("consent owner lookup = %q, %t, %v", ownerID, valid, err)
	}
	if err := store.Read(ctx, func(ctx context.Context, db *sql.DB) error {
		var lastUsed sql.NullInt64
		if err := db.QueryRowContext(ctx, `SELECT last_used_at FROM api_tokens WHERE id = ?`, issued.ID).Scan(&lastUsed); err != nil {
			return err
		}
		if lastUsed.Valid {
			t.Fatal("consent owner lookup updated token last-used time")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	value := ConsentAuditValue{Essential: true, Preferences: true, Analytics: false}
	if err := store.RecordConsentAudit(ctx, value, "2.1", ownerID, "203.0.113.7"); err != nil {
		t.Fatal(err)
	}
	if err := store.Read(ctx, func(ctx context.Context, db *sql.DB) error {
		var category, action, actorIP, targetType, targetID, raw string
		if err := db.QueryRowContext(ctx, `SELECT category, action, actor_ip, target_type, target_id, details FROM audit_log WHERE action = 'compliance.consent_updated'`).Scan(&category, &action, &actorIP, &targetType, &targetID, &raw); err != nil {
			return err
		}
		var details map[string]any
		if err := json.Unmarshal([]byte(raw), &details); err != nil {
			return err
		}
		actor, ok := details["actor"].(map[string]any)
		if category != "compliance" || action != "compliance.consent_updated" || actorIP != "203.0.113.7" || targetType != "owner" || targetID != ownerID || !ok || actor["type"] != "owner" || actor["id"] != ownerID || details["policy_version"] != "2.1" {
			t.Fatalf("consent audit record is incomplete: %s %s %s %s %s %s", category, action, actorIP, targetType, targetID, raw)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordConsentAudit(ctx, ConsentAuditValue{Essential: true}, "2.1", "system", "203.0.113.7"); err != nil {
		t.Fatal(err)
	}
	if err := store.Read(ctx, func(ctx context.Context, db *sql.DB) error {
		var targetType, targetID, raw string
		if err := db.QueryRowContext(ctx, `SELECT target_type, target_id, details FROM audit_log WHERE action = 'compliance.consent_updated' AND target_type = 'visitor'`).Scan(&targetType, &targetID, &raw); err != nil {
			return err
		}
		var details map[string]any
		if err := json.Unmarshal([]byte(raw), &details); err != nil {
			return err
		}
		actor, ok := details["actor"].(map[string]any)
		if targetType != "visitor" || targetID != "" || !ok || actor["type"] != "operator" {
			t.Fatalf("operator consent mirror has invalid identity: %s %s %s", targetType, targetID, raw)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
