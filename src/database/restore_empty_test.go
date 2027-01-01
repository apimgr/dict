package database

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
)

func TestIsEmptyForRestoreIgnoresServerRowsAndDetectsUserRows(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	ctx := context.Background()
	if empty, err := store.IsEmptyForRestore(ctx); err != nil || !empty {
		t.Fatalf("new server database empty = %t, %v; want true, nil", empty, err)
	}
	if err := store.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO server_state(key, value) VALUES('seed', 'ready')`); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO app_secrets(name, value, updated_at) VALUES('installation_secret', 'enc:v1:ciphertext', '2026-12-28T00:00:00Z')`); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO rate_limits(key, count) VALUES('read:all', 1)`); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO audit_log(category, action) VALUES('server', 'started')`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if empty, err := store.IsEmptyForRestore(ctx); err != nil || !empty {
		t.Fatalf("database with only server-managed rows empty = %t, %v; want true, nil", empty, err)
	}
	if err := store.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO owners(id) VALUES('user-owner')`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if empty, err := store.IsEmptyForRestore(ctx); err != nil || empty {
		t.Fatalf("database with a user owner empty = %t, %v; want false, nil", empty, err)
	}
}

func TestIsEmptyForRestoreCountsSystemLinkedTokens(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	ctx := context.Background()
	if err := store.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO api_tokens(id, owner_id, kind, name, scope, token_hash, token_prefix, token_last4, token_enc) VALUES('token-linked', 'system', 'linked', 'automation', 'read', 'hash-linked', 'tok_prefix', 'last', 'ciphertext')`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if empty, err := store.IsEmptyForRestore(ctx); err != nil || empty {
		t.Fatalf("database with a linked token empty = %t, %v; want false, nil", empty, err)
	}
}
