package database

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMirrorJournalTriggersCaptureBeforeAndAfterRows(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	mirror, err := openSQLiteMirror(filepath.Join(t.TempDir(), "db.cache.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mirror.Close() }()
	if err := mirror.EnsureSchema(ctx); err != nil {
		t.Fatal(err)
	}
	if err := mirror.EnsureSystemOwner(ctx); err != nil {
		t.Fatal(err)
	}
	if err := prepareMirror(ctx, mirror); err != nil {
		t.Fatal(err)
	}
	if _, err := mirror.write.ExecContext(ctx, `UPDATE mirror_control SET mode = 'degraded' WHERE id = 1`); err != nil {
		t.Fatal(err)
	}
	if _, err := mirror.write.ExecContext(ctx, `INSERT INTO app_secrets(name, value, updated_at) VALUES(?, ?, ?)`, "journal_test", "one", "2026-12-28T00:00:00Z"); err != nil {
		t.Fatal(err)
	}
	if _, err := mirror.write.ExecContext(ctx, `UPDATE app_secrets SET value = ?, updated_at = ? WHERE name = ?`, "two", "2026-12-28T00:00:01Z", "journal_test"); err != nil {
		t.Fatal(err)
	}
	var inserts, updates int
	if err := mirror.read.QueryRowContext(ctx, `SELECT COUNT(*) FROM mirror_journal WHERE table_name = 'srv_app_secrets' AND op = 'insert' AND base_row IS NULL`).Scan(&inserts); err != nil {
		t.Fatal(err)
	}
	if err := mirror.read.QueryRowContext(ctx, `SELECT COUNT(*) FROM mirror_journal WHERE table_name = 'srv_app_secrets' AND op = 'update' AND base_row IS NOT NULL`).Scan(&updates); err != nil {
		t.Fatal(err)
	}
	if inserts != 1 || updates != 1 {
		t.Fatalf("journal captured insert=%d update=%d; want one each", inserts, updates)
	}
}

func TestMirrorJournalEncodesBinaryRowsLosslessly(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	mirror, err := openSQLiteMirror(filepath.Join(t.TempDir(), "db.cache.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mirror.Close() }()
	if err := mirror.EnsureSchema(ctx); err != nil {
		t.Fatal(err)
	}
	if err := prepareMirror(ctx, mirror); err != nil {
		t.Fatal(err)
	}
	if _, err := mirror.write.ExecContext(ctx, `CREATE TABLE srv_binary_probe (id TEXT PRIMARY KEY, payload BLOB NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	trigger := mirrorTriggerSQL("mirror_journal_binary_probe_insert", "srv_binary_probe", []string{"id"}, []string{"id", "payload"}, "insert")
	if _, err := mirror.write.ExecContext(ctx, trigger); err != nil {
		t.Fatal(err)
	}
	if _, err := mirror.write.ExecContext(ctx, `UPDATE mirror_control SET mode = 'degraded' WHERE id = 1`); err != nil {
		t.Fatal(err)
	}
	want := []byte{0, 1, 127, 128, 255}
	if _, err := mirror.write.ExecContext(ctx, `INSERT INTO srv_binary_probe(id, payload) VALUES(?, ?)`, "row", want); err != nil {
		t.Fatal(err)
	}
	var encoded string
	if err := mirror.read.QueryRowContext(ctx, `SELECT row_data FROM mirror_journal WHERE table_name = 'srv_binary_probe'`).Scan(&encoded); err != nil {
		t.Fatal(err)
	}
	var row map[string]any
	if err := decodeMirrorJSON([]byte(encoded), &row); err != nil {
		t.Fatal(err)
	}
	got, ok := row["payload"].([]byte)
	if !ok || hex.EncodeToString(got) != hex.EncodeToString(want) {
		t.Fatalf("decoded payload = %v, want %v", row["payload"], want)
	}
}

func TestReplayMirrorJournalUsesRemoteWinsAndReportsBothTimes(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	remote, err := openSQLiteMirror(filepath.Join(t.TempDir(), "remote.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = remote.Close() }()
	local, err := openSQLiteMirror(filepath.Join(t.TempDir(), "db.cache.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = local.Close() }()
	if err := remote.EnsureSchema(ctx); err != nil {
		t.Fatal(err)
	}
	if err := local.EnsureSchema(ctx); err != nil {
		t.Fatal(err)
	}
	if err := prepareMirror(ctx, local); err != nil {
		t.Fatal(err)
	}
	baseAt := "2026-12-28T00:00:00Z"
	remoteAt := "2026-12-28T00:00:02Z"
	localAt := "2026-12-28T00:00:01Z"
	if _, err := remote.write.ExecContext(ctx, `INSERT INTO server_state(key, value, updated_at) VALUES(?, ?, ?)`, "mirror-probe", "remote", remoteAt); err != nil {
		t.Fatal(err)
	}
	if _, err := local.write.ExecContext(ctx, `INSERT INTO mirror_journal(table_name, row_key, op, row_data, base_updated_at, base_row, written_at) VALUES(?, ?, ?, ?, ?, ?, ?)`, "srv_server_state", `{"key":"mirror-probe"}`, "update", `{"key":"mirror-probe","value":"local","updated_at":"`+localAt+`"}`, baseAt, `{"key":"mirror-probe","value":"base","updated_at":"`+baseAt+`"}`, localAt); err != nil {
		t.Fatal(err)
	}
	var conflict MirrorConflict
	primary := &Store{write: remote.write, read: remote.read, remote: true, dialect: dialectLibSQL, writeTimeout: 30 * time.Second}
	store := &Store{write: remote.write, read: remote.read, remote: true, dialect: dialectLibSQL, writeTimeout: 30 * time.Second, primary: primary, mirror: local, mirrorConfig: MirrorOptions{OnConflict: func(value MirrorConflict) { conflict = value }}}
	count, err := store.replayMirrorJournal(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if count.Conflicts != 1 || count.Applied != 0 || count.AlreadyApplied != 0 {
		t.Fatalf("replay result = %#v, want one conflict", count)
	}
	if conflict.Table != "srv_server_state" || conflict.LocalUpdatedAt != localAt || conflict.RemoteUpdatedAt != remoteAt {
		t.Fatalf("conflict timestamps = %#v", conflict)
	}
	var value string
	if err := remote.read.QueryRowContext(ctx, `SELECT value FROM server_state WHERE key = ?`, "mirror-probe").Scan(&value); err != nil {
		t.Fatal(err)
	}
	if value != "remote" {
		t.Fatalf("remote value = %q, want remote winner", value)
	}
}

type mirrorTestCipher struct{}

func (mirrorTestCipher) Encrypt(_ context.Context, value string) (string, error) {
	return "enc:v1:" + base64.StdEncoding.EncodeToString([]byte(value)), nil
}

func (mirrorTestCipher) Decrypt(_ context.Context, value string) (string, error) {
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(value, "enc:v1:"))
	return string(decoded), err
}

func TestMirrorSecretAndJournalAreEncryptedBeforeCommit(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	mirror, err := openSQLiteMirror(filepath.Join(t.TempDir(), "db.cache.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mirror.Close() }()
	if err := mirror.EnsureSchema(ctx); err != nil {
		t.Fatal(err)
	}
	if err := mirror.EnsureSystemOwner(ctx); err != nil {
		t.Fatal(err)
	}
	if err := prepareMirror(ctx, mirror); err != nil {
		t.Fatal(err)
	}
	if _, err := mirror.write.ExecContext(ctx, `UPDATE mirror_control SET mode = 'degraded' WHERE id = 1`); err != nil {
		t.Fatal(err)
	}
	store := &Store{mirror: mirror, mirrorConfig: MirrorOptions{Cipher: mirrorTestCipher{}}}
	if err := mirror.writeWithTimeout(ctx, time.Second, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO app_secrets(name, value, updated_at) VALUES(?, ?, ?)`, "privacy_probe", "private-value", "2026-12-28T00:00:00Z"); err != nil {
			return err
		}
		return store.protectMirrorSecrets(ctx, tx)
	}); err != nil {
		t.Fatal(err)
	}
	var value string
	if err := mirror.read.QueryRowContext(ctx, `SELECT value FROM app_secrets WHERE name = ?`, "privacy_probe").Scan(&value); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(value, "enc:v1:") || strings.Contains(value, "private-value") {
		t.Fatalf("stored secret was not encrypted: %q", value)
	}
	var journal string
	if err := mirror.read.QueryRowContext(ctx, `SELECT group_concat(COALESCE(row_data, '') || COALESCE(base_row, '')) FROM mirror_journal WHERE table_name = 'srv_app_secrets'`).Scan(&journal); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(journal, "private-value") {
		t.Fatal("journal contains plaintext application secret")
	}
}

func TestInterruptedMirrorSyncRestoresPriorTableSnapshot(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	mirror, err := openSQLiteMirror(filepath.Join(t.TempDir(), "db.cache.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mirror.Close() }()
	if err := mirror.EnsureSchema(ctx); err != nil {
		t.Fatal(err)
	}
	if err := prepareMirror(ctx, mirror); err != nil {
		t.Fatal(err)
	}
	if _, err := mirror.write.ExecContext(ctx, `INSERT INTO server_state(key, value, updated_at) VALUES(?, ?, ?)`, "resume", "previous", "2026-12-28T00:00:00Z"); err != nil {
		t.Fatal(err)
	}
	if _, err := mirror.write.ExecContext(ctx, `UPDATE mirror_control SET mode = 'syncing', ready = 1 WHERE id = 1`); err != nil {
		t.Fatal(err)
	}
	if _, err := mirror.write.ExecContext(ctx, `CREATE TABLE srv_mirror_backup_server_state AS SELECT key, value, updated_at FROM srv_server_state`); err != nil {
		t.Fatal(err)
	}
	if _, err := mirror.write.ExecContext(ctx, `UPDATE server_state SET value = ? WHERE key = ?`, "partial", "resume"); err != nil {
		t.Fatal(err)
	}
	if err := recoverInterruptedMirrorSync(ctx, mirror); err != nil {
		t.Fatal(err)
	}
	var value, mode string
	if err := mirror.read.QueryRowContext(ctx, `SELECT value FROM server_state WHERE key = ?`, "resume").Scan(&value); err != nil {
		t.Fatal(err)
	}
	if err := mirror.read.QueryRowContext(ctx, `SELECT mode FROM mirror_control WHERE id = 1`).Scan(&mode); err != nil {
		t.Fatal(err)
	}
	if value != "previous" || mode != string(MirrorDegraded) {
		t.Fatalf("recovered value=%q mode=%q, want prior row in degraded mode", value, mode)
	}
}

func TestConnectionFailureClassifierRejectsQueryTimeouts(t *testing.T) {
	if isConnectionFailure(context.DeadlineExceeded) {
		t.Fatal("query timeout classified as a connection failure")
	}
	if !isConnectionFailure(&net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}) {
		t.Fatal("network connection failure was not recognized")
	}
	if isConnectionFailure(errors.New("query timeout while scanning rows")) {
		t.Fatal("query timeout text classified as a connection failure")
	}
}

func TestMirrorTableInventoryIncludesStandardServerSchemaExceptRateLimits(t *testing.T) {
	want := []string{"app_secrets", "server_state", "audit_log", "scheduler_tasks", "scheduler_history", "update_check_state", "backups", "owners", "api_tokens", "token_view_nonces", "captcha_challenges", "security_reports", "security_thanks", "security_pgp_key_metadata"}
	got := make(map[string]bool, len(mirrorTables))
	for _, table := range mirrorTables {
		got[table.name] = true
	}
	for _, name := range want {
		if !got[name] {
			t.Errorf("mirror table inventory is missing %q", name)
		}
	}
	if got["rate_limits"] {
		t.Fatal("rate_limits must not be mirrored")
	}
}
