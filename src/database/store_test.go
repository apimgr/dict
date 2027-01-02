package database

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

type writeMetricsProbe struct {
	waits       int
	busy        int
	total       time.Duration
	queries     int
	queryErrors int
	lastTable   string
}

func (probe *writeMetricsProbe) DatabaseQuery(_ string, table string, _ time.Duration, errorType string) {
	probe.queries++
	probe.lastTable = table
	if errorType != "" {
		probe.queryErrors++
	}
}

func (probe *writeMetricsProbe) DatabaseQueryError(_ string, errorType string) {
	probe.queryErrors++
	probe.lastTable = errorType
}

func (probe *writeMetricsProbe) DatabaseWriteWait(wait time.Duration) {
	probe.waits++
	probe.total += wait
}

func (probe *writeMetricsProbe) DatabaseBusyRetry() { probe.busy++ }

func TestWriteMetricsObserverMeasuresSQLiteAcquisition(t *testing.T) {
	for _, test := range []struct {
		query, operation, table string
	}{
		{`INSERT INTO app_secrets(name, value) VALUES(?, ?)`, "insert", "app_secrets"},
		{`SELECT value FROM app_secrets WHERE name = ?`, "select", "app_secrets"},
		{`UPDATE "api_tokens" SET revoked_at = ?`, "update", "api_tokens"},
		{`DELETE FROM scheduler_history WHERE task_id = ?`, "delete", "scheduler_history"},
	} {
		operation, table, ok := queryIdentity(test.query)
		if !ok || operation != test.operation || table != test.table {
			t.Errorf("query identity for %q = (%q, %q, %v)", test.query, operation, table, ok)
		}
	}
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	}()
	probe := &writeMetricsProbe{}
	store.SetWriteMetricsObserver(probe)
	if err := store.SetSecret(context.Background(), "write_metrics_probe", "value"); err != nil {
		t.Fatal(err)
	}
	if err := store.Read(context.Background(), func(ctx context.Context, db *sql.DB) error {
		_, err := db.QueryContext(ctx, `SELECT value FROM missing_metrics_table`)
		return err
	}); err == nil {
		t.Fatal("query for missing table unexpectedly succeeded")
	}
	if probe.waits == 0 || probe.total < 0 || probe.busy != 0 || probe.queries == 0 || probe.queryErrors == 0 || probe.lastTable != "missing_metrics_table" {
		t.Fatalf("database metrics = %+v, want query errors and measured write acquisition", probe)
	}
}

func TestOpenSQLiteCreatesPrivateWALStoreAndStableSecret(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db", "server.db")
	store, err := OpenSQLite(path, 4)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	}()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("database permissions = %04o, want 0600", info.Mode().Perm())
	}
	first, err := store.GetOrCreateSecret(context.Background(), "installation_secret")
	if err != nil {
		t.Fatal(err)
	}
	second, err := store.GetOrCreateSecret(context.Background(), "installation_secret")
	if err != nil {
		t.Fatal(err)
	}
	if first == "" || first != second {
		t.Fatalf("secret was not stable across reads")
	}
	if err := store.Read(context.Background(), func(ctx context.Context, db *sql.DB) error {
		_, err := db.ExecContext(ctx, `DELETE FROM app_secrets`)
		return err
	}); err == nil {
		t.Fatal("query-only read handle allowed a write")
	}
}

func TestInitializeGeneratedSecretsCreatesAllMissingRowsAtomically(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 4)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()

	ctx := context.Background()
	first, err := store.InitializeGeneratedSecrets(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(first) != 3 {
		t.Fatalf("generated secret count = %d, want 3", len(first))
	}
	for _, name := range []string{"installation_secret", "cookie_signing_key", "csrf_token_secret"} {
		decoded, decodeErr := base64.RawStdEncoding.DecodeString(first[name])
		if decodeErr != nil || len(decoded) != 32 {
			t.Fatalf("generated %s has invalid length", name)
		}
	}
	if err := store.SetSecret(ctx, "installation_secret", "preserved-value"); err != nil {
		t.Fatal(err)
	}
	second, err := store.InitializeGeneratedSecrets(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if second["installation_secret"] != "preserved-value" || second["cookie_signing_key"] != first["cookie_signing_key"] || second["csrf_token_secret"] != first["csrf_token_secret"] {
		t.Fatal("initialization replaced an existing generated secret")
	}
	var count int
	if err := store.Read(ctx, func(ctx context.Context, db *sql.DB) error {
		return db.QueryRowContext(ctx, `SELECT COUNT(*) FROM app_secrets WHERE name IN ('installation_secret', 'cookie_signing_key', 'csrf_token_secret')`).Scan(&count)
	}); err != nil {
		t.Fatal(err)
	}
	if count != 3 {
		t.Fatalf("generated rows = %d, want 3", count)
	}
}

func TestCookieSigningKeyRotationRetainsAndRetiresPreviousKey(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	ctx := context.Background()
	initial, err := store.InitializeGeneratedSecrets(ctx)
	if err != nil {
		t.Fatal(err)
	}
	rotated := base64.RawStdEncoding.EncodeToString([]byte(strings.Repeat("n", 32)))
	rotatedAt := time.Date(2026, time.December, 28, 18, 30, 0, 0, time.UTC)
	if err := store.RotateCookieSigningKey(ctx, rotated, rotatedAt); err != nil {
		t.Fatal("rotate cookie signing key:", err)
	}
	state, err := store.CookieSigningKeyState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if state.Current != rotated || state.Previous != initial["cookie_signing_key"] || state.PreviousUntil != rotatedAt.Add(7*24*time.Hour).Format(time.RFC3339) || state.UpdatedAt != rotatedAt.Format(time.RFC3339) {
		t.Fatal("rotation did not atomically retain the previous key and canonical timestamps")
	}
	if err := store.RotateCookieSigningKey(ctx, base64.RawStdEncoding.EncodeToString([]byte(strings.Repeat("m", 32))), rotatedAt.Add(90*24*time.Hour)); !errors.Is(err, ErrCookieKeyRotationPending) {
		t.Fatalf("second rotation during the grace period error = %v", err)
	}
	if err := store.RetireExpiredCookieSigningKey(ctx, rotatedAt.Add(7*24*time.Hour)); err != nil {
		t.Fatal("retire expired cookie signing key:", err)
	}
	state, err = store.CookieSigningKeyState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if state.Previous != "" || state.PreviousUntil != nil {
		t.Fatal("expired previous cookie signing key rows were not removed")
	}
	second := base64.RawStdEncoding.EncodeToString([]byte(strings.Repeat("m", 32)))
	if err := store.RotateCookieSigningKey(ctx, second, rotatedAt.Add(90*24*time.Hour)); err != nil {
		t.Fatal("rotation after grace period:", err)
	}
}

func TestCookieSigningKeyRotationRollsBackBothRowsOnFailure(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	ctx := context.Background()
	initial, err := store.InitializeGeneratedSecrets(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `CREATE TRIGGER fail_cookie_key_update BEFORE UPDATE OF value ON app_secrets WHEN OLD.name = 'cookie_signing_key' BEGIN SELECT RAISE(ABORT, 'fixture failure'); END`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	next := base64.RawStdEncoding.EncodeToString([]byte(strings.Repeat("r", 32)))
	if err := store.RotateCookieSigningKey(ctx, next, time.Now().UTC()); err == nil {
		t.Fatal("rotation succeeded despite the injected current-row update failure")
	}
	state, err := store.CookieSigningKeyState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if state.Current != initial["cookie_signing_key"] || state.Previous != "" || state.PreviousUntil != nil {
		t.Fatal("failed rotation left a partial previous key or changed the current key")
	}
}

func TestApplicationSecretCanBeUpdatedAndCleared(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	ctx := context.Background()
	if err := store.SetSecret(ctx, "dns_validated_at", "2026-12-24T03:00:00Z"); err != nil {
		t.Fatal(err)
	}
	var value string
	if err := store.Read(ctx, func(ctx context.Context, db *sql.DB) error {
		return db.QueryRowContext(ctx, `SELECT value FROM app_secrets WHERE name = ?`, "dns_validated_at").Scan(&value)
	}); err != nil {
		t.Fatal(err)
	}
	if value != "2026-12-24T03:00:00Z" {
		t.Fatalf("stored validation time = %q", value)
	}
	if err := store.DeleteSecret(ctx, "dns_validated_at"); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := store.Read(ctx, func(ctx context.Context, db *sql.DB) error {
		return db.QueryRowContext(ctx, `SELECT COUNT(*) FROM app_secrets WHERE name = ?`, "dns_validated_at").Scan(&count)
	}); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("remaining DNS validation records = %d", count)
	}
}

func TestHealthCheckQueriesBothHandles(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	}()
	if err := store.HealthCheck(context.Background()); err != nil {
		t.Fatalf("healthy store probe failed: %v", err)
	}
	statistics := store.PoolStats()
	if statistics.Writer.MaxOpenConnections != 1 || statistics.Reader.MaxOpenConnections != 2 {
		t.Fatalf("pool connection limits = %#v", statistics)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := store.HealthCheck(ctx); err == nil {
		t.Fatal("health probe ignored a canceled context")
	}
}

func TestSchedulerTaskPersistenceLeaseAndHistory(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	}()
	ctx := context.Background()
	if err := store.SyncSchedulerTasks(ctx, []SchedulerTask{{ID: "cleanup", Name: "Token cleanup", Enabled: true, Schedule: "@every 15m"}}); err != nil {
		t.Fatal(err)
	}
	acquired, err := store.AcquireSchedulerTask(ctx, "cleanup", "node-one", 100, 10*time.Minute)
	if err != nil || !acquired {
		t.Fatalf("first lease = %t, %v", acquired, err)
	}
	acquired, err = store.AcquireSchedulerTask(ctx, "cleanup", "node-two", 101, 10*time.Minute)
	if err != nil || acquired {
		t.Fatalf("live lease = %t, %v; want false", acquired, err)
	}
	acquired, err = store.AcquireSchedulerTask(ctx, "cleanup", "node-two", 701, 10*time.Minute)
	if err != nil || !acquired {
		t.Fatalf("stale lease takeover = %t, %v", acquired, err)
	}
	tasks, err := store.LoadSchedulerTasks(ctx)
	if err != nil || len(tasks) != 1 || tasks[0].LastStatus != "interrupted" || tasks[0].LockedBy != "node-two" {
		t.Fatalf("task after stale takeover = %#v, %v", tasks, err)
	}
	if err := store.CompleteSchedulerTask(ctx, SchedulerRun{TaskID: "cleanup", Holder: "node-two", StartedAt: 701, FinishedAt: 703, Status: "success", DurationMS: 2_000}); err != nil {
		t.Fatal(err)
	}
	tasks, err = store.LoadSchedulerTasks(ctx)
	if err != nil || tasks[0].RunCount != 1 || tasks[0].FailCount != 0 || tasks[0].LastStatus != "success" || tasks[0].LockedBy != "" {
		t.Fatalf("completed task = %#v, %v", tasks, err)
	}
	for index := int64(2); index <= 105; index++ {
		startedAt := 1000 + index
		acquired, err := store.AcquireSchedulerTask(ctx, "cleanup", "node-two", startedAt, 10*time.Minute)
		if err != nil || !acquired {
			t.Fatalf("history run %d lease = %t, %v", index, acquired, err)
		}
		if err := store.CompleteSchedulerTask(ctx, SchedulerRun{TaskID: "cleanup", Holder: "node-two", StartedAt: startedAt, FinishedAt: startedAt + 1, Status: "success", DurationMS: 1000}); err != nil {
			t.Fatalf("history run %d completion: %v", index, err)
		}
	}
	var historyCount int
	var earliestHistory int64
	if err := store.Read(ctx, func(ctx context.Context, db *sql.DB) error {
		return db.QueryRowContext(ctx, `SELECT COUNT(*), MIN(started_at) FROM scheduler_history WHERE task_id = 'cleanup' AND status = 'success'`).Scan(&historyCount, &earliestHistory)
	}); err != nil {
		t.Fatal(err)
	}
	if historyCount != 100 || earliestHistory != 1006 {
		t.Fatalf("scheduler history count/earliest = %d/%d, want 100/1006", historyCount, earliestHistory)
	}
	tasks, err = store.LoadSchedulerTasks(ctx)
	if err != nil || tasks[0].RunCount != 105 {
		t.Fatalf("scheduler run count = %#v, %v; want 105 successes", tasks, err)
	}
}

func TestInterruptSchedulerTasksReleasesLeaseWithoutCountingFailure(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	ctx := context.Background()
	if err := store.SyncSchedulerTasks(ctx, []SchedulerTask{{ID: "cleanup", Name: "Cleanup", Enabled: true, Schedule: "@daily"}}); err != nil {
		t.Fatal(err)
	}
	if acquired, err := store.AcquireSchedulerTask(ctx, "cleanup", "node-one", 1000, time.Hour); err != nil || !acquired {
		t.Fatalf("acquire task = %t, %v", acquired, err)
	}
	if err := store.MarkSchedulerTaskRunning(ctx, "cleanup", "node-one"); err != nil {
		t.Fatal(err)
	}
	if err := store.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE scheduler_tasks SET last_error = 'previous error' WHERE id = 'cleanup'`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.InterruptSchedulerTasks(ctx, "node-one", 1005); err != nil {
		t.Fatal(err)
	}
	tasks, err := store.LoadSchedulerTasks(ctx)
	if err != nil || len(tasks) != 1 {
		t.Fatalf("load interrupted task = %#v, %v", tasks, err)
	}
	if tasks[0].LastStatus != "interrupted" || tasks[0].LockedBy != "" || tasks[0].RunCount != 0 || tasks[0].FailCount != 0 || tasks[0].LastError != "previous error" {
		t.Fatalf("interrupted task state = %#v", tasks[0])
	}
	history, err := store.LoadSchedulerHistory(ctx, "cleanup", 100)
	if err != nil || len(history) != 1 || history[0].Status != "interrupted" || history[0].Error != "" || history[0].DurationMS == nil || *history[0].DurationMS != 5000 {
		t.Fatalf("interrupted task history = %#v, %v", history, err)
	}
}

func TestRecoverSchedulerTasksNormalizesOnlyRecoverableRows(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	ctx := context.Background()
	definitions := []SchedulerTask{
		{ID: "unlocked", Name: "Unlocked", Enabled: true, Schedule: "@daily"},
		{ID: "own", Name: "Own", Enabled: true, Schedule: "@daily"},
		{ID: "stale", Name: "Stale", Enabled: true, Schedule: "@daily"},
		{ID: "foreign", Name: "Foreign", Enabled: true, Schedule: "@daily"},
		{ID: "live-cli", Name: "Live CLI", Enabled: true, Schedule: "@daily"},
		{ID: "dead-cli", Name: "Dead CLI", Enabled: true, Schedule: "@daily"},
		{ID: "unknown", Name: "Unknown", Enabled: true, Schedule: "@daily"},
	}
	if err := store.SyncSchedulerTasks(ctx, definitions); err != nil {
		t.Fatal(err)
	}
	if err := store.Write(ctx, func(tx *sql.Tx) error {
		updates := []struct {
			id, status, holder string
			lockedAt           int64
		}{
			{"unlocked", "running", "", 0},
			{"own", "running", "node-current", 990},
			{"stale", "running", "node-other", 100},
			{"foreign", "running", "node-other", 990},
			{"live-cli", "running", "cli:42", 990},
			{"dead-cli", "running", "cli:43", 990},
			{"unknown", "mystery", "", 0},
		}
		for _, update := range updates {
			var holder any
			var lockedAt any
			if update.holder != "" {
				holder = update.holder
				lockedAt = update.lockedAt
			}
			if _, err := tx.ExecContext(ctx, `UPDATE scheduler_tasks SET last_status = ?, last_error = 'preserve me', locked_by = ?, locked_at = ?, fail_count = 3 WHERE id = ?`, update.status, holder, lockedAt, update.id); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.RecoverSchedulerTasks(ctx, "node-current", 1000, map[string]time.Duration{"stale": 10 * time.Minute}, func(pid int) bool { return pid == 42 }); err != nil {
		t.Fatal(err)
	}
	tasks, err := store.LoadSchedulerTasks(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, task := range tasks {
		shouldRecover := task.ID == "unlocked" || task.ID == "own" || task.ID == "stale" || task.ID == "dead-cli" || task.ID == "unknown"
		if shouldRecover && (task.LastStatus != "interrupted" || task.LockedBy != "" || task.FailCount != 3 || task.LastError != "preserve me") {
			t.Errorf("recoverable task %s = %#v", task.ID, task)
		}
		if !shouldRecover && (task.LastStatus != "running" || task.LockedBy == "") {
			t.Errorf("live task %s was changed: %#v", task.ID, task)
		}
	}
	for _, id := range []string{"unlocked", "own", "stale", "dead-cli"} {
		history, err := store.LoadSchedulerHistory(ctx, id, 100)
		if err != nil || len(history) != 1 || history[0].Status != "interrupted" {
			t.Errorf("recovery history for %s = %#v, %v", id, history, err)
		}
	}
}

func TestCleanupTokenStateExpiresViewNoncesAndPurgesIdleOwners(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	}()
	ctx := context.Background()
	if err := store.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.Exec(`INSERT INTO owners(id, created_at, last_seen_at) VALUES ('owner-idle', 10, 100), ('owner-active', 10, 190000)`); err != nil {
			return err
		}
		insertToken := `INSERT INTO api_tokens(id, owner_id, kind, scope, token_hash, token_prefix, token_last4, token_enc, created_at, last_used_at) VALUES (?, ?, 'primary', 'global', ?, 'own_prefix', 'last', 'ciphertext', 10, ?)`
		if _, err := tx.Exec(insertToken, "token-idle", "owner-idle", "hash-idle", 100); err != nil {
			return err
		}
		if _, err := tx.Exec(insertToken, "token-active", "owner-active", "hash-active", 190000); err != nil {
			return err
		}
		_, err := tx.Exec(`INSERT INTO token_view_nonces(nonce, expires_at) VALUES ('expired', 99), ('current', 200001)`)
		if err != nil {
			return err
		}
		_, err = tx.Exec(`INSERT INTO captcha_challenges(id, answer_hash, expires_at) VALUES ('expired-captcha', ?, 99), ('current-captcha', ?, 200001)`, strings.Repeat("a", 64), strings.Repeat("b", 64))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	first, err := store.CleanupTokenState(ctx, 100, 0)
	if err != nil || first.ExpiredViewNonces != 1 || first.ExpiredCaptchaChallenges != 1 || first.PurgedOwners != 0 {
		t.Fatalf("cleanup with idle purge disabled = %+v, %v", first, err)
	}
	second, err := store.CleanupTokenState(ctx, 200000, 24*60*60)
	if err != nil || second.ExpiredViewNonces != 0 || second.ExpiredCaptchaChallenges != 0 || second.PurgedOwners != 1 {
		t.Fatalf("cleanup with idle purge enabled = %+v, %v", second, err)
	}
	if err := store.Read(ctx, func(ctx context.Context, db *sql.DB) error {
		var idleOwners, activeOwners, activeTokens, remainingNonces int
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM owners WHERE id = 'owner-idle'`).Scan(&idleOwners); err != nil {
			return err
		}
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM owners WHERE id IN ('owner-active', 'system')`).Scan(&activeOwners); err != nil {
			return err
		}
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM api_tokens WHERE owner_id = 'owner-active'`).Scan(&activeTokens); err != nil {
			return err
		}
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM token_view_nonces`).Scan(&remainingNonces); err != nil {
			return err
		}
		if idleOwners != 0 || activeOwners != 2 || activeTokens != 1 || remainingNonces != 1 {
			return fmt.Errorf("cleanup left idle/active owners, active tokens, and nonces = %d/%d/%d/%d", idleOwners, activeOwners, activeTokens, remainingNonces)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestCaptchaChallengesStoreOnlyHashesAndAreSingleUse(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	}()
	ctx := context.Background()
	if err := store.CreateCaptchaChallenge(ctx, "0123456789abcdef0123456789abcdef", " 17 ", 1200); err != nil {
		t.Fatal(err)
	}
	if err := store.Read(ctx, func(ctx context.Context, db *sql.DB) error {
		var answerHash string
		if err := db.QueryRowContext(ctx, `SELECT answer_hash FROM captcha_challenges WHERE id = ?`, "0123456789abcdef0123456789abcdef").Scan(&answerHash); err != nil {
			return err
		}
		if answerHash == "17" || len(answerHash) != 64 {
			return fmt.Errorf("captcha answer was not stored as a SHA-256 hash")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	accepted, err := store.ConsumeCaptchaChallenge(ctx, "0123456789abcdef0123456789abcdef", "17", 1199)
	if err != nil || !accepted {
		t.Fatalf("valid answer = %t, %v", accepted, err)
	}
	accepted, err = store.ConsumeCaptchaChallenge(ctx, "0123456789abcdef0123456789abcdef", "17", 1199)
	if err != nil || accepted {
		t.Fatalf("reused challenge = %t, %v; want false", accepted, err)
	}
	if err := store.CreateCaptchaChallenge(ctx, "fedcba9876543210fedcba9876543210", "8", 1200); err != nil {
		t.Fatal(err)
	}
	accepted, err = store.ConsumeCaptchaChallenge(ctx, "fedcba9876543210fedcba9876543210", "wrong", 1199)
	if err != nil || accepted {
		t.Fatalf("wrong answer = %t, %v; want false", accepted, err)
	}
	accepted, err = store.ConsumeCaptchaChallenge(ctx, "fedcba9876543210fedcba9876543210", "8", 1199)
	if err != nil || accepted {
		t.Fatalf("challenge after wrong answer = %t, %v; want false", accepted, err)
	}
	if err := store.CreateCaptchaChallenge(ctx, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "3", 1200); err != nil {
		t.Fatal(err)
	}
	accepted, err = store.ConsumeCaptchaChallenge(ctx, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "3", 1200)
	if err != nil || accepted {
		t.Fatalf("expired challenge = %t, %v; want false", accepted, err)
	}
}

func TestEnsureSchemaCreatesCoreOwnerAndOperationsTablesIdempotently(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	}()
	if err := store.EnsureSchema(context.Background()); err != nil {
		t.Fatalf("second schema pass failed: %v", err)
	}
	wantTables := []string{"api_tokens", "app_secrets", "audit_log", "backups", "captcha_challenges", "health_request_buckets", "health_request_totals", "owners", "rate_limits", "scheduler_history", "scheduler_tasks", "security_reports", "security_thanks", "server_state", "update_check_state"}
	if err := store.Read(context.Background(), func(ctx context.Context, db *sql.DB) error {
		for _, table := range wantTables {
			var name string
			if err := db.QueryRowContext(ctx, `SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?`, table).Scan(&name); err != nil {
				return err
			}
			if name != table {
				return fmt.Errorf("table %q resolved as %q", table, name)
			}
		}
		for _, index := range []string{"idx_api_tokens_primary", "idx_api_tokens_hash", "idx_audit_timestamp", "idx_backups_created", "idx_captcha_challenges_expires", "idx_rate_limits_window", "idx_security_reports_status"} {
			var name string
			if err := db.QueryRowContext(ctx, `SELECT name FROM sqlite_master WHERE type = 'index' AND name = ?`, index).Scan(&name); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.Write(context.Background(), func(tx *sql.Tx) error {
		if _, err := tx.Exec(`INSERT INTO owners(id) VALUES('owner-one')`); err != nil {
			return err
		}
		insert := `INSERT INTO api_tokens(id, owner_id, kind, scope, token_hash, token_prefix, token_last4, token_enc) VALUES(?, 'owner-one', 'primary', 'global', ?, 'own_prefix', 'last', 'ciphertext')`
		if _, err := tx.Exec(insert, "token-one", "hash-one"); err != nil {
			return err
		}
		_, err := tx.Exec(insert, "token-two", "hash-two")
		return err
	}); err == nil {
		t.Fatal("active primary-token uniqueness constraint was not enforced")
	}
}

func TestRequestStatsPersistInDedicatedTablesWithUnixHourStarts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.db")
	store, err := OpenSQLite(path, 2)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	want := RequestStats{Total: 41, Buckets: []RequestStatsBucket{{Hour: 500000, Count: 7}, {Hour: 500001, Count: 11}}}
	if err := store.SaveRequestStats(ctx, want); err != nil {
		t.Fatal(err)
	}
	var storedHour int64
	if err := store.Read(ctx, func(ctx context.Context, db *sql.DB) error {
		return db.QueryRowContext(ctx, `SELECT hour_start FROM health_request_buckets WHERE request_count = 7`).Scan(&storedHour)
	}); err != nil {
		t.Fatal(err)
	}
	if storedHour != 500000*3600 {
		t.Fatalf("stored bucket hour_start = %d, want UTC hour boundary %d", storedHour, 500000*3600)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = OpenSQLite(path, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	}()
	got, err := store.LoadRequestStats(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("request stats = %+v, want %+v", got, want)
	}
}

func TestLoadRequestStatsDoesNotConvertLegacyServerState(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	}()
	if err := store.Write(context.Background(), func(tx *sql.Tx) error {
		_, err := tx.Exec(`INSERT INTO server_state(key, value) VALUES('health.request_stats', '{"total":19}')`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	got, err := store.LoadRequestStats(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got.Total != 0 || len(got.Buckets) != 0 {
		t.Fatal("legacy server_state data was converted into request statistics")
	}
}

func TestLoadUpdateCheckResultReturnsPersistedResultAndLatestTaskState(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	ctx := context.Background()
	if result, err := store.LoadUpdateCheckResult(ctx); err != nil || result != nil {
		t.Fatalf("missing update result = %#v, %v; want nil, nil", result, err)
	}
	if err := store.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.Exec(`INSERT INTO scheduler_history(task_id, started_at, finished_at, status, error, duration_ms) VALUES('update_check', 100, 101, 'failed', 'network unavailable', 1000)`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	failedWithoutResult, err := store.LoadUpdateCheckResult(ctx)
	if err != nil || failedWithoutResult == nil || failedWithoutResult.CheckedAt != 0 || failedWithoutResult.TaskStatus != "failed" {
		t.Fatalf("failed update task without a successful result = %#v, %v", failedWithoutResult, err)
	}
	if err := store.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.Exec(`INSERT INTO update_check_state(id, channel, current_version, latest_version, available, checked_at) VALUES('server', 'stable', '1.2.3', '1.2.4', 1, 1798200000)`); err != nil {
			return err
		}
		_, err := tx.Exec(`INSERT INTO scheduler_history(task_id, started_at, finished_at, status, error, duration_ms) VALUES('update_check', 1798200100, 1798200101, 'failed', 'network unavailable', 1000)`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	result, err := store.LoadUpdateCheckResult(ctx)
	if err != nil {
		t.Fatalf("load persisted update result: %v", err)
	}
	if result == nil || result.Channel != "stable" || result.CurrentVersion != "1.2.3" || result.LatestVersion != "1.2.4" || !result.Available || result.CheckedAt != 1798200000 || result.TaskStatus != "failed" {
		t.Fatalf("persisted update result = %#v", result)
	}
}

func TestSaveUpdateCheckResultUpsertsOnlySuccessfulCheckResults(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	ctx := context.Background()
	want := UpdateCheckResult{Channel: "stable", CurrentVersion: "1.2.3", LatestVersion: "1.2.4", Available: true, CheckedAt: 1798200000}
	if err := store.SaveUpdateCheckResult(ctx, want); err != nil {
		t.Fatalf("save update result: %v", err)
	}
	if err := store.SaveUpdateCheckResult(ctx, UpdateCheckResult{Channel: "beta", CurrentVersion: "1.2.3", LatestVersion: "1.2.5-beta", Available: true, CheckedAt: 1798200300}); err != nil {
		t.Fatalf("replace update result: %v", err)
	}
	result, err := store.LoadUpdateCheckResult(ctx)
	if err != nil {
		t.Fatalf("load update result: %v", err)
	}
	if result == nil || result.Channel != "beta" || result.CurrentVersion != "1.2.3" || result.LatestVersion != "1.2.5-beta" || !result.Available || result.CheckedAt != 1798200300 {
		t.Fatalf("persisted update result = %#v", result)
	}
	if err := store.SaveUpdateCheckResult(ctx, UpdateCheckResult{Channel: "invalid", CurrentVersion: "1.2.3", LatestVersion: "1.2.4", CheckedAt: 1798200600}); err == nil {
		t.Fatal("invalid update channel was accepted")
	}
	unchanged, err := store.LoadUpdateCheckResult(ctx)
	if err != nil || unchanged == nil || unchanged.Channel != "beta" || unchanged.CheckedAt != 1798200300 {
		t.Fatalf("invalid update result changed persisted state: %#v, %v", unchanged, err)
	}
}

func TestSecurityThanksEntriesAreVisibleOrderedAndAnonymousNamesAreStable(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	ctx := context.Background()
	if err := store.AddSecurityThanks(ctx, "sec_0000000000000001", "Alice", "high", "2026-02-01"); err != nil {
		t.Fatal(err)
	}
	if err := store.AddSecurityThanks(ctx, "sec_0000000000000002", "anon", "medium", "2026-03-01"); err != nil {
		t.Fatal(err)
	}
	if err := store.AddSecurityThanks(ctx, "sec_0000000000000003", "anon", "low", "2026-04-01"); err != nil {
		t.Fatal(err)
	}
	if err := store.AddSecurityThanks(ctx, "sec_0000000000000003", "anon", "low", "2026-04-01"); err != nil {
		t.Fatal(err)
	}
	entries, err := store.ListSecurityThanks(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want := []SecurityThanksEntry{
		{Credit: "Anonymous Researcher #2", Severity: "low", DisclosedOn: "2026-04-01"},
		{Credit: "Anonymous Researcher #1", Severity: "medium", DisclosedOn: "2026-03-01"},
		{Credit: "Alice", Severity: "high", DisclosedOn: "2026-02-01"},
	}
	if !reflect.DeepEqual(entries, want) {
		t.Fatalf("security thanks = %#v, want %#v", entries, want)
	}
}

func TestOwnerTokenLifecyclePersistsHashAndEncryptedRecoveryCopy(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	}()
	key := []byte("0123456789abcdef0123456789abcdef")
	issued, err := store.CreateOwnerToken(context.Background(), key)
	if err != nil {
		t.Fatal(err)
	}
	if !validOwnerToken(issued.Value) || issued.Prefix != issued.Value[:12] || issued.Last4 != issued.Value[len(issued.Value)-4:] {
		t.Fatalf("invalid issued owner token metadata: %#v", issued)
	}
	if err := store.Read(context.Background(), func(ctx context.Context, db *sql.DB) error {
		var storedHash, ciphertext string
		if err := db.QueryRowContext(ctx, `SELECT token_hash, token_enc FROM api_tokens WHERE id = ?`, issued.ID).Scan(&storedHash, &ciphertext); err != nil {
			return err
		}
		hash := sha256.Sum256([]byte(issued.Value))
		if storedHash != hex.EncodeToString(hash[:]) {
			return fmt.Errorf("owner token hash did not match SHA-256")
		}
		if strings.Contains(ciphertext, issued.Value) || !strings.HasPrefix(ciphertext, "enc:v1:") {
			return fmt.Errorf("owner token recovery value is not encrypted")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	ownerToken, err := store.LookupOwnerToken(context.Background(), issued.Value)
	if err != nil {
		t.Fatal(err)
	}
	if ownerToken.OwnerID != issued.OwnerID || ownerToken.Kind != "primary" || ownerToken.Scope != "global" || !ownerToken.LastUsedAt.Valid {
		t.Fatalf("unexpected owner token lookup: %#v", ownerToken)
	}
	revealed, err := store.RevealOwnerToken(context.Background(), issued.OwnerID, issued.ID, key)
	if err != nil || revealed != issued.Value {
		t.Fatalf("owner token reveal = %q, %v", revealed, err)
	}
	if _, err := store.LookupOwnerToken(context.Background(), "own_invalid"); !errors.Is(err, ErrInvalidOwnerToken) {
		t.Fatalf("malformed token lookup error = %v", err)
	}
	wrongKey := []byte("fedcba9876543210fedcba9876543210")
	if _, err := store.RevealOwnerToken(context.Background(), issued.OwnerID, issued.ID, wrongKey); err == nil {
		t.Fatal("token decrypted under a different key")
	}
}

func TestActiveOwnerTokenCountsExcludeExpiredAndRevokedTokens(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	}()
	ctx := context.Background()
	counts, err := store.ActiveOwnerTokenCounts(ctx)
	if err != nil || counts != (OwnerTokenCounts{}) {
		t.Fatalf("empty active owner token counts = %+v, %v", counts, err)
	}
	key := []byte("0123456789abcdef0123456789abcdef")
	firstOwner, err := store.CreateOwnerToken(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateOwnerToken(ctx, key); err != nil {
		t.Fatal(err)
	}
	active, err := store.CreateLinkedOwnerToken(ctx, firstOwner.OwnerID, "active", "read", nil, 10, key)
	if err != nil {
		t.Fatal(err)
	}
	expired, err := store.CreateLinkedOwnerToken(ctx, firstOwner.OwnerID, "expired", "read", nil, 10, key)
	if err != nil {
		t.Fatal(err)
	}
	revoked, err := store.CreateLinkedOwnerToken(ctx, firstOwner.OwnerID, "revoked", "read", nil, 10, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE api_tokens SET expires_at = ? WHERE id = ?`, time.Now().Add(-time.Minute).Unix(), expired.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.RevokeLinkedOwnerToken(ctx, firstOwner.OwnerID, revoked.ID); err != nil {
		t.Fatal(err)
	}
	counts, err = store.ActiveOwnerTokenCounts(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if counts.Primary != 2 || counts.Linked != 1 || active.ID == "" {
		t.Fatalf("active owner token counts = %+v", counts)
	}
}

func TestValidateOwnerTokenDoesNotUpdateUsage(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	}()
	issued, err := store.CreateOwnerToken(context.Background(), []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	token, err := store.ValidateOwnerToken(context.Background(), issued.Value)
	if err != nil || token.OwnerID != issued.OwnerID || token.LastUsedAt.Valid {
		t.Fatalf("read-only token validation = %#v, %v", token, err)
	}
	if _, err := store.ValidateOwnerToken(context.Background(), "own_invalid"); !errors.Is(err, ErrInvalidOwnerToken) {
		t.Fatalf("invalid token validation error = %v", err)
	}
}

func TestLookupOwnerTokenThrottlesUsageTimestamps(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	}()
	issued, err := store.CreateOwnerToken(context.Background(), []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	withinMinute := now - 30
	if err := store.Write(context.Background(), func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(context.Background(), `UPDATE api_tokens SET last_used_at = ? WHERE id = ?`, withinMinute, issued.ID); err != nil {
			return err
		}
		_, err := tx.ExecContext(context.Background(), `UPDATE owners SET last_seen_at = ? WHERE id = ?`, withinMinute, issued.OwnerID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	lookedUp, err := store.LookupOwnerToken(context.Background(), issued.Value)
	if err != nil {
		t.Fatal(err)
	}
	if !lookedUp.LastUsedAt.Valid || lookedUp.LastUsedAt.Int64 != withinMinute {
		t.Fatalf("last_used_at was not throttled: %#v", lookedUp.LastUsedAt)
	}
	if err := store.Read(context.Background(), func(ctx context.Context, db *sql.DB) error {
		var lastSeen int64
		if err := db.QueryRowContext(ctx, `SELECT last_seen_at FROM owners WHERE id = ?`, issued.OwnerID).Scan(&lastSeen); err != nil {
			return err
		}
		if lastSeen != withinMinute {
			return fmt.Errorf("last_seen_at was not throttled: got %d, want %d", lastSeen, withinMinute)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	olderThanMinute := now - 61
	if err := store.Write(context.Background(), func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(context.Background(), `UPDATE api_tokens SET last_used_at = ? WHERE id = ?`, olderThanMinute, issued.ID); err != nil {
			return err
		}
		_, err := tx.ExecContext(context.Background(), `UPDATE owners SET last_seen_at = ? WHERE id = ?`, olderThanMinute, issued.OwnerID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	lookedUp, err = store.LookupOwnerToken(context.Background(), issued.Value)
	if err != nil {
		t.Fatal(err)
	}
	if !lookedUp.LastUsedAt.Valid || lookedUp.LastUsedAt.Int64 < now {
		t.Fatalf("last_used_at did not advance after one minute: %#v", lookedUp.LastUsedAt)
	}
	if err := store.Read(context.Background(), func(ctx context.Context, db *sql.DB) error {
		var lastSeen int64
		if err := db.QueryRowContext(ctx, `SELECT last_seen_at FROM owners WHERE id = ?`, issued.OwnerID).Scan(&lastSeen); err != nil {
			return err
		}
		if lastSeen < now {
			return fmt.Errorf("last_seen_at did not advance after one minute: got %d", lastSeen)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestCreateLinkedOwnerTokenEnforcesScopeNameAndActiveLimit(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	}()
	key := []byte("0123456789abcdef0123456789abcdef")
	primary, err := store.CreateOwnerToken(context.Background(), key)
	if err != nil {
		t.Fatal(err)
	}
	expires := time.Now().Add(time.Hour).Unix()
	linked, err := store.CreateLinkedOwnerToken(context.Background(), primary.OwnerID, "ci", "read", &expires, 1, key)
	if err != nil {
		t.Fatal(err)
	}
	if !validOwnerToken(linked.Value) || linked.OwnerID != primary.OwnerID {
		t.Fatalf("unexpected linked token: %#v", linked)
	}
	listed, err := store.ListOwnerTokens(context.Background(), primary.OwnerID)
	if err != nil || len(listed) != 2 || listed[0].Kind != "primary" || listed[0].Status != "active" || listed[1].Name != "ci" || listed[1].Status != "active" {
		t.Fatalf("unexpected owner token list: %#v, %v", listed, err)
	}
	if _, err := store.CreateLinkedOwnerToken(context.Background(), primary.OwnerID, "ci", "read-write", nil, 1, key); !errors.Is(err, ErrOwnerTokenLimit) {
		t.Fatalf("active limit error = %v", err)
	}
	if _, err := store.CreateLinkedOwnerToken(context.Background(), primary.OwnerID, "ci", "read-write", nil, 2, key); !errors.Is(err, ErrOwnerTokenNameExists) {
		t.Fatalf("duplicate name error = %v", err)
	}
	if _, err := store.CreateLinkedOwnerToken(context.Background(), primary.OwnerID, "bad", "global", nil, 2, key); err == nil {
		t.Fatal("global scope was accepted for a linked token")
	}
}

func TestOwnerTokenSummariesExposeMetadataAndResolvePrefixes(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	}()
	issued, err := store.CreateOwnerToken(context.Background(), []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	items, err := store.ListOwnerTokenSummaries(context.Background())
	if err != nil || len(items) != 1 {
		t.Fatalf("owner token summaries = %#v, %v; want one summary", items, err)
	}
	if items[0].OwnerID != issued.OwnerID || items[0].Token.Prefix != issued.Prefix || items[0].Token.Kind != "primary" {
		t.Fatalf("unexpected owner token summary: %#v", items[0])
	}
	resolved, err := store.ResolveOwnerTokenPrefix(context.Background(), issued.Prefix[:8])
	if err != nil || resolved.OwnerID != issued.OwnerID {
		t.Fatalf("resolve owner token prefix = %#v, %v", resolved, err)
	}
	if _, err := store.ResolveOwnerTokenPrefix(context.Background(), "missing-prefix"); !errors.Is(err, ErrInvalidOwnerToken) {
		t.Fatalf("missing owner token prefix error = %v", err)
	}
}

func TestDeleteOwnerDataRemovesOwnerAndCascadesTokens(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	ctx := context.Background()
	issued, err := store.CreateOwnerToken(ctx, []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateLinkedOwnerToken(ctx, issued.OwnerID, "ci", "read", nil, 5, []byte("0123456789abcdef0123456789abcdef")); err != nil {
		t.Fatal(err)
	}
	deletedTokens, deletedResources, err := store.DeleteOwnerData(ctx, issued.OwnerID)
	if err != nil || deletedTokens != 2 || deletedResources != 0 {
		t.Fatalf("DeleteOwnerData() = %d tokens, %d resources, %v", deletedTokens, deletedResources, err)
	}
	if _, err := store.ResolveOwnerTokenPrefix(ctx, issued.Prefix); !errors.Is(err, ErrInvalidOwnerToken) {
		t.Fatalf("deleted owner token still resolves: %v", err)
	}
	if _, _, err := store.DeleteOwnerData(ctx, "system"); !errors.Is(err, ErrInvalidOwnerToken) {
		t.Fatalf("system owner deletion error = %v", err)
	}
}

func TestLoadMaintenanceCountsIncludesOwnersAndActiveTokens(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	if _, err := store.CreateOwnerToken(context.Background(), []byte("0123456789abcdef0123456789abcdef")); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordBackup(context.Background(), "backup.tar.gz", filepath.Join(t.TempDir(), "backup.tar.gz"), 123, "manual", strings.Repeat("a", 64)); err != nil {
		t.Fatal(err)
	}
	counts, err := store.LoadMaintenanceCounts(context.Background(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if counts.Owners != 1 || counts.ActiveTokens != 1 || counts.Resources != 0 || counts.OpenSecurityReports != 0 || !counts.LastBackup.Valid {
		t.Fatalf("maintenance counts = %#v", counts)
	}
}

func TestMergeOwnerMovesPrimaryAndLinkedTokensAtomically(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 4)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	ctx := context.Background()
	key := []byte("0123456789abcdef0123456789abcdef")
	destination, err := store.CreateOwnerToken(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	source, err := store.CreateOwnerToken(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateLinkedOwnerToken(ctx, destination.OwnerID, "automation", "read", nil, 10, key); err != nil {
		t.Fatal(err)
	}
	sourceLinked, err := store.CreateLinkedOwnerToken(ctx, source.OwnerID, "automation", "read-write", nil, 10, key)
	if err != nil {
		t.Fatal(err)
	}
	moved, oldPrefix, err := store.MergeOwner(ctx, source.OwnerID, destination.OwnerID, "2026-12-23", destination.Prefix, "192.0.2.1", 3)
	if err != nil {
		t.Fatalf("merge owners: %v", err)
	}
	if moved != 2 || oldPrefix != source.Prefix {
		t.Fatalf("merge result = %d, %q", moved, oldPrefix)
	}
	for _, value := range []string{source.Value, sourceLinked.Value} {
		token, err := store.LookupOwnerToken(ctx, value)
		if err != nil {
			t.Fatalf("moved token lookup failed: %v", err)
		}
		if token.OwnerID != destination.OwnerID || token.Kind != "linked" {
			t.Fatalf("moved token has owner/kind %q/%q", token.OwnerID, token.Kind)
		}
	}
	tokens, err := store.ListOwnerTokens(ctx, destination.OwnerID)
	if err != nil {
		t.Fatal(err)
	}
	if len(tokens) != 4 {
		t.Fatalf("destination has %d tokens, want primary plus three linked", len(tokens))
	}
	if tokens[0].ID != destination.ID || tokens[0].Kind != "primary" {
		t.Fatalf("destination primary changed: %#v", tokens[0])
	}
	nameCounts := map[string]int{}
	for _, token := range tokens {
		if token.Kind == "linked" {
			nameCounts[token.Name]++
		}
	}
	if nameCounts["automation"] != 1 || nameCounts["automation (2)"] != 1 {
		t.Fatalf("name collision was not resolved: %#v", nameCounts)
	}
	if err := store.Read(ctx, func(ctx context.Context, db *sql.DB) error {
		var ownerExists int
		if err := db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM owners WHERE id = ?)`, source.OwnerID).Scan(&ownerExists); err != nil {
			return err
		}
		if ownerExists != 0 {
			return fmt.Errorf("source owner still exists")
		}
		var details string
		return db.QueryRowContext(ctx, `SELECT details FROM audit_log WHERE action = 'token.merged' ORDER BY id DESC LIMIT 1`).Scan(&details)
	}); err != nil {
		t.Fatalf("source cleanup or merge audit failed: %v", err)
	}
}

func TestMergeOwnerLimitFailureLeavesBothOwnersUnchanged(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 4)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	ctx := context.Background()
	key := []byte("0123456789abcdef0123456789abcdef")
	destination, err := store.CreateOwnerToken(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	source, err := store.CreateOwnerToken(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateLinkedOwnerToken(ctx, destination.OwnerID, "existing", "read", nil, 1, key); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.MergeOwner(ctx, source.OwnerID, destination.OwnerID, "2026-12-23", destination.Prefix, "192.0.2.1", 1); !errors.Is(err, ErrOwnerTokenMergeLimit) {
		t.Fatalf("merge error = %v", err)
	}
	if token, err := store.LookupOwnerToken(ctx, source.Value); err != nil || token.OwnerID != source.OwnerID || token.Kind != "primary" {
		t.Fatalf("failed merge changed source token: %#v, %v", token, err)
	}
}

func TestSQLitePathResolvesDefaultAndFileURLs(t *testing.T) {
	databaseDirectory := filepath.Join(t.TempDir(), "db")
	tests := []struct {
		name string
		url  string
		want string
	}{
		{"default", "", filepath.Join(databaseDirectory, "server.db")},
		{"absolute path", filepath.Join(databaseDirectory, "custom.db"), filepath.Join(databaseDirectory, "custom.db")},
		{"file URL", "file://" + filepath.Join(databaseDirectory, "url.db"), filepath.Join(databaseDirectory, "url.db")},
		{"relative path", "local.db", filepath.Join(databaseDirectory, "local.db")},
	}
	for _, test := range tests {
		got, err := SQLitePath(test.url, databaseDirectory)
		if err != nil {
			t.Errorf("%s: %v", test.name, err)
		} else if got != test.want {
			t.Errorf("%s path = %q, want %q", test.name, got, test.want)
		}
	}
	for _, value := range []string{"file:/tmp/dict.db?mode=ro", "file://remotehost/tmp/dict.db", "file:/tmp/dict.db#fragment", "file:"} {
		if _, err := SQLitePath(value, databaseDirectory); err == nil {
			t.Errorf("SQLitePath(%q) accepted an invalid URL", value)
		}
	}
}

func TestWriteRollsBackFailedCallbackAndConnectionRemainsUsable(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	}()
	ctx := context.Background()
	if err := store.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.Exec(`INSERT INTO server_state(key, value) VALUES('failed', 'value')`); err != nil {
			return err
		}
		return context.Canceled
	}); err == nil {
		t.Fatal("failed callback returned nil")
	}
	if err := store.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.Exec(`INSERT INTO server_state(key, value) VALUES('ok', 'value')`)
		return err
	}); err != nil {
		t.Fatalf("write after rollback failed: %v", err)
	}
}

func TestSQLiteReadWriteConcurrencyHasNoLockedErrors(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 25)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	}()
	if err := store.Write(context.Background(), func(tx *sql.Tx) error {
		_, err := tx.Exec(`CREATE TABLE IF NOT EXISTS concurrency_probe (id INTEGER PRIMARY KEY, value INTEGER NOT NULL)`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	var workers sync.WaitGroup
	errors := make(chan error, 40)
	for worker := 0; worker < 20; worker++ {
		workers.Add(1)
		go func(worker int) {
			defer workers.Done()
			for time.Now().Before(deadline) {
				ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				err := store.Write(ctx, func(tx *sql.Tx) error {
					_, err := tx.ExecContext(ctx, `INSERT INTO concurrency_probe(id, value) VALUES(?, 1) ON CONFLICT(id) DO UPDATE SET value=value+1`, worker)
					return err
				})
				cancel()
				if err != nil {
					errors <- err
					return
				}
			}
		}(worker)
	}
	for worker := 0; worker < 20; worker++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for time.Now().Before(deadline) {
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				err := store.Read(ctx, func(ctx context.Context, db *sql.DB) error {
					var count int
					return db.QueryRowContext(ctx, `SELECT COUNT(*) FROM concurrency_probe`).Scan(&count)
				})
				cancel()
				if err != nil {
					errors <- err
					return
				}
			}
		}()
	}
	workers.Wait()
	close(errors)
	for err := range errors {
		t.Errorf("concurrent SQLite operation failed: %v", err)
	}
}
