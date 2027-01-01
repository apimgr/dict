package database

import (
	"context"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	mathrand "math/rand/v2"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/apimgr/dict/src/cache"
	"github.com/apimgr/dict/src/common/timestamp"
	sqlite "modernc.org/sqlite"
)

const writeTimeout = 10 * time.Second

type Store struct {
	write                  *sql.DB
	read                   *sql.DB
	path                   string
	dialect                SQLDialect
	remote                 bool
	createdOnOpen          bool
	writeTimeout           time.Duration
	primary                *Store
	mirror                 *Store
	mirrorConfig           MirrorOptions
	mirrorMu               sync.RWMutex
	mirrorGate             sync.RWMutex
	mirrorSyncMu           sync.Mutex
	mirrorMode             MirrorMode
	mirrorDirty            bool
	mirrorDegradedNotified bool
	metricsMu              sync.RWMutex
	writeMetrics           WriteMetricsObserver
	tokenCacheMu           sync.RWMutex
	tokenCache             cache.Backend
	tokenPrefix            string
}

// WriteMetricsObserver receives SQLite writer acquisition and retry events.
type WriteMetricsObserver interface {
	DatabaseQuery(string, string, time.Duration, string)
	DatabaseQueryError(string, string)
	DatabaseWriteWait(time.Duration)
	DatabaseBusyRetry()
}

// SetWriteMetricsObserver installs an observer for SQLite write acquisition.
func (s *Store) SetWriteMetricsObserver(observer WriteMetricsObserver) {
	s.metricsMu.Lock()
	s.writeMetrics = observer
	s.metricsMu.Unlock()
}

func (s *Store) writeMetricsObserver() WriteMetricsObserver {
	s.metricsMu.RLock()
	observer := s.writeMetrics
	s.metricsMu.RUnlock()
	return observer
}

type RateLimitCounter struct {
	Key         string
	Count       int64
	Previous    int64
	WindowStart int64
	UpdatedAt   int64
}

type RequestStats struct {
	Total   uint64               `json:"total"`
	Buckets []RequestStatsBucket `json:"buckets"`
}

type RequestStatsBucket struct {
	Hour  int64  `json:"hour"`
	Count uint64 `json:"count"`
}

type UpdateCheckResult struct {
	Channel        string
	CurrentVersion string
	LatestVersion  string
	Available      bool
	CheckedAt      int64
	TaskStatus     string
}

type SchedulerTask struct {
	ID         string
	Name       string
	Enabled    bool
	Schedule   string
	LastRun    *int64
	NextRun    *int64
	LastStatus string
	LastError  string
	RunCount   int64
	FailCount  int64
	LockedBy   string
	LockedAt   *int64
}

type SchedulerRun struct {
	TaskID     string
	Holder     string
	StartedAt  int64
	FinishedAt int64
	Status     string
	Error      string
	DurationMS int64
	NextRun    *int64
}

type SchedulerHistoryEntry struct {
	TaskID     string
	StartedAt  int64
	FinishedAt *int64
	Status     string
	Error      string
	DurationMS *int64
}

type SecurityThanksEntry struct {
	Credit      string
	Severity    string
	DisclosedOn string
}

type TokenCleanupResult struct {
	ExpiredViewNonces        int64
	ExpiredCaptchaChallenges int64
	PurgedOwners             int64
}

// PoolStats reports SQLite writer and reader connection-pool counters.
type PoolStats struct {
	Writer HandleStats `json:"writer"`
	Reader HandleStats `json:"reader"`
}

// HandleStats reports safe connection-pool counters for one database handle.
type HandleStats struct {
	MaxOpenConnections int   `json:"max_open_connections"`
	OpenConnections    int   `json:"open_connections"`
	InUse              int   `json:"in_use"`
	Idle               int   `json:"idle"`
	WaitCount          int64 `json:"wait_count"`
	WaitDurationMS     int64 `json:"wait_duration_ms"`
}

func OpenSQLite(path string, readers int) (*Store, error) {
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("SQLite path must be absolute")
	}
	if readers < 1 {
		readers = 25
	}
	_, directoryErr := os.Lstat(filepath.Dir(path))
	directoryCreated := errors.Is(directoryErr, os.ErrNotExist)
	if directoryErr != nil && !directoryCreated {
		return nil, fmt.Errorf("inspect SQLite directory: %w", directoryErr)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, fmt.Errorf("create SQLite directory: %w", err)
	}
	if directoryCreated {
		if err := os.Chmod(filepath.Dir(path), 0700); err != nil {
			return nil, fmt.Errorf("secure new SQLite directory: %w", err)
		}
	}
	_, statErr := os.Lstat(path)
	created := errors.Is(statErr, os.ErrNotExist)
	if statErr != nil && !created {
		return nil, fmt.Errorf("inspect SQLite path: %w", statErr)
	}
	base := sqliteDSN(path, "_pragma=busy_timeout(10000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=foreign_keys(1)")
	store := &Store{path: path, dialect: dialectSQLite, writeTimeout: writeTimeout, createdOnOpen: created}
	writeConnector, err := sqlite.NewConnector(base + "&_txlock=immediate")
	if err != nil {
		return nil, fmt.Errorf("configure SQLite writer: %w", err)
	}
	write := sql.OpenDB(instrumentingConnector{Connector: writeConnector, observer: store.writeMetricsObserver})
	store.write = write
	write.SetMaxOpenConns(1)
	write.SetMaxIdleConns(1)
	write.SetConnMaxLifetime(0)
	readConnector, err := sqlite.NewConnector(base + "&_pragma=query_only(1)")
	if err != nil {
		_ = write.Close()
		return nil, fmt.Errorf("configure SQLite reader: %w", err)
	}
	read := sql.OpenDB(instrumentingConnector{Connector: readConnector, observer: store.writeMetricsObserver})
	store.read = read
	read.SetMaxOpenConns(readers)
	read.SetMaxIdleConns(readers)
	read.SetConnMaxLifetime(0)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := store.verifyWAL(ctx); err != nil {
		_ = read.Close()
		_ = write.Close()
		return nil, err
	}
	if created {
		if err := os.Chmod(path, 0600); err != nil {
			_ = read.Close()
			_ = write.Close()
			return nil, fmt.Errorf("secure new SQLite file: %w", err)
		}
	}
	if err := store.EnsureSchema(ctx); err != nil {
		_ = read.Close()
		_ = write.Close()
		return nil, err
	}
	if err := store.EnsureSystemOwner(ctx); err != nil {
		_ = read.Close()
		_ = write.Close()
		return nil, err
	}
	return store, nil
}

func SQLitePath(databaseURL, databaseDirectory string) (string, error) {
	databaseURL = strings.TrimSpace(databaseURL)
	if databaseURL == "" {
		return filepath.Join(databaseDirectory, "server.db"), nil
	}
	if strings.HasPrefix(strings.ToLower(databaseURL), "file:") {
		parsed, err := url.Parse(databaseURL)
		if err != nil || parsed.Scheme != "file" || parsed.Host != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
			return "", errors.New("SQLite URL must be a local file URL without query or fragment")
		}
		path := filepath.FromSlash(parsed.Path)
		if path == "" {
			return "", errors.New("SQLite file URL has no path")
		}
		if !filepath.IsAbs(path) {
			path = filepath.Join(databaseDirectory, path)
		}
		return filepath.Clean(path), nil
	}
	path := filepath.FromSlash(databaseURL)
	if !filepath.IsAbs(path) {
		path = filepath.Join(databaseDirectory, path)
	}
	return filepath.Clean(path), nil
}

func sqliteDSN(path, query string) string {
	uri := url.URL{Scheme: "file", Path: filepath.ToSlash(path), RawQuery: query}
	return uri.String()
}

func (s *Store) verifyWAL(ctx context.Context) error {
	if err := s.write.PingContext(ctx); err != nil {
		return fmt.Errorf("ping SQLite writer %s: %w", s.path, err)
	}
	var mode string
	if err := s.write.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&mode); err != nil {
		return fmt.Errorf("read SQLite journal mode %s: %w", s.path, err)
	}
	if !strings.EqualFold(mode, "wal") {
		return fmt.Errorf("SQLite journal mode for %s is %q, want wal", s.path, mode)
	}
	if err := s.read.PingContext(ctx); err != nil {
		return fmt.Errorf("ping SQLite reader %s: %w", s.path, err)
	}
	return nil
}

// HealthCheck probes both database handles without changing persistent state.
func (s *Store) HealthCheck(ctx context.Context) error {
	if s == nil || s.write == nil || s.read == nil {
		return errors.New("database store is unavailable")
	}
	for _, handle := range []*sql.DB{s.write, s.read} {
		probeContext, cancel := context.WithTimeout(ctx, 2*time.Second)
		var result int
		err := handle.QueryRowContext(probeContext, "SELECT 1").Scan(&result)
		cancel()
		if err != nil {
			if s.mirror != nil && isConnectionFailure(err) {
				s.degrade(err)
				if mirrorErr := s.mirror.HealthCheck(ctx); mirrorErr != nil {
					return fmt.Errorf("%w: local mirror probe failed: %v", ErrDatabaseDegraded, mirrorErr)
				}
				return fmt.Errorf("%w: %v", ErrDatabaseDegraded, err)
			}
			return err
		}
		if result != 1 {
			return errors.New("database health probe returned an unexpected result")
		}
	}
	return nil
}

func (s *Store) PoolStats() PoolStats {
	if s == nil || s.write == nil || s.read == nil {
		return PoolStats{}
	}
	toHandleStats := func(database *sql.DB) HandleStats {
		stats := database.Stats()
		return HandleStats{
			MaxOpenConnections: stats.MaxOpenConnections,
			OpenConnections:    stats.OpenConnections,
			InUse:              stats.InUse,
			Idle:               stats.Idle,
			WaitCount:          stats.WaitCount,
			WaitDurationMS:     stats.WaitDuration.Milliseconds(),
		}
	}
	return PoolStats{Writer: toHandleStats(s.write), Reader: toHandleStats(s.read)}
}

func (s *Store) EnsureSchema(ctx context.Context) error {
	return s.writeWithTimeout(ctx, 5*time.Minute, func(tx *sql.Tx) error {
		tables := []string{
			`CREATE TABLE IF NOT EXISTS server_state (key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
			`CREATE TABLE IF NOT EXISTS rate_limits (key TEXT PRIMARY KEY, count INTEGER NOT NULL DEFAULT 1, prev_count INTEGER NOT NULL DEFAULT 0, window_start INTEGER NOT NULL DEFAULT (strftime('%s', 'now')), updated_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')))`,
			`CREATE TABLE IF NOT EXISTS app_secrets (name TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL)`,
			`CREATE TABLE IF NOT EXISTS audit_log (id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp INTEGER NOT NULL DEFAULT (strftime('%s', 'now')), level TEXT NOT NULL DEFAULT 'info', category TEXT NOT NULL, action TEXT NOT NULL, actor_ip TEXT, target_type TEXT, target_id TEXT, details TEXT, success INTEGER NOT NULL DEFAULT 1)`,
			`CREATE TABLE IF NOT EXISTS scheduler_tasks (id TEXT PRIMARY KEY, name TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1, schedule TEXT NOT NULL, last_run INTEGER, next_run INTEGER, last_status TEXT, last_error TEXT, run_count INTEGER NOT NULL DEFAULT 0, fail_count INTEGER NOT NULL DEFAULT 0, locked_by TEXT, locked_at INTEGER)`,
			`CREATE TABLE IF NOT EXISTS scheduler_history (id INTEGER PRIMARY KEY AUTOINCREMENT, task_id TEXT NOT NULL, started_at INTEGER NOT NULL, finished_at INTEGER, status TEXT NOT NULL, error TEXT, duration_ms INTEGER)`,
			`CREATE TABLE IF NOT EXISTS update_check_state (id TEXT PRIMARY KEY, channel TEXT NOT NULL, current_version TEXT NOT NULL, latest_version TEXT NOT NULL, available INTEGER NOT NULL, checked_at INTEGER NOT NULL)`,
			`CREATE TABLE IF NOT EXISTS backups (id INTEGER PRIMARY KEY AUTOINCREMENT, filename TEXT NOT NULL UNIQUE, filepath TEXT NOT NULL, size_bytes INTEGER NOT NULL, type TEXT NOT NULL DEFAULT 'auto', created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')), checksum TEXT, notes TEXT)`,
			`CREATE TABLE IF NOT EXISTS owners (id TEXT PRIMARY KEY, created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')), last_seen_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')))`,
			`CREATE TABLE IF NOT EXISTS api_tokens (id TEXT PRIMARY KEY, owner_id TEXT NOT NULL REFERENCES owners(id) ON DELETE CASCADE, kind TEXT NOT NULL CHECK (kind IN ('primary', 'linked')), name TEXT, scope TEXT NOT NULL DEFAULT 'read-write' CHECK (scope IN ('read', 'read-write', 'global')), token_hash TEXT NOT NULL UNIQUE, token_prefix TEXT NOT NULL, token_last4 TEXT NOT NULL, token_enc TEXT NOT NULL, created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')), rotated_at INTEGER, expires_at INTEGER, last_used_at INTEGER, revoked_at INTEGER, revoked_reason TEXT)`,
			`CREATE TABLE IF NOT EXISTS token_view_nonces (nonce TEXT PRIMARY KEY, expires_at INTEGER NOT NULL)`,
			`CREATE TABLE IF NOT EXISTS captcha_challenges (id VARCHAR(32) PRIMARY KEY, answer_hash VARCHAR(64) NOT NULL, expires_at TIMESTAMP NOT NULL)`,
			`CREATE TABLE IF NOT EXISTS ip_blocks (ip TEXT PRIMARY KEY, cidr TEXT NOT NULL DEFAULT '', type TEXT NOT NULL, reason TEXT NOT NULL, blocked_at BIGINT NOT NULL, expires_at BIGINT NOT NULL, offense_count BIGINT NOT NULL DEFAULT 0, auto_blocked BOOLEAN NOT NULL DEFAULT TRUE)`,
			`CREATE TABLE IF NOT EXISTS security_reports (tracking_id VARCHAR(32) PRIMARY KEY, id_window BIGINT NOT NULL, severity VARCHAR(16) NOT NULL, component VARCHAR(255) NOT NULL, status VARCHAR(16) NOT NULL DEFAULT 'received', body_enc BLOB NOT NULL, body_alg VARCHAR(16) NOT NULL, contact_enc BLOB NOT NULL, researcher_language VARCHAR(255) NOT NULL DEFAULT 'en', credit_pref VARCHAR(8) NOT NULL DEFAULT 'no', credit_name VARCHAR(100), researcher_comment TEXT NOT NULL DEFAULT '', disclosure_date DATE, cve_requested BOOLEAN NOT NULL DEFAULT FALSE, cve_id VARCHAR(32), token_hash VARCHAR(64) NOT NULL, token_last_used DATE, created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, closed_at TIMESTAMP)`,
			`CREATE TABLE IF NOT EXISTS security_thanks (tracking_id VARCHAR(32) PRIMARY KEY, credit VARCHAR(120) NOT NULL, visible BOOLEAN NOT NULL DEFAULT TRUE, severity VARCHAR(16) NOT NULL, disclosed_on DATE NOT NULL)`,
			`CREATE TABLE IF NOT EXISTS security_pgp_key_metadata (id INTEGER PRIMARY KEY CHECK (id = 1), fingerprint VARCHAR(40) NOT NULL, created_at TIMESTAMP NOT NULL, expires_at TIMESTAMP, last_rotated_at TIMESTAMP, keyservers_published TEXT NOT NULL DEFAULT '[]', revoked BOOLEAN NOT NULL DEFAULT FALSE)`,
			`CREATE TABLE IF NOT EXISTS health_request_totals (id INTEGER PRIMARY KEY CHECK (id = 1), requests_total BIGINT NOT NULL DEFAULT 0)`,
			`CREATE TABLE IF NOT EXISTS health_request_buckets (hour_start BIGINT PRIMARY KEY, request_count BIGINT NOT NULL DEFAULT 0)`,
		}
		indexes := []string{
			`CREATE INDEX IF NOT EXISTS idx_rate_limits_window ON rate_limits(window_start)`,
			`CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_log(timestamp)`,
			`CREATE INDEX IF NOT EXISTS idx_audit_category ON audit_log(category)`,
			`CREATE INDEX IF NOT EXISTS idx_audit_actor_ip ON audit_log(actor_ip)`,
			`CREATE INDEX IF NOT EXISTS idx_audit_target ON audit_log(target_type, target_id)`,
			`CREATE INDEX IF NOT EXISTS idx_scheduler_history_task ON scheduler_history(task_id)`,
			`CREATE INDEX IF NOT EXISTS idx_scheduler_history_started ON scheduler_history(started_at)`,
			`CREATE INDEX IF NOT EXISTS idx_backups_created ON backups(created_at)`,
			`CREATE UNIQUE INDEX IF NOT EXISTS idx_api_tokens_primary ON api_tokens(owner_id) WHERE kind = 'primary' AND revoked_at IS NULL`,
			`CREATE INDEX IF NOT EXISTS idx_api_tokens_hash ON api_tokens(token_hash)`,
			`CREATE INDEX IF NOT EXISTS idx_api_tokens_prefix ON api_tokens(token_prefix)`,
			`CREATE INDEX IF NOT EXISTS idx_api_tokens_owner ON api_tokens(owner_id)`,
			`CREATE UNIQUE INDEX IF NOT EXISTS idx_api_tokens_owner_name ON api_tokens(owner_id, name) WHERE kind = 'linked'`,
			`CREATE INDEX IF NOT EXISTS idx_api_tokens_active ON api_tokens(revoked_at) WHERE revoked_at IS NULL`,
			`CREATE INDEX IF NOT EXISTS idx_captcha_challenges_expires ON captcha_challenges(expires_at)`,
			`CREATE INDEX IF NOT EXISTS idx_ip_blocks_expiry ON ip_blocks(type, expires_at)`,
			`CREATE INDEX IF NOT EXISTS idx_security_reports_status ON security_reports(status, created_at)`,
		}
		for _, statement := range tables {
			if _, err := tx.ExecContext(ctx, statement); err != nil {
				return err
			}
		}
		for _, statement := range indexes {
			if _, err := tx.ExecContext(ctx, statement); err != nil && !isExistingIndexError(err, s.dialect) {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO health_request_totals(id, requests_total) VALUES(1, 0) ON CONFLICT(id) DO NOTHING`); err != nil {
			return err
		}
		return nil
	})
}

// RecordSpecVersion persists the specification version recorded by this installation.
func (s *Store) RecordSpecVersion(ctx context.Context, version string) error {
	if len(version) != 12 {
		return errors.New("invalid specification version")
	}
	for _, character := range version {
		if character < '0' || character > '9' {
			return errors.New("invalid specification version")
		}
	}
	return s.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO server_state(key, value, updated_at) VALUES(?, ?, CURRENT_TIMESTAMP) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = CURRENT_TIMESTAMP`, "server.spec_version", version)
		return err
	})
}

// SpecVersion returns the specification version recorded by this installation.
func (s *Store) SpecVersion(ctx context.Context) (string, error) {
	if s == nil || s.read == nil {
		return "", errors.New("database is unavailable")
	}
	var version string
	err := s.read.QueryRowContext(ctx, `SELECT value FROM server_state WHERE key = ?`, "server.spec_version").Scan(&version)
	if errors.Is(err, sql.ErrNoRows) || isMissingSchemaObject(err) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("read database specification version: %w", err)
	}
	return version, nil
}

// CreatedOnOpen reports whether this call created the primary database schema.
func (s *Store) CreatedOnOpen() bool {
	return s != nil && s.createdOnOpen
}

func (s *Store) Write(ctx context.Context, callback func(*sql.Tx) error) error {
	timeout := s.writeTimeout
	if timeout <= 0 {
		timeout = writeTimeout
	}
	return s.writeWithTimeout(ctx, timeout, callback)
}

func (s *Store) writeWithTimeout(ctx context.Context, timeout time.Duration, callback func(*sql.Tx) error) error {
	if s.mirror != nil {
		return s.writeMirrored(ctx, timeout, callback)
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var err error
	for attempt := 0; attempt < 5; attempt++ {
		err = s.writeOnce(ctx, callback)
		if !isBusy(err) {
			return err
		}
		if observer := s.writeMetricsObserver(); observer != nil {
			observer.DatabaseBusyRetry()
		}
		delay := time.Duration(25<<attempt)*time.Millisecond + time.Duration(mathrand.IntN(25))*time.Millisecond
		timer := time.NewTimer(delay)
		select {
		case <-timer.C:
		case <-ctx.Done():
			if !timer.Stop() {
				<-timer.C
			}
			return ctx.Err()
		}
	}
	return err
}

func (s *Store) writeOnce(ctx context.Context, callback func(*sql.Tx) error) error {
	started := time.Now()
	tx, err := s.write.BeginTx(ctx, nil)
	if observer := s.writeMetricsObserver(); observer != nil {
		observer.DatabaseWriteWait(time.Since(started))
	}
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := callback(tx); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) Read(ctx context.Context, callback func(context.Context, *sql.DB) error) error {
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.mirror != nil {
		return s.readMirrored(ctx, callback)
	}
	return callback(ctx, s.read)
}

func (s *Store) SyncSchedulerTasks(ctx context.Context, tasks []SchedulerTask) error {
	return s.Write(ctx, func(tx *sql.Tx) error {
		for _, task := range tasks {
			if strings.TrimSpace(task.ID) == "" || strings.TrimSpace(task.Name) == "" || strings.TrimSpace(task.Schedule) == "" {
				return errors.New("scheduler task id, name, and schedule are required")
			}
			enabled := 0
			if task.Enabled {
				enabled = 1
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO scheduler_tasks (id, name, enabled, schedule) VALUES (?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET name = excluded.name, enabled = excluded.enabled, schedule = excluded.schedule`, task.ID, task.Name, enabled, task.Schedule); err != nil {
				return fmt.Errorf("sync scheduler task %q: %w", task.ID, err)
			}
		}
		return nil
	})
}

func (s *Store) LoadSchedulerTasks(ctx context.Context) ([]SchedulerTask, error) {
	tasks := make([]SchedulerTask, 0)
	err := s.Read(ctx, func(ctx context.Context, db *sql.DB) (queryErr error) {
		rows, err := db.QueryContext(ctx, `SELECT id, name, enabled, schedule, last_run, next_run, last_status, last_error, run_count, fail_count, locked_by, locked_at FROM scheduler_tasks ORDER BY id`)
		if err != nil {
			return err
		}
		defer func() {
			if closeErr := rows.Close(); queryErr == nil && closeErr != nil {
				queryErr = closeErr
			}
		}()
		for rows.Next() {
			var task SchedulerTask
			var enabled int
			var lastRun, nextRun, lockedAt sql.NullInt64
			var lastStatus, lastError, lockedBy sql.NullString
			if err := rows.Scan(&task.ID, &task.Name, &enabled, &task.Schedule, &lastRun, &nextRun, &lastStatus, &lastError, &task.RunCount, &task.FailCount, &lockedBy, &lockedAt); err != nil {
				return err
			}
			task.Enabled = enabled != 0
			task.LastRun = nullableInt64(lastRun)
			task.NextRun = nullableInt64(nextRun)
			task.LockedAt = nullableInt64(lockedAt)
			task.LastStatus = lastStatus.String
			task.LastError = lastError.String
			task.LockedBy = lockedBy.String
			tasks = append(tasks, task)
		}
		return rows.Err()
	})
	return tasks, err
}

func (s *Store) RecoverSchedulerTasks(ctx context.Context, nodeID string, now int64, leases map[string]time.Duration, cliProcessAlive func(int) bool) error {
	if strings.TrimSpace(nodeID) == "" || now <= 0 || cliProcessAlive == nil {
		return errors.New("scheduler recovery requires node id, current time, and CLI process check")
	}
	return s.Write(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT id, last_status, last_error, locked_by, locked_at, last_run FROM scheduler_tasks`)
		if err != nil {
			return err
		}
		type state struct {
			id, status, lastError, holder sql.NullString
			lockedAt, lastRun             sql.NullInt64
		}
		states := make([]state, 0)
		for rows.Next() {
			var item state
			if err := rows.Scan(&item.id, &item.status, &item.lastError, &item.holder, &item.lockedAt, &item.lastRun); err != nil {
				_ = rows.Close()
				return err
			}
			states = append(states, item)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		for _, item := range states {
			status := item.status.String
			unknown := item.status.Valid && status != "success" && status != "failed" && status != "running" && status != "skipped" && status != "interrupted"
			isRunning := status == "running"
			lease := leases[item.id.String]
			if lease < 10*time.Minute {
				lease = 10 * time.Minute
			}
			cutoff := now - int64(lease.Seconds())
			stale := item.lockedAt.Valid && item.lockedAt.Int64 < cutoff
			own := item.holder.Valid && item.holder.String == nodeID
			deadCLI := false
			if item.holder.Valid && strings.HasPrefix(item.holder.String, "cli:") {
				pid, parseErr := strconv.Atoi(strings.TrimPrefix(item.holder.String, "cli:"))
				deadCLI = parseErr != nil || pid <= 0 || !cliProcessAlive(pid)
			}
			eligible := !item.holder.Valid || own || stale || deadCLI
			if !eligible || (!isRunning && !unknown) {
				continue
			}
			startedAt := now
			if item.lockedAt.Valid {
				startedAt = item.lockedAt.Int64
			} else if item.lastRun.Valid {
				startedAt = item.lastRun.Int64
			}
			result, err := tx.ExecContext(ctx, `UPDATE scheduler_tasks SET last_run = CASE WHEN last_status = 'running' THEN ? ELSE last_run END, last_status = 'interrupted', locked_by = NULL, locked_at = NULL WHERE id = ? AND locked_by IS ? AND locked_at IS ?`, now, item.id.String, item.holder, item.lockedAt)
			if err != nil {
				return err
			}
			changed, err := result.RowsAffected()
			if err != nil || changed != 1 {
				if err != nil {
					return err
				}
				continue
			}
			if isRunning {
				durationMS := (now - startedAt) * 1000
				if durationMS < 0 {
					durationMS = 0
				}
				if _, err := tx.ExecContext(ctx, `INSERT INTO scheduler_history (task_id, started_at, finished_at, status, duration_ms) VALUES (?, ?, ?, 'interrupted', ?)`, item.id.String, startedAt, now, durationMS); err != nil {
					return err
				}
				if _, err := tx.ExecContext(ctx, `DELETE FROM scheduler_history WHERE task_id = ? AND id NOT IN (SELECT id FROM scheduler_history WHERE task_id = ? ORDER BY started_at DESC, id DESC LIMIT 100)`, item.id.String, item.id.String); err != nil {
					return err
				}
			}
		}
		return nil
	})
}

func (s *Store) LoadSchedulerHistory(ctx context.Context, taskID string, limit int) ([]SchedulerHistoryEntry, error) {
	if strings.TrimSpace(taskID) == "" || limit < 1 || limit > 100 {
		return nil, errors.New("scheduler history requires a task id and a limit from 1 to 100")
	}
	entries := make([]SchedulerHistoryEntry, 0, limit)
	err := s.Read(ctx, func(ctx context.Context, db *sql.DB) (queryErr error) {
		rows, err := db.QueryContext(ctx, `SELECT task_id, started_at, finished_at, status, error, duration_ms FROM scheduler_history WHERE task_id = ? ORDER BY started_at DESC, id DESC LIMIT ?`, taskID, limit)
		if err != nil {
			return err
		}
		defer func() {
			if closeErr := rows.Close(); queryErr == nil && closeErr != nil {
				queryErr = closeErr
			}
		}()
		for rows.Next() {
			var entry SchedulerHistoryEntry
			var finishedAt, durationMS sql.NullInt64
			var runError sql.NullString
			if err := rows.Scan(&entry.TaskID, &entry.StartedAt, &finishedAt, &entry.Status, &runError, &durationMS); err != nil {
				return err
			}
			entry.FinishedAt = nullableInt64(finishedAt)
			entry.DurationMS = nullableInt64(durationMS)
			entry.Error = runError.String
			entries = append(entries, entry)
		}
		return rows.Err()
	})
	return entries, err
}

func (s *Store) ConsecutiveSchedulerFailures(ctx context.Context, taskID string, limit int) (int, error) {
	if strings.TrimSpace(taskID) == "" || limit < 1 || limit > 3 {
		return 0, errors.New("scheduler failure count requires a task id and limit from 1 to 3")
	}
	consecutive := 0
	err := s.Read(ctx, func(ctx context.Context, db *sql.DB) (queryErr error) {
		rows, err := db.QueryContext(ctx, `SELECT status FROM scheduler_history WHERE task_id = ? ORDER BY started_at DESC, id DESC LIMIT ?`, taskID, limit)
		if err != nil {
			return err
		}
		defer func() {
			if closeErr := rows.Close(); queryErr == nil && closeErr != nil {
				queryErr = closeErr
			}
		}()
		for rows.Next() {
			var status string
			if err := rows.Scan(&status); err != nil {
				return err
			}
			if status != "failed" {
				break
			}
			consecutive++
		}
		return rows.Err()
	})
	return consecutive, err
}

func (s *Store) AcquireSchedulerTask(ctx context.Context, id, holder string, now int64, lease time.Duration) (bool, error) {
	if strings.TrimSpace(id) == "" || strings.TrimSpace(holder) == "" || lease <= 0 {
		return false, errors.New("scheduler task id, lock holder, and positive lease are required")
	}
	acquired := false
	err := s.Write(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `UPDATE scheduler_tasks SET locked_by = ?, locked_at = ?, last_status = CASE WHEN locked_by IS NOT NULL AND locked_at < ? THEN 'interrupted' ELSE last_status END WHERE id = ? AND enabled = 1 AND (locked_by IS NULL OR locked_at < ?)`, holder, now, now-int64(lease.Seconds()), id, now-int64(lease.Seconds()))
		if err != nil {
			return err
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return err
		}
		acquired = changed == 1
		return nil
	})
	return acquired, err
}

func (s *Store) MarkSchedulerTaskRunning(ctx context.Context, id, holder string) error {
	return s.Write(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `UPDATE scheduler_tasks SET last_status = 'running', last_error = NULL WHERE id = ? AND locked_by = ?`, id, holder)
		if err != nil {
			return err
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if changed != 1 {
			return fmt.Errorf("scheduler task %q is not locked by this holder", id)
		}
		return nil
	})
}

func (s *Store) SetSchedulerTaskNextRun(ctx context.Context, id string, nextRun int64) error {
	return s.Write(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `UPDATE scheduler_tasks SET next_run = ? WHERE id = ?`, nextRun, id)
		if err != nil {
			return err
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if changed != 1 {
			return fmt.Errorf("scheduler task %q does not exist", id)
		}
		return nil
	})
}

func (s *Store) SetSchedulerTaskEnabled(ctx context.Context, id string, enabled bool) error {
	if strings.TrimSpace(id) == "" {
		return errors.New("scheduler task id is required")
	}
	value := 0
	if enabled {
		value = 1
	}
	return s.Write(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `UPDATE scheduler_tasks SET enabled = ? WHERE id = ?`, value, id)
		if err != nil {
			return err
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if changed != 1 {
			return fmt.Errorf("scheduler task %q does not exist", id)
		}
		return nil
	})
}

func (s *Store) UpdateSchedulerTaskConfig(ctx context.Context, id, schedule string, enabled bool) error {
	if strings.TrimSpace(id) == "" || strings.TrimSpace(schedule) == "" {
		return errors.New("scheduler task id and schedule are required")
	}
	value := 0
	if enabled {
		value = 1
	}
	return s.Write(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `UPDATE scheduler_tasks SET schedule = ?, enabled = ? WHERE id = ?`, schedule, value, id)
		if err != nil {
			return err
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if changed != 1 {
			return fmt.Errorf("scheduler task %q does not exist", id)
		}
		return nil
	})
}

func (s *Store) InterruptSchedulerTasks(ctx context.Context, holder string, finishedAt int64) error {
	if strings.TrimSpace(holder) == "" || finishedAt <= 0 {
		return errors.New("scheduler interruption requires a lock holder and positive finish time")
	}
	return s.Write(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT id, locked_at FROM scheduler_tasks WHERE locked_by = ? AND last_status = 'running'`, holder)
		if err != nil {
			return err
		}
		type interruptedTask struct {
			id      string
			started sql.NullInt64
		}
		tasks := make([]interruptedTask, 0)
		for rows.Next() {
			var task interruptedTask
			if err := rows.Scan(&task.id, &task.started); err != nil {
				_ = rows.Close()
				return err
			}
			tasks = append(tasks, task)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		for _, task := range tasks {
			result, err := tx.ExecContext(ctx, `UPDATE scheduler_tasks SET last_run = ?, last_status = 'interrupted', locked_by = NULL, locked_at = NULL WHERE id = ? AND locked_by = ? AND last_status = 'running'`, finishedAt, task.id, holder)
			if err != nil {
				return err
			}
			changed, err := result.RowsAffected()
			if err != nil {
				return err
			}
			if changed != 1 {
				continue
			}
			startedAt := finishedAt
			durationMS := int64(0)
			if task.started.Valid {
				startedAt = task.started.Int64
				durationMS = (finishedAt - startedAt) * 1000
				if durationMS < 0 {
					durationMS = 0
				}
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO scheduler_history (task_id, started_at, finished_at, status, duration_ms) VALUES (?, ?, ?, 'interrupted', ?)`, task.id, startedAt, finishedAt, durationMS); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM scheduler_history WHERE task_id = ? AND id NOT IN (SELECT id FROM scheduler_history WHERE task_id = ? ORDER BY started_at DESC, id DESC LIMIT 100)`, task.id, task.id); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Store) CompleteSchedulerTask(ctx context.Context, run SchedulerRun) error {
	if strings.TrimSpace(run.TaskID) == "" || strings.TrimSpace(run.Holder) == "" || run.StartedAt <= 0 || run.FinishedAt < run.StartedAt || (run.Status != "success" && run.Status != "failed" && run.Status != "skipped" && run.Status != "interrupted") {
		return errors.New("invalid scheduler run completion")
	}
	return s.Write(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `UPDATE scheduler_tasks SET last_run = ?, next_run = COALESCE(?, next_run), last_status = ?, last_error = CASE WHEN ? = 'interrupted' THEN last_error ELSE ? END, run_count = run_count + CASE WHEN ? = 'success' THEN 1 ELSE 0 END, fail_count = fail_count + CASE WHEN ? = 'failed' THEN 1 ELSE 0 END, locked_by = NULL, locked_at = NULL WHERE id = ? AND locked_by = ?`, run.FinishedAt, run.NextRun, run.Status, run.Status, nullableString(run.Error), run.Status, run.Status, run.TaskID, run.Holder)
		if err != nil {
			return err
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if changed != 1 {
			return fmt.Errorf("scheduler task %q does not exist", run.TaskID)
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO scheduler_history (task_id, started_at, finished_at, status, error, duration_ms) VALUES (?, ?, ?, ?, ?, ?)`, run.TaskID, run.StartedAt, run.FinishedAt, run.Status, nullableString(run.Error), run.DurationMS)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `DELETE FROM scheduler_history WHERE task_id = ? AND id NOT IN (SELECT id FROM scheduler_history WHERE task_id = ? ORDER BY started_at DESC, id DESC LIMIT 100)`, run.TaskID, run.TaskID)
		return err
	})
}

func (s *Store) CleanupTokenState(ctx context.Context, now int64, idlePurgeDays int) (TokenCleanupResult, error) {
	result := TokenCleanupResult{}
	var idleBefore int64
	if idlePurgeDays > 0 {
		const minInt64 = -1 << 63
		const maxInt64 = 1<<63 - 1
		days := int64(idlePurgeDays)
		if days <= maxInt64/(24*60*60) {
			seconds := days * (24 * 60 * 60)
			if now >= minInt64+seconds {
				idleBefore = now - seconds
			} else {
				idleBefore = minInt64
			}
		} else {
			idleBefore = minInt64
		}
	}
	var tokenHashes []string
	if idlePurgeDays > 0 {
		err := s.Read(ctx, func(ctx context.Context, db *sql.DB) error {
			rows, err := db.QueryContext(ctx, `SELECT api_tokens.token_hash FROM api_tokens JOIN owners ON owners.id = api_tokens.owner_id WHERE owners.id <> 'system' AND owners.last_seen_at <= ? AND NOT EXISTS (SELECT 1 FROM api_tokens AS recent WHERE recent.owner_id = owners.id AND recent.last_used_at > ?)`, idleBefore, idleBefore)
			if err != nil {
				return err
			}
			defer func() { _ = rows.Close() }()
			for rows.Next() {
				var tokenHash string
				if err := rows.Scan(&tokenHash); err != nil {
					return err
				}
				tokenHashes = append(tokenHashes, tokenHash)
			}
			return rows.Err()
		})
		if err != nil {
			return result, err
		}
		if err := s.beginOwnerTokenMutation(tokenHashes); err != nil {
			return result, err
		}
	}
	err := s.Write(ctx, func(tx *sql.Tx) error {
		deleted, err := tx.ExecContext(ctx, `DELETE FROM token_view_nonces WHERE expires_at <= ?`, now)
		if err != nil {
			return err
		}
		result.ExpiredViewNonces, err = deleted.RowsAffected()
		if err != nil {
			return err
		}
		deleted, err = tx.ExecContext(ctx, `DELETE FROM captcha_challenges WHERE expires_at <= ?`, now)
		if err != nil {
			return err
		}
		result.ExpiredCaptchaChallenges, err = deleted.RowsAffected()
		if err != nil {
			return err
		}
		if idlePurgeDays == 0 {
			return nil
		}
		purged, err := tx.ExecContext(ctx, `DELETE FROM owners WHERE id <> 'system' AND last_seen_at <= ? AND NOT EXISTS (SELECT 1 FROM api_tokens WHERE api_tokens.owner_id = owners.id AND api_tokens.last_used_at > ?)`, idleBefore, idleBefore)
		if err != nil {
			return err
		}
		result.PurgedOwners, err = purged.RowsAffected()
		return err
	})
	if err == nil {
		_ = s.invalidateOwnerTokenCache(tokenHashes)
	}
	return result, err
}

func (s *Store) CreateCaptchaChallenge(ctx context.Context, id, answer string, expiresAt int64) error {
	if len(id) != 32 || strings.TrimSpace(answer) == "" || expiresAt <= 0 {
		return errors.New("captcha challenge requires a 32-character id, answer, and expiry")
	}
	answerHash := sha256.Sum256([]byte(strings.TrimSpace(answer)))
	return s.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO captcha_challenges(id, answer_hash, expires_at) VALUES (?, ?, ?)`, id, hex.EncodeToString(answerHash[:]), expiresAt)
		return err
	})
}

func (s *Store) ConsumeCaptchaChallenge(ctx context.Context, id, answer string, now int64) (bool, error) {
	if len(id) != 32 || now <= 0 {
		return false, nil
	}
	accepted := false
	err := s.Write(ctx, func(tx *sql.Tx) error {
		var storedHash string
		var expiresAt int64
		if err := tx.QueryRowContext(ctx, `SELECT answer_hash, expires_at FROM captcha_challenges WHERE id = ?`, id).Scan(&storedHash, &expiresAt); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil
			}
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM captcha_challenges WHERE id = ?`, id); err != nil {
			return err
		}
		if expiresAt <= now {
			return nil
		}
		answerHash := sha256.Sum256([]byte(strings.TrimSpace(answer)))
		storedBytes, err := hex.DecodeString(storedHash)
		if err != nil || len(storedBytes) != sha256.Size {
			return nil
		}
		accepted = subtle.ConstantTimeCompare(storedBytes, answerHash[:]) == 1
		return nil
	})
	return accepted, err
}

func nullableInt64(value sql.NullInt64) *int64 {
	if !value.Valid {
		return nil
	}
	result := value.Int64
	return &result
}

func nullableString(value string) any {
	if value == "" {
		return nil
	}
	return value
}

func (s *Store) GetOrCreateSecret(ctx context.Context, name string) (string, error) {
	if strings.TrimSpace(name) == "" {
		return "", errors.New("secret name is empty")
	}
	bytes := make([]byte, 32)
	if _, err := cryptorand.Read(bytes); err != nil {
		return "", fmt.Errorf("generate database secret: %w", err)
	}
	candidate := base64.RawStdEncoding.EncodeToString(bytes)
	var value string
	err := s.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO app_secrets(name, value, updated_at) VALUES(?, ?, ?) ON CONFLICT(name) DO NOTHING`, name, candidate, time.Now().UTC().Format(time.RFC3339)); err != nil {
			return err
		}
		return tx.QueryRowContext(ctx, `SELECT value FROM app_secrets WHERE name = ?`, name).Scan(&value)
	})
	if err == nil {
		value, err = s.decryptMirroredSecret(ctx, value)
	}
	return value, err
}

// InitializeGeneratedSecrets atomically creates the generated server secrets that are absent.
func (s *Store) InitializeGeneratedSecrets(ctx context.Context) (map[string]string, error) {
	names := []string{"installation_secret", "cookie_signing_key", "csrf_token_secret"}
	candidates := make(map[string]string, len(names))
	for _, name := range names {
		value := make([]byte, 32)
		if _, err := cryptorand.Read(value); err != nil {
			return nil, fmt.Errorf("generate database secret: %w", err)
		}
		candidates[name] = base64.RawStdEncoding.EncodeToString(value)
	}
	values := make(map[string]string, len(names))
	err := s.Write(ctx, func(tx *sql.Tx) error {
		updatedAt := time.Now().UTC().Format(time.RFC3339)
		for _, name := range names {
			if _, err := tx.ExecContext(ctx, `INSERT INTO app_secrets(name, value, updated_at) VALUES(?, ?, ?) ON CONFLICT(name) DO NOTHING`, name, candidates[name], updatedAt); err != nil {
				return err
			}
			var value string
			if err := tx.QueryRowContext(ctx, `SELECT value FROM app_secrets WHERE name = ?`, name).Scan(&value); err != nil {
				return err
			}
			values[name] = value
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	for _, name := range names {
		value, err := s.decryptMirroredSecret(ctx, values[name])
		if err != nil {
			return nil, err
		}
		values[name] = value
	}
	return values, nil
}

// SetSecret stores an application-owned value in app_secrets.
func (s *Store) SetSecret(ctx context.Context, name, value string) error {
	if strings.TrimSpace(name) == "" || strings.TrimSpace(value) == "" {
		return errors.New("application secret name and value are required")
	}
	return s.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO app_secrets(name, value, updated_at) VALUES(?, ?, ?) ON CONFLICT(name) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`, name, value, time.Now().UTC().Format(time.RFC3339))
		return err
	})
}

type CookieSigningKeyState struct {
	Current       string
	UpdatedAt     any
	Previous      string
	PreviousUntil any
}

func (s *Store) CookieSigningKeyState(ctx context.Context) (CookieSigningKeyState, error) {
	var state CookieSigningKeyState
	err := s.Read(ctx, func(queryContext context.Context, db *sql.DB) error {
		if err := db.QueryRowContext(queryContext, `SELECT value, updated_at FROM app_secrets WHERE name = ?`, "cookie_signing_key").Scan(&state.Current, &state.UpdatedAt); err != nil {
			return err
		}
		err := db.QueryRowContext(queryContext, `SELECT value FROM app_secrets WHERE name = ?`, "cookie_signing_key_previous").Scan(&state.Previous)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if state.Previous != "" {
			return db.QueryRowContext(queryContext, `SELECT value FROM app_secrets WHERE name = ?`, "cookie_signing_key_previous_until").Scan(&state.PreviousUntil)
		}
		return nil
	})
	if err != nil {
		return CookieSigningKeyState{}, err
	}
	state.Current, err = s.decryptMirroredSecret(ctx, state.Current)
	if err != nil {
		return CookieSigningKeyState{}, err
	}
	if state.Previous != "" {
		state.Previous, err = s.decryptMirroredSecret(ctx, state.Previous)
		if err != nil {
			return CookieSigningKeyState{}, err
		}
	}
	return state, nil
}

func (s *Store) RetireExpiredCookieSigningKey(ctx context.Context, now time.Time) error {
	if s.CurrentMirrorMode() == MirrorDegraded {
		return ErrDatabaseDegraded
	}
	return s.Write(ctx, func(tx *sql.Tx) error {
		if s.CurrentMirrorMode() == MirrorDegraded {
			return ErrDatabaseDegraded
		}
		var expiresAt any
		if err := tx.QueryRowContext(ctx, `SELECT value FROM app_secrets WHERE name = ?`, "cookie_signing_key_previous_until").Scan(&expiresAt); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil
			}
			return err
		}
		parsed, err := timestamp.Parse(expiresAt)
		if err != nil || now.Before(parsed) {
			return nil
		}
		_, err = tx.ExecContext(ctx, `DELETE FROM app_secrets WHERE name IN (?, ?)`, "cookie_signing_key_previous", "cookie_signing_key_previous_until")
		return err
	})
}

func (s *Store) RotateCookieSigningKey(ctx context.Context, next string, now time.Time) error {
	decoded, err := base64.RawStdEncoding.DecodeString(next)
	if err != nil || len(decoded) != 32 {
		return errors.New("cookie signing key must be a 32-byte raw base64 value")
	}
	if s.CurrentMirrorMode() == MirrorDegraded {
		return ErrDatabaseDegraded
	}
	now = now.UTC().Truncate(time.Second)
	updatedAt := now.Format(time.RFC3339)
	previousUntil := now.Add(7 * 24 * time.Hour).Format(time.RFC3339)
	return s.Write(ctx, func(tx *sql.Tx) error {
		if s.CurrentMirrorMode() == MirrorDegraded {
			return ErrDatabaseDegraded
		}
		var current string
		if err := tx.QueryRowContext(ctx, `SELECT value FROM app_secrets WHERE name = ?`, "cookie_signing_key").Scan(&current); err != nil {
			return err
		}
		if strings.HasPrefix(current, "enc:v1:") {
			return errors.New("cookie signing key is unavailable in the primary database")
		}
		var previous string
		if err := tx.QueryRowContext(ctx, `SELECT value FROM app_secrets WHERE name = ?`, "cookie_signing_key_previous").Scan(&previous); err == nil {
			return ErrCookieKeyRotationPending
		} else if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if current == next {
			return errors.New("cookie signing key rotation generated the current key")
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO app_secrets(name, value, updated_at) VALUES(?, ?, ?) ON CONFLICT(name) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`, "cookie_signing_key_previous", current, updatedAt); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO app_secrets(name, value, updated_at) VALUES(?, ?, ?) ON CONFLICT(name) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`, "cookie_signing_key_previous_until", previousUntil, updatedAt); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `UPDATE app_secrets SET value = ?, updated_at = ? WHERE name = ?`, next, updatedAt, "cookie_signing_key")
		return err
	})
}

// GetSecret reads an application-owned value without creating one.
func (s *Store) GetSecret(ctx context.Context, name string) (string, bool, error) {
	if strings.TrimSpace(name) == "" {
		return "", false, errors.New("application secret name is empty")
	}
	var value string
	err := s.Read(ctx, func(ctx context.Context, db *sql.DB) error {
		return db.QueryRowContext(ctx, `SELECT value FROM app_secrets WHERE name = ?`, name).Scan(&value)
	})
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err == nil {
		value, err = s.decryptMirroredSecret(ctx, value)
	}
	return value, err == nil, err
}

func (s *Store) decryptMirroredSecret(ctx context.Context, value string) (string, error) {
	if !strings.HasPrefix(value, "enc:v1:") {
		return value, nil
	}
	if s.mirrorConfig.Cipher == nil {
		return "", errors.New("database mirror cannot decrypt application secrets")
	}
	return s.mirrorConfig.Cipher.Decrypt(ctx, value)
}

// DeleteSecret removes an application-owned value from app_secrets.
func (s *Store) DeleteSecret(ctx context.Context, name string) error {
	if strings.TrimSpace(name) == "" {
		return errors.New("application secret name is empty")
	}
	return s.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM app_secrets WHERE name = ?`, name)
		return err
	})
}

func (s *Store) LoadRateLimitCounters(ctx context.Context, maximum int) ([]RateLimitCounter, error) {
	if maximum < 1 {
		maximum = 100000
	}
	counters := make([]RateLimitCounter, 0)
	err := s.Read(ctx, func(ctx context.Context, db *sql.DB) error {
		rows, err := db.QueryContext(ctx, `SELECT key, count, prev_count, window_start, updated_at FROM rate_limits WHERE window_start + 172800 > ? ORDER BY updated_at DESC LIMIT ?`, time.Now().Unix(), maximum)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var counter RateLimitCounter
			if err := rows.Scan(&counter.Key, &counter.Count, &counter.Previous, &counter.WindowStart, &counter.UpdatedAt); err != nil {
				return err
			}
			counters = append(counters, counter)
		}
		return rows.Err()
	})
	return counters, err
}

func (s *Store) SaveRateLimitCounters(ctx context.Context, counters []RateLimitCounter, now time.Time, retention time.Duration) error {
	if retention < 48*time.Hour {
		retention = 48 * time.Hour
	}
	nowUnix := now.Unix()
	return s.Write(ctx, func(tx *sql.Tx) error {
		statement, err := tx.PrepareContext(ctx, `INSERT INTO rate_limits(key, count, prev_count, window_start, updated_at) VALUES(?, ?, ?, ?, ?) ON CONFLICT(key) DO UPDATE SET count=excluded.count, prev_count=excluded.prev_count, window_start=excluded.window_start, updated_at=excluded.updated_at`)
		if err != nil {
			return err
		}
		defer func() { _ = statement.Close() }()
		for _, counter := range counters {
			if _, err := statement.ExecContext(ctx, counter.Key, counter.Count, counter.Previous, counter.WindowStart, nowUnix); err != nil {
				return err
			}
		}
		_, err = tx.ExecContext(ctx, `DELETE FROM rate_limits WHERE window_start + ? <= ?`, int64(retention/time.Second), nowUnix)
		return err
	})
}

func (s *Store) LoadRequestStats(ctx context.Context) (RequestStats, error) {
	var stats RequestStats
	err := s.Read(ctx, func(ctx context.Context, db *sql.DB) error {
		var total int64
		if err := db.QueryRowContext(ctx, `SELECT requests_total FROM health_request_totals WHERE id = 1`).Scan(&total); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if total < 0 {
			return errors.New("stored request total is negative")
		}
		stats.Total = uint64(total)
		rows, err := db.QueryContext(ctx, `SELECT hour_start, request_count FROM health_request_buckets ORDER BY hour_start ASC LIMIT 24`)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var hourStart, count int64
			if err := rows.Scan(&hourStart, &count); err != nil {
				return err
			}
			if hourStart%3600 != 0 || count < 0 {
				return errors.New("stored request bucket is invalid")
			}
			stats.Buckets = append(stats.Buckets, RequestStatsBucket{Hour: hourStart / 3600, Count: uint64(count)})
		}
		return rows.Err()
	})
	if err != nil {
		return RequestStats{}, err
	}
	if len(stats.Buckets) > 24 {
		return RequestStats{}, errors.New("stored request statistics exceed the bucket limit")
	}
	return stats, nil
}

func (s *Store) LoadUpdateCheckResult(ctx context.Context) (*UpdateCheckResult, error) {
	result := &UpdateCheckResult{}
	err := s.Read(ctx, func(ctx context.Context, db *sql.DB) error {
		err := db.QueryRowContext(ctx, `SELECT channel, current_version, latest_version, available, checked_at FROM update_check_state WHERE id = 'server'`).Scan(
			&result.Channel, &result.CurrentVersion, &result.LatestVersion, &result.Available, &result.CheckedAt,
		)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		var taskStatus string
		err = db.QueryRowContext(ctx, `SELECT status FROM scheduler_history WHERE task_id = 'update_check' ORDER BY started_at DESC, id DESC LIMIT 1`).Scan(&taskStatus)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		result.TaskStatus = taskStatus
		return nil
	})
	if err != nil {
		return nil, err
	}
	if result.CheckedAt == 0 && result.TaskStatus == "" {
		return nil, nil
	}
	return result, nil
}

func (s *Store) SaveUpdateCheckResult(ctx context.Context, result UpdateCheckResult) error {
	if result.Channel != "stable" && result.Channel != "beta" && result.Channel != "devel" {
		return errors.New("update check channel is invalid")
	}
	if strings.TrimSpace(result.CurrentVersion) == "" || strings.TrimSpace(result.LatestVersion) == "" {
		return errors.New("update check versions are required")
	}
	if result.CheckedAt <= 0 {
		return errors.New("update check timestamp is invalid")
	}
	return s.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO update_check_state(id, channel, current_version, latest_version, available, checked_at) VALUES('server', ?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET channel = excluded.channel, current_version = excluded.current_version, latest_version = excluded.latest_version, available = excluded.available, checked_at = excluded.checked_at`, result.Channel, result.CurrentVersion, result.LatestVersion, result.Available, result.CheckedAt)
		return err
	})
}

func (s *Store) SaveRequestStats(ctx context.Context, stats RequestStats) error {
	if len(stats.Buckets) > 24 {
		return errors.New("request statistics exceed the bucket limit")
	}
	const maxInt64 = int64(^uint64(0) >> 1)
	if stats.Total > uint64(maxInt64) {
		return errors.New("request total exceeds the database range")
	}
	buckets := make(map[int64]uint64, len(stats.Buckets))
	for _, bucket := range stats.Buckets {
		if bucket.Count > uint64(maxInt64) || bucket.Hour > maxInt64/3600 || bucket.Hour < (-maxInt64-1)/3600 {
			return errors.New("request bucket exceeds the database range")
		}
		hourStart := bucket.Hour * 3600
		if _, exists := buckets[hourStart]; exists {
			return errors.New("request statistics contain duplicate buckets")
		}
		buckets[hourStart] = bucket.Count
	}
	return s.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO health_request_totals(id, requests_total) VALUES(1, ?) ON CONFLICT(id) DO UPDATE SET requests_total = excluded.requests_total`, int64(stats.Total)); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM health_request_buckets`); err != nil {
			return err
		}
		for hourStart, count := range buckets {
			if _, err := tx.ExecContext(ctx, `INSERT INTO health_request_buckets(hour_start, request_count) VALUES(?, ?)`, hourStart, int64(count)); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Store) Close() error {
	if s == nil || s.write == nil {
		return nil
	}
	if s.remote {
		if s.mirror != nil {
			_ = s.mirror.Close()
		}
		return s.write.Close()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, checkpointErr := s.write.ExecContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)")
	readErr := s.read.Close()
	writeErr := s.write.Close()
	if checkpointErr != nil {
		return fmt.Errorf("checkpoint SQLite database: %w", checkpointErr)
	}
	if readErr != nil {
		return readErr
	}
	return writeErr
}

func isBusy(err error) bool {
	if err == nil {
		return false
	}
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "sqlite_busy") || strings.Contains(message, "sqlite_locked") || strings.Contains(message, "database is locked")
}
