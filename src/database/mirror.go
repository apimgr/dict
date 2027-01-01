package database

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/apimgr/dict/src/common/timestamp"
	mysql "github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5/pgconn"
	sqlite "modernc.org/sqlite"
)

var (
	ErrDatabaseSync             = errors.New("database mirror is synchronizing")
	ErrMirrorUnavailable        = errors.New("local database mirror is not available")
	ErrDatabaseDegraded         = errors.New("remote database is unavailable; serving the local mirror")
	ErrCookieKeyRotationPending = errors.New("cookie signing key rotation is already in progress")
)

type MirrorMode string

const (
	MirrorActive   MirrorMode = "active"
	MirrorDegraded MirrorMode = "degraded"
	MirrorSyncing  MirrorMode = "syncing"
	MirrorUnseeded MirrorMode = "unseeded"
)

type MirrorSecretCipher interface {
	Encrypt(context.Context, string) (string, error)
	Decrypt(context.Context, string) (string, error)
}

type MirrorConflict struct {
	Table           string
	RowKey          string
	BaseUpdatedAt   any
	LocalUpdatedAt  any
	RemoteUpdatedAt any
}

type MirrorOptions struct {
	Path         string
	SyncInterval time.Duration
	MaxAge       time.Duration
	Cipher       MirrorSecretCipher
	OnDegraded   func(error)
	OnRecovered  func(MirrorRecoveryResult)
	OnConflict   func(MirrorConflict)
}

type MirrorStatus struct {
	Mode       MirrorMode
	Ready      bool
	Dirty      bool
	JournalLen int64
	LastSync   time.Time
	LastError  string
}

type MirrorRecoveryResult struct {
	Applied        int
	AlreadyApplied int
	Conflicts      int
}

type mirrorTable struct {
	name       string
	primaryKey []string
}

var mirrorTables = []mirrorTable{
	{name: "server_state", primaryKey: []string{"key"}},
	{name: "app_secrets", primaryKey: []string{"name"}},
	{name: "audit_log", primaryKey: []string{"id"}},
	{name: "scheduler_tasks", primaryKey: []string{"id"}},
	{name: "scheduler_history", primaryKey: []string{"id"}},
	{name: "update_check_state", primaryKey: []string{"id"}},
	{name: "backups", primaryKey: []string{"id"}},
	{name: "owners", primaryKey: []string{"id"}},
	{name: "api_tokens", primaryKey: []string{"id"}},
	{name: "token_view_nonces", primaryKey: []string{"nonce"}},
	{name: "captcha_challenges", primaryKey: []string{"id"}},
	{name: "security_reports", primaryKey: []string{"tracking_id"}},
	{name: "security_thanks", primaryKey: []string{"tracking_id"}},
	{name: "security_pgp_key_metadata", primaryKey: []string{"id"}},
	{name: "health_request_totals", primaryKey: []string{"id"}},
	{name: "health_request_buckets", primaryKey: []string{"hour_start"}},
}

func (s *Store) attachMirror(ctx context.Context, options MirrorOptions) error {
	if !s.remote || s.mirror != nil {
		return errors.New("database mirror requires an unwrapped remote Store")
	}
	if strings.TrimSpace(options.Path) == "" {
		return errors.New("remote database requires a local SQLite mirror path")
	}
	if options.SyncInterval <= 0 {
		options.SyncInterval = 30 * time.Second
	}
	if options.MaxAge <= 0 {
		options.MaxAge = time.Hour
	}
	mirror, err := openSQLiteMirror(options.Path, 25)
	if err != nil {
		return fmt.Errorf("open local SQLite mirror: %w", err)
	}
	s.mirror = mirror
	s.primary = &Store{write: s.write, read: s.read, dialect: s.dialect, remote: true, writeTimeout: s.writeTimeout}
	s.mirrorConfig = options
	if err := mirror.EnsureSchema(ctx); err != nil {
		_ = mirror.Close()
		s.mirror = nil
		return fmt.Errorf("ensure local mirror schema: %w", err)
	}
	if err := mirror.EnsureSystemOwner(ctx); err != nil {
		_ = mirror.Close()
		s.mirror = nil
		return fmt.Errorf("ensure local mirror owner: %w", err)
	}
	if err := prepareMirror(ctx, mirror); err != nil {
		_ = mirror.Close()
		s.mirror = nil
		return err
	}
	if mirrorHasSnapshot(ctx, mirror) {
		var mode string
		var ready, dirty int
		if err := mirror.read.QueryRowContext(ctx, `SELECT mode, ready, dirty FROM mirror_control WHERE id = 1`).Scan(&mode, &ready, &dirty); err == nil {
			s.mirrorMu.Lock()
			s.mirrorDirty = dirty != 0
			s.mirrorMu.Unlock()
		}
		if err == nil && ready == 1 && mode == string(MirrorDegraded) {
			s.setMirrorMode(MirrorDegraded)
		} else if err == nil && ready == 1 && mode == string(MirrorActive) {
			s.setMirrorMode(MirrorActive)
		} else if err == nil && ready == 1 && mode == string(MirrorSyncing) {
			s.mirrorMu.Lock()
			s.mirrorMode = MirrorSyncing
			s.mirrorMu.Unlock()
		} else {
			s.setMirrorMode(MirrorUnseeded)
		}
	} else {
		s.setMirrorMode(MirrorUnseeded)
	}
	if err := recoverInterruptedMirrorSync(ctx, mirror); err != nil {
		_ = mirror.Close()
		s.mirror = nil
		return fmt.Errorf("recover interrupted mirror synchronization: %w", err)
	}
	var persistedMode string
	if err := mirror.read.QueryRowContext(ctx, `SELECT mode FROM mirror_control WHERE id = 1`).Scan(&persistedMode); err == nil {
		s.mirrorMu.Lock()
		s.mirrorMode = MirrorMode(persistedMode)
		s.mirrorMu.Unlock()
	}
	if s.currentMirrorMode() == MirrorActive {
		_ = dropMirrorBackups(ctx, mirror)
	}
	return nil
}

func (s *Store) mirrorReady(ctx context.Context) bool {
	if s.mirror == nil || !mirrorHasSnapshot(ctx, s.mirror) {
		return false
	}
	var mode string
	if err := s.mirror.read.QueryRowContext(ctx, `SELECT mode FROM mirror_control WHERE id = 1`).Scan(&mode); err != nil {
		return false
	}
	var ready int
	if err := s.mirror.read.QueryRowContext(ctx, `SELECT ready FROM mirror_control WHERE id = 1`).Scan(&ready); err != nil {
		return false
	}
	var dirty int
	if err := s.mirror.read.QueryRowContext(ctx, `SELECT dirty FROM mirror_control WHERE id = 1`).Scan(&dirty); err != nil {
		return false
	}
	return ready == 1 && dirty == 0 && (mode == string(MirrorActive) || mode == string(MirrorDegraded) || mode == string(MirrorSyncing))
}

func (s *Store) setMirrorMode(mode MirrorMode) {
	s.mirrorMu.Lock()
	s.mirrorMode = mode
	s.mirrorMu.Unlock()
	if s.mirror != nil {
		_ = s.mirror.Write(context.Background(), func(tx *sql.Tx) error {
			_, err := tx.Exec(`UPDATE mirror_control SET mode = ? WHERE id = 1`, string(mode))
			return err
		})
	}
}

func (s *Store) setMirrorState(mode MirrorMode, ready bool) {
	value := 0
	if ready {
		value = 1
	}
	s.mirrorMu.Lock()
	s.mirrorMode = mode
	s.mirrorMu.Unlock()
	if s.mirror != nil {
		_ = s.mirror.Write(context.Background(), func(tx *sql.Tx) error {
			_, err := tx.Exec(`UPDATE mirror_control SET mode = ?, ready = ?, dirty = 0 WHERE id = 1`, string(mode), value)
			return err
		})
	}
}

func (s *Store) setMirrorDirty(dirty bool) {
	s.mirrorMu.Lock()
	s.mirrorDirty = dirty
	s.mirrorMu.Unlock()
	if s.mirror != nil {
		value := 0
		if dirty {
			value = 1
		}
		_ = s.mirror.Write(context.Background(), func(tx *sql.Tx) error {
			_, err := tx.Exec(`UPDATE mirror_control SET dirty = ? WHERE id = 1`, value)
			return err
		})
	}
}

func (s *Store) MirrorStatus(ctx context.Context) (MirrorStatus, error) {
	if s == nil || s.mirror == nil {
		return MirrorStatus{}, errors.New("database mirror is not configured")
	}
	s.mirrorMu.RLock()
	status := MirrorStatus{Mode: s.mirrorMode, Dirty: s.mirrorDirty}
	s.mirrorMu.RUnlock()
	var count int64
	if err := s.mirror.read.QueryRowContext(ctx, `SELECT COUNT(*) FROM cache_meta`).Scan(&count); err != nil {
		return status, err
	}
	var persistedDirty int
	if err := s.mirror.read.QueryRowContext(ctx, `SELECT dirty FROM mirror_control WHERE id = 1`).Scan(&persistedDirty); err != nil {
		return status, err
	}
	status.Dirty = status.Dirty || persistedDirty != 0
	status.Ready = count > 0 && persistedDirty == 0 && (status.Mode == MirrorActive || status.Mode == MirrorDegraded)
	if err := s.mirror.read.QueryRowContext(ctx, `SELECT COUNT(*) FROM mirror_journal`).Scan(&status.JournalLen); err != nil {
		return status, err
	}
	var lastSync sql.NullString
	if err := s.mirror.read.QueryRowContext(ctx, `SELECT MAX(synced_at) FROM cache_meta`).Scan(&lastSync); err != nil {
		return status, err
	}
	if lastSync.Valid {
		status.LastSync, _ = timestamp.Parse(lastSync.String)
	}
	return status, nil
}

func prepareMirror(ctx context.Context, mirror *Store) error {
	if err := mirror.writeWithTimeout(ctx, 5*time.Minute, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS mirror_control (id INTEGER PRIMARY KEY CHECK (id = 1), mode TEXT NOT NULL, ready INTEGER NOT NULL DEFAULT 0, dirty INTEGER NOT NULL DEFAULT 0)`); err != nil {
			return fmt.Errorf("create mirror control table: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO mirror_control(id, mode) VALUES(1, 'unseeded') ON CONFLICT(id) DO NOTHING`); err != nil {
			return fmt.Errorf("initialize mirror control: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS cache_meta (table_name TEXT PRIMARY KEY, synced_at TEXT NOT NULL, watermark TEXT)`); err != nil {
			return fmt.Errorf("create mirror metadata table: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS mirror_journal (seq INTEGER PRIMARY KEY AUTOINCREMENT, table_name TEXT NOT NULL, row_key TEXT NOT NULL, op TEXT NOT NULL CHECK (op IN ('insert', 'update', 'delete')), row_data TEXT, base_updated_at, base_row TEXT, written_at TEXT NOT NULL)`); err != nil {
			return fmt.Errorf("create mirror journal: %w", err)
		}
		return nil
	}); err != nil {
		return err
	}
	return createMirrorTriggers(ctx, mirror)
}

func mirrorBackupName(table string) string { return "srv_mirror_backup_" + table }

func ensureMirrorBackup(ctx context.Context, tx *sql.Tx, table string) error {
	if !validMirrorStorageTable(table) {
		return fmt.Errorf("unsupported mirror backup table %q", table)
	}
	name := mirrorBackupName(table)
	var exists int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?`, name).Scan(&exists); err != nil {
		return err
	}
	if exists != 0 {
		return nil
	}
	columns, err := sqliteColumnsTx(ctx, tx, "srv_"+table)
	if err != nil {
		return err
	}
	quoted := quoteSQLiteColumns(columns)
	_, err = tx.ExecContext(ctx, `CREATE TABLE `+quoteSQLiteIdentifier(name)+` AS SELECT `+quoted+` FROM `+quoteSQLiteIdentifier("srv_"+table))
	return err
}

func recoverInterruptedMirrorSync(ctx context.Context, mirror *Store) error {
	var mode string
	var ready int
	if err := mirror.read.QueryRowContext(ctx, `SELECT mode, ready FROM mirror_control WHERE id = 1`).Scan(&mode, &ready); err != nil {
		return err
	}
	if mode != string(MirrorSyncing) {
		return nil
	}
	if ready == 0 {
		if err := mirror.Write(ctx, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `UPDATE mirror_control SET mode = ? WHERE id = 1`, string(MirrorUnseeded))
			return err
		}); err != nil {
			return err
		}
		return dropMirrorBackups(ctx, mirror)
	}
	return mirror.writeWithTimeout(ctx, 60*time.Second, func(tx *sql.Tx) error {
		for _, table := range append(append([]mirrorTable(nil), mirrorTables...), mirrorTable{name: "cache_meta"}) {
			if err := restoreMirrorBackupTx(ctx, tx, table.name); err != nil {
				return err
			}
		}
		_, err := tx.ExecContext(ctx, `UPDATE mirror_control SET mode = ?, ready = 1 WHERE id = 1`, string(MirrorDegraded))
		return err
	})
}

func restoreMirrorBackupTx(ctx context.Context, tx *sql.Tx, table string) error {
	if !validMirrorStorageTable(table) {
		return fmt.Errorf("unsupported mirror restore table %q", table)
	}
	backup := mirrorBackupName(table)
	var exists int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?`, backup).Scan(&exists); err != nil {
		return err
	}
	if exists == 0 {
		return nil
	}
	actual := "srv_" + table
	actualColumns, err := sqliteColumnsTx(ctx, tx, actual)
	if err != nil {
		if isMissingTable(err) {
			_, dropErr := tx.ExecContext(ctx, `DROP TABLE `+quoteSQLiteIdentifier(backup))
			return dropErr
		}
		return err
	}
	backupColumns, err := sqliteColumnsTx(ctx, tx, backup)
	if err != nil {
		return err
	}
	columns := make([]string, 0, len(backupColumns))
	for _, column := range backupColumns {
		if containsString(actualColumns, column) {
			columns = append(columns, quoteSQLiteIdentifier(column))
		}
	}
	if len(columns) == 0 {
		return fmt.Errorf("mirror backup %q has no columns in common with %q", backup, actual)
	}
	_, err = tx.ExecContext(ctx, `DELETE FROM `+quoteSQLiteIdentifier(actual))
	if err != nil && !isMissingTable(err) {
		return err
	}
	columnList := strings.Join(columns, ", ")
	if _, err := tx.ExecContext(ctx, `INSERT INTO `+quoteSQLiteIdentifier(actual)+` (`+columnList+`) SELECT `+columnList+` FROM `+quoteSQLiteIdentifier(backup)); err != nil && !isMissingTable(err) {
		return err
	}
	_, err = tx.ExecContext(ctx, `DROP TABLE `+quoteSQLiteIdentifier(backup))
	return err
}

func dropMirrorBackups(ctx context.Context, mirror *Store) error {
	return mirror.writeWithTimeout(ctx, 60*time.Second, func(tx *sql.Tx) error {
		for _, table := range append(append([]mirrorTable(nil), mirrorTables...), mirrorTable{name: "cache_meta"}) {
			backup := mirrorBackupName(table.name)
			if _, err := tx.ExecContext(ctx, `DROP TABLE IF EXISTS `+quoteSQLiteIdentifier(backup)); err != nil {
				return err
			}
		}
		return nil
	})
}

func openSQLiteMirror(path string, readers int) (*Store, error) {
	if !filepath.IsAbs(path) {
		return nil, errors.New("SQLite mirror path must be absolute")
	}
	directory := filepath.Dir(path)
	_, directoryErr := os.Lstat(directory)
	directoryCreated := errors.Is(directoryErr, os.ErrNotExist)
	if directoryErr != nil && !directoryCreated {
		return nil, fmt.Errorf("inspect SQLite mirror directory: %w", directoryErr)
	}
	if err := os.MkdirAll(directory, 0700); err != nil {
		return nil, fmt.Errorf("create SQLite mirror directory: %w", err)
	}
	if directoryCreated {
		if err := os.Chmod(directory, 0700); err != nil {
			return nil, fmt.Errorf("secure SQLite mirror directory: %w", err)
		}
	}
	if err := os.Chmod(directory, 0700); err != nil {
		return nil, fmt.Errorf("secure SQLite mirror directory: %w", err)
	}
	info, statErr := os.Lstat(path)
	created := errors.Is(statErr, os.ErrNotExist)
	if statErr != nil && !created {
		return nil, fmt.Errorf("inspect SQLite mirror path: %w", statErr)
	}
	if !created {
		if !info.Mode().IsRegular() {
			return nil, errors.New("SQLite mirror path must be a regular file")
		}
		if err := os.Chmod(path, 0600); err != nil {
			return nil, fmt.Errorf("secure SQLite mirror file: %w", err)
		}
	}
	base := sqliteDSN(path, "_pragma=busy_timeout(10000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=foreign_keys(1)")
	store := &Store{path: path, dialect: dialectLibSQL, writeTimeout: writeTimeout}
	writeConnector, err := sqlite.NewConnector(base + "&_txlock=immediate")
	if err != nil {
		return nil, fmt.Errorf("configure SQLite mirror writer: %w", err)
	}
	store.write = sql.OpenDB(instrumentingConnector{Connector: sqlRewriteConnector{Connector: writeConnector, dialect: dialectLibSQL}, observer: store.writeMetricsObserver})
	store.write.SetMaxOpenConns(1)
	store.write.SetMaxIdleConns(1)
	readConnector, err := sqlite.NewConnector(base + "&_pragma=query_only(1)")
	if err != nil {
		_ = store.write.Close()
		return nil, fmt.Errorf("configure SQLite mirror reader: %w", err)
	}
	store.read = sql.OpenDB(instrumentingConnector{Connector: sqlRewriteConnector{Connector: readConnector, dialect: dialectLibSQL}, observer: store.writeMetricsObserver})
	if readers < 1 {
		readers = 25
	}
	store.read.SetMaxOpenConns(readers)
	store.read.SetMaxIdleConns(readers)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := store.verifyWAL(ctx); err != nil {
		_ = store.read.Close()
		_ = store.write.Close()
		return nil, err
	}
	if err := os.Chmod(path, 0600); err != nil {
		_ = store.read.Close()
		_ = store.write.Close()
		return nil, fmt.Errorf("secure SQLite mirror file: %w", err)
	}
	return store, nil
}

func createMirrorTriggers(ctx context.Context, mirror *Store) error {
	return mirror.writeWithTimeout(ctx, 5*time.Minute, func(tx *sql.Tx) error {
		for _, table := range mirrorTables {
			columns, err := sqliteColumns(ctx, mirror, table.name)
			if err != nil {
				if isMissingTable(err) {
					continue
				}
				return err
			}
			if len(columns) == 0 {
				continue
			}
			primary := table.primaryKey
			if len(primary) == 0 {
				continue
			}
			for _, operation := range []string{"insert", "update", "delete"} {
				triggerName := "mirror_journal_" + table.name + "_" + operation
				if _, err := tx.ExecContext(ctx, `DROP TRIGGER IF EXISTS `+quoteSQLiteIdentifier(triggerName)); err != nil {
					return fmt.Errorf("replace mirror trigger %q: %w", triggerName, err)
				}
				if _, err := tx.ExecContext(ctx, mirrorTriggerSQL(triggerName, "srv_"+table.name, primary, columns, operation)); err != nil {
					return fmt.Errorf("create mirror trigger %q: %w", triggerName, err)
				}
			}
		}
		return nil
	})
}

func mirrorTriggerSQL(triggerName, table string, primary, columns []string, operation string) string {
	keyRow := "NEW"
	base := "NULL"
	if operation == "update" || operation == "delete" {
		keyRow = "OLD"
		base = sqliteJSONObject("OLD", columns)
	}
	rowKey := sqliteJSONObject(keyRow, primary)
	rowData := "NULL"
	if operation != "delete" {
		rowData = sqliteJSONObject("NEW", columns)
	}
	baseUpdated := "NULL"
	if containsString(columns, "updated_at") && operation != "insert" {
		baseUpdated = "OLD.updated_at"
	}
	return `CREATE TRIGGER ` + quoteSQLiteIdentifier(triggerName) + ` AFTER ` + strings.ToUpper(operation) + ` ON ` + quoteSQLiteIdentifier(table) + ` WHEN (SELECT mode FROM mirror_control WHERE id = 1) = 'degraded' BEGIN INSERT INTO mirror_journal(table_name, row_key, op, row_data, base_updated_at, base_row, written_at) VALUES (` + quoteSQLiteLiteral(table) + `, ` + rowKey + `, ` + quoteSQLiteLiteral(operation) + `, ` + rowData + `, ` + baseUpdated + `, ` + base + `, strftime('%Y-%m-%dT%H:%M:%fZ', 'now')); END`
}

func sqliteJSONObject(prefix string, columns []string) string {
	parts := make([]string, 0, len(columns)*2)
	for _, column := range columns {
		value := prefix + "." + quoteSQLiteIdentifier(column)
		jsonValue := `json(CASE WHEN typeof(` + value + `) = 'blob' THEN json_object('$mirror_blob', hex(` + value + `)) ELSE json_quote(` + value + `) END)`
		parts = append(parts, quoteSQLiteLiteral(column), jsonValue)
	}
	return `json_object(` + strings.Join(parts, ", ") + `)`
}

func sqliteColumns(ctx context.Context, mirror *Store, table string) ([]string, error) {
	if !validMirrorStorageTable(table) {
		return nil, fmt.Errorf("unsupported mirror table %q", table)
	}
	return sqliteColumnsQuery(ctx, mirror.read, "srv_"+table)
}

func sqliteColumnsTx(ctx context.Context, tx *sql.Tx, table string) ([]string, error) {
	if !validMirrorTableIdentifier(table) {
		return nil, fmt.Errorf("unsupported mirror table %q", table)
	}
	return sqliteColumnsQuery(ctx, tx, table)
}

type mirrorQueryContext interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

func sqliteColumnsQuery(ctx context.Context, queryer mirrorQueryContext, table string) ([]string, error) {
	rows, err := queryer.QueryContext(ctx, `PRAGMA table_info(`+quoteSQLiteIdentifier(table)+`)`)
	if err != nil {
		return nil, fmt.Errorf("inspect mirror table %q: %w", table, err)
	}
	defer func() { _ = rows.Close() }()
	var columns []string
	for rows.Next() {
		var ordinal, notNull, primary int
		var name, columnType string
		var defaultValue sql.NullString
		if err := rows.Scan(&ordinal, &name, &columnType, &notNull, &defaultValue, &primary); err != nil {
			return nil, err
		}
		columns = append(columns, name)
	}
	return columns, rows.Err()
}

func quoteSQLiteColumns(columns []string) string {
	quoted := make([]string, len(columns))
	for index, column := range columns {
		quoted[index] = quoteSQLiteIdentifier(column)
	}
	return strings.Join(quoted, ", ")
}

func validMirrorTableIdentifier(table string) bool {
	return identifierRE.MatchString(table) && (strings.HasPrefix(table, "srv_") || table == "cache_meta")
}

func validMirrorStorageTable(table string) bool {
	if table == "cache_meta" {
		return true
	}
	for _, candidate := range mirrorTables {
		if candidate.name == table {
			return true
		}
	}
	return false
}

func quoteSQLiteIdentifier(value string) string {
	return `"` + strings.ReplaceAll(value, `"`, `""`) + `"`
}
func quoteSQLiteLiteral(value string) string { return `'` + strings.ReplaceAll(value, `'`, `''`) + `'` }
func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}
func isMissingTable(err error) bool {
	return err != nil && strings.Contains(strings.ToLower(err.Error()), "no such table")
}

func mirrorHasSnapshot(ctx context.Context, mirror *Store) bool {
	var ready int
	return mirror.read.QueryRowContext(ctx, `SELECT ready FROM mirror_control WHERE id = 1`).Scan(&ready) == nil && ready == 1
}

func (s *Store) writeMirrored(ctx context.Context, timeout time.Duration, callback func(*sql.Tx) error) error {
	s.mirrorGate.RLock()
	defer s.mirrorGate.RUnlock()
	s.mirrorMu.RLock()
	mode := s.mirrorMode
	s.mirrorMu.RUnlock()
	if mode == MirrorSyncing {
		return ErrDatabaseSync
	}
	if mode == MirrorDegraded {
		return s.writeMirrorOnly(ctx, timeout, callback, true)
	}
	if mode == MirrorUnseeded {
		return ErrMirrorUnavailable
	}
	remoteErr := s.writePrimary(ctx, timeout, callback)
	if remoteErr != nil {
		if !isConnectionFailure(remoteErr) {
			return remoteErr
		}
		s.degrade(remoteErr)
		return s.writeMirrorOnly(ctx, timeout, callback, true)
	}
	localCallback := func(tx *sql.Tx) error {
		if err := callback(tx); err != nil {
			return err
		}
		return s.protectMirrorSecrets(ctx, tx)
	}
	if err := s.mirror.writeWithTimeout(ctx, timeout, localCallback); err != nil {
		s.setMirrorDirty(true)
		return nil
	}
	return nil
}

func (s *Store) writePrimary(ctx context.Context, timeout time.Duration, callback func(*sql.Tx) error) error {
	primary := s.primary
	if primary == nil {
		return errors.New("remote database primary is unavailable")
	}
	return primary.writeWithTimeout(ctx, timeout, callback)
}

func (s *Store) writeMirrorOnly(ctx context.Context, timeout time.Duration, callback func(*sql.Tx) error, journal bool) error {
	wrapped := callback
	if journal {
		wrapped = func(tx *sql.Tx) error {
			if err := callback(tx); err != nil {
				return err
			}
			return s.protectMirrorSecrets(ctx, tx)
		}
	}
	return s.mirror.writeWithTimeout(ctx, timeout, wrapped)
}

func (s *Store) protectMirrorSecrets(ctx context.Context, tx *sql.Tx) error {
	if s.mirrorConfig.Cipher == nil {
		return errors.New("database mirror requires an encryption-key-backed secret cipher")
	}
	rows, err := tx.QueryContext(ctx, `SELECT name, value FROM app_secrets`)
	if err != nil {
		return err
	}
	type secretRow struct{ name, value string }
	var secrets []secretRow
	for rows.Next() {
		var row secretRow
		if err := rows.Scan(&row.name, &row.value); err != nil {
			_ = rows.Close()
			return err
		}
		secrets = append(secrets, row)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, row := range secrets {
		if strings.HasPrefix(row.value, "enc:v1:") {
			continue
		}
		ciphertext, err := s.mirrorConfig.Cipher.Encrypt(ctx, row.value)
		if err != nil {
			return fmt.Errorf("encrypt mirrored application secret %q: %w", row.name, err)
		}
		if !strings.HasPrefix(ciphertext, "enc:v1:") {
			return fmt.Errorf("mirror cipher returned an invalid ciphertext for secret %q", row.name)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE app_secrets SET value = ? WHERE name = ?`, ciphertext, row.name); err != nil {
			return err
		}
	}
	return s.protectJournalSecrets(ctx, tx)
}

func (s *Store) protectJournalSecrets(ctx context.Context, tx *sql.Tx) error {
	rows, err := tx.QueryContext(ctx, `SELECT seq, row_data, base_row FROM mirror_journal WHERE table_name = 'srv_app_secrets' AND op IN ('insert', 'update')`)
	if err != nil {
		return err
	}
	type journalSecret struct {
		seq              int64
		rowData, baseRow sql.NullString
	}
	var entries []journalSecret
	for rows.Next() {
		var entry journalSecret
		if err := rows.Scan(&entry.seq, &entry.rowData, &entry.baseRow); err != nil {
			_ = rows.Close()
			return err
		}
		entries = append(entries, entry)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.rowData.Valid {
			encoded, err := s.encryptSecretJSON(ctx, entry.rowData.String)
			if err != nil {
				return err
			}
			entry.rowData.String = encoded
		}
		if entry.baseRow.Valid {
			encoded, err := s.encryptSecretJSON(ctx, entry.baseRow.String)
			if err != nil {
				return err
			}
			entry.baseRow.String = encoded
		}
		if _, err := tx.ExecContext(ctx, `UPDATE mirror_journal SET row_data = ?, base_row = ? WHERE seq = ?`, entry.rowData, entry.baseRow, entry.seq); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) encryptSecretJSON(ctx context.Context, encoded string) (string, error) {
	if s.mirrorConfig.Cipher == nil {
		return "", errors.New("database mirror requires a secret cipher")
	}
	var row map[string]any
	if err := json.Unmarshal([]byte(encoded), &row); err != nil {
		return "", err
	}
	value, ok := row["value"].(string)
	if !ok || strings.HasPrefix(value, "enc:v1:") {
		return encoded, nil
	}
	ciphertext, err := s.mirrorConfig.Cipher.Encrypt(ctx, value)
	if err != nil {
		return "", err
	}
	if !strings.HasPrefix(ciphertext, "enc:v1:") {
		return "", errors.New("mirror cipher returned invalid ciphertext")
	}
	row["value"] = ciphertext
	data, err := json.Marshal(row)
	return string(data), err
}

func (s *Store) degrade(err error) {
	s.mirrorMu.Lock()
	notify := !s.mirrorDegradedNotified
	s.mirrorDegradedNotified = true
	s.mirrorMode = MirrorDegraded
	s.mirrorMu.Unlock()
	s.setMirrorMode(MirrorDegraded)
	if notify && s.mirrorConfig.OnDegraded != nil {
		s.mirrorConfig.OnDegraded(err)
	}
}

func (s *Store) readMirrored(ctx context.Context, callback func(context.Context, *sql.DB) error) error {
	s.mirrorMu.RLock()
	mode, dirty := s.mirrorMode, s.mirrorDirty
	s.mirrorMu.RUnlock()
	if mode == MirrorUnseeded {
		return ErrMirrorUnavailable
	}
	if mode == MirrorDegraded {
		return callback(ctx, s.mirror.read)
	}
	if mode == MirrorSyncing {
		return callback(ctx, s.mirror.read)
	}
	if dirty || !s.mirrorFresh(ctx) {
		err := callback(ctx, s.read)
		if err != nil && isConnectionFailure(err) {
			s.degrade(err)
			return callback(ctx, s.mirror.read)
		}
		return err
	}
	err := callback(ctx, s.mirror.read)
	if err != nil && isConnectionFailure(err) {
		s.degrade(err)
		return callback(ctx, s.mirror.read)
	}
	return err
}

func (s *Store) mirrorFresh(ctx context.Context) bool {
	var oldest sql.NullString
	if err := s.mirror.read.QueryRowContext(ctx, `SELECT MIN(synced_at) FROM cache_meta`).Scan(&oldest); err != nil || !oldest.Valid {
		return false
	}
	when, err := timestamp.Parse(oldest.String)
	return err == nil && time.Since(when) <= s.mirrorConfig.MaxAge
}

func isConnectionFailure(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	var networkError net.Error
	if errors.As(err, &networkError) {
		return true
	}
	if errors.Is(err, driver.ErrBadConn) || errors.Is(err, sql.ErrConnDone) || errors.Is(err, net.ErrClosed) {
		return true
	}
	var stateError interface{ SQLState() string }
	if errors.As(err, &stateError) && strings.HasPrefix(stateError.SQLState(), "08") {
		return true
	}
	var pgError *pgconn.PgError
	if errors.As(err, &pgError) && strings.HasPrefix(pgError.Code, "08") {
		return true
	}
	var mysqlError *mysql.MySQLError
	if errors.As(err, &mysqlError) {
		switch mysqlError.Number {
		case 1042, 2002, 2003, 2006, 2013, 2055:
			return true
		}
	}
	message := strings.ToLower(err.Error())
	for _, fragment := range []string{"connection refused", "connection reset", "connection closed", "connection is closed", "failed to connect", "could not connect", "dial tcp", "broken pipe", "server has gone away", "bad connection", "network is unreachable", "transport is closing", "i/o timeout", "tls handshake timeout", "connection timed out"} {
		if strings.Contains(message, fragment) {
			return true
		}
	}
	return false
}

func (s *Store) SyncMirror(ctx context.Context) error {
	if s == nil || s.mirror == nil {
		return errors.New("database mirror is not configured")
	}
	s.mirrorSyncMu.Lock()
	defer s.mirrorSyncMu.Unlock()
	var previous MirrorMode
	recovery := MirrorRecoveryResult{}
	for {
		if s.currentMirrorMode() == MirrorDegraded {
			count, err := s.replayMirrorJournal(ctx)
			if err != nil {
				if isConnectionFailure(err) {
					s.degrade(err)
				}
				return err
			}
			recovery.Applied += count.Applied
			recovery.AlreadyApplied += count.AlreadyApplied
			recovery.Conflicts += count.Conflicts
		}
		s.mirrorGate.Lock()
		journalCount, err := s.mirrorJournalCount(ctx)
		if err != nil {
			s.mirrorGate.Unlock()
			return err
		}
		if journalCount > 0 {
			s.setMirrorMode(MirrorDegraded)
			s.mirrorGate.Unlock()
			continue
		}
		previous = s.currentMirrorMode()
		s.setMirrorMode(MirrorSyncing)
		s.mirrorGate.Unlock()
		break
	}
	s.mirrorMu.RLock()
	fullSync := previous == MirrorDegraded || previous == MirrorUnseeded || s.mirrorDirty
	s.mirrorMu.RUnlock()
	for _, table := range mirrorTables {
		if err := s.syncMirrorTable(ctx, table, fullSync); err != nil {
			if restoreErr := recoverInterruptedMirrorSync(ctx, s.mirror); restoreErr != nil {
				s.setMirrorDirty(true)
				return fmt.Errorf("sync mirror table %q failed: %v; restoring prior snapshot failed: %w", table.name, err, restoreErr)
			}
			if isConnectionFailure(err) {
				s.degrade(err)
			} else if previous == MirrorDegraded {
				s.setMirrorMode(MirrorDegraded)
			} else {
				s.setMirrorMode(previous)
			}
			return fmt.Errorf("sync mirror table %q: %w", table.name, err)
		}
	}
	s.mirrorGate.Lock()
	journalCount, err := s.mirrorJournalCount(ctx)
	if err != nil || journalCount != 0 {
		s.setMirrorMode(MirrorDegraded)
		s.mirrorGate.Unlock()
		if err != nil {
			return err
		}
		return errors.New("mirror journal changed during synchronization")
	}
	s.mirrorMu.Lock()
	s.mirrorDirty = false
	s.mirrorMu.Unlock()
	s.setMirrorState(MirrorActive, true)
	_ = dropMirrorBackups(ctx, s.mirror)
	s.mirrorGate.Unlock()
	if previous == MirrorDegraded && s.mirrorConfig.OnRecovered != nil {
		s.mirrorConfig.OnRecovered(recovery)
	}
	if previous == MirrorDegraded {
		s.mirrorMu.Lock()
		s.mirrorDegradedNotified = false
		s.mirrorMu.Unlock()
	}
	return nil
}

func (s *Store) mirrorJournalCount(ctx context.Context) (int64, error) {
	var count int64
	err := s.mirror.read.QueryRowContext(ctx, `SELECT COUNT(*) FROM mirror_journal`).Scan(&count)
	return count, err
}

func (s *Store) RunMirror(ctx context.Context) error {
	if s == nil || s.mirror == nil {
		return errors.New("database mirror is not configured")
	}
	ticker := time.NewTicker(s.mirrorConfig.SyncInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			if err := s.SyncMirror(ctx); err != nil && !isConnectionFailure(err) {
				return err
			}
		}
	}
}

func (s *Store) currentMirrorMode() MirrorMode {
	s.mirrorMu.RLock()
	defer s.mirrorMu.RUnlock()
	return s.mirrorMode
}

func (s *Store) CurrentMirrorMode() MirrorMode {
	if s == nil || s.mirror == nil {
		return ""
	}
	return s.currentMirrorMode()
}

func (s *Store) syncMirrorTable(ctx context.Context, table mirrorTable, full bool) error {
	queryContext, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	columns, types, err := remoteTableColumns(queryContext, s.read, s.dialect, table)
	if err != nil {
		if isMissingTable(err) {
			return nil
		}
		return err
	}
	hasUpdatedAt := containsString(columns, "updated_at")
	var priorWatermark sql.NullString
	if !full && hasUpdatedAt {
		err := s.mirror.read.QueryRowContext(queryContext, `SELECT watermark FROM cache_meta WHERE table_name = ?`, "srv_"+table.name).Scan(&priorWatermark)
		if errors.Is(err, sql.ErrNoRows) {
			full = true
		} else if err != nil {
			return err
		}
	}
	query := `SELECT ` + strings.Join(columns, ", ") + ` FROM ` + table.name
	var changedArgs []any
	if !full && hasUpdatedAt && priorWatermark.Valid {
		query += ` WHERE updated_at >= ?`
		changedArgs = append(changedArgs, priorWatermark.String)
	}
	rows, err := s.read.QueryContext(queryContext, query, changedArgs...)
	if err != nil {
		return err
	}
	var records [][]any
	for rows.Next() {
		values := make([]any, len(columns))
		destinations := make([]any, len(columns))
		for index := range values {
			destinations[index] = &values[index]
		}
		if err := rows.Scan(destinations...); err != nil {
			_ = rows.Close()
			return err
		}
		if table.name == "app_secrets" {
			if err := s.encryptSecretRecord(queryContext, columns, values); err != nil {
				_ = rows.Close()
				return err
			}
		}
		records = append(records, values)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	remoteKeys := make(map[string]bool)
	keyRows, err := s.read.QueryContext(queryContext, `SELECT `+strings.Join(table.primaryKey, ", ")+` FROM `+table.name)
	if err != nil {
		return err
	}
	for keyRows.Next() {
		values := make([]any, len(table.primaryKey))
		destinations := make([]any, len(values))
		for index := range values {
			destinations[index] = &values[index]
		}
		if err := keyRows.Scan(destinations...); err != nil {
			_ = keyRows.Close()
			return err
		}
		key := make(map[string]any, len(values))
		for index, name := range table.primaryKey {
			key[name] = values[index]
		}
		encoded, err := json.Marshal(key)
		if err != nil {
			_ = keyRows.Close()
			return err
		}
		remoteKeys[string(encoded)] = true
	}
	if err := keyRows.Err(); err != nil {
		_ = keyRows.Close()
		return err
	}
	if err := keyRows.Close(); err != nil {
		return err
	}
	localColumns, err := sqliteColumns(queryContext, s.mirror, table.name)
	if err != nil {
		return err
	}
	if len(localColumns) == 0 {
		if err := createMirrorTable(queryContext, s.mirror, table, columns, types); err != nil {
			return err
		}
		localColumns, err = sqliteColumns(queryContext, s.mirror, table.name)
		if err != nil {
			return err
		}
	}
	allowed := make(map[string]bool, len(localColumns))
	for _, name := range localColumns {
		allowed[name] = true
	}
	for _, name := range columns {
		if !allowed[name] {
			return fmt.Errorf("mirror table %q is missing current column %q; reset the local database", table.name, name)
		}
	}
	if err := createMirrorTriggers(queryContext, s.mirror); err != nil {
		return err
	}
	var watermark any
	if hasUpdatedAt {
		if err := s.read.QueryRowContext(queryContext, `SELECT MAX(updated_at) FROM `+table.name).Scan(&watermark); err != nil {
			return err
		}
		watermark = normalizeMirrorValue(watermark)
	}
	return s.mirror.writeWithTimeout(queryContext, 60*time.Second, func(tx *sql.Tx) error {
		actualTable := `srv_` + table.name
		if err := ensureMirrorBackup(queryContext, tx, table.name); err != nil {
			return err
		}
		if err := ensureMirrorBackup(queryContext, tx, "cache_meta"); err != nil {
			return err
		}
		if full {
			if _, err := tx.ExecContext(queryContext, `DELETE FROM `+actualTable); err != nil {
				return err
			}
		}
		placeholders := strings.TrimSuffix(strings.Repeat("?,", len(columns)), ",")
		quotedColumns := make([]string, len(columns))
		for index, column := range columns {
			quotedColumns[index] = quoteSQLiteIdentifier(column)
		}
		insertSQL := `INSERT INTO ` + actualTable + ` (` + strings.Join(quotedColumns, ",") + `) VALUES (` + placeholders + `)`
		if !full {
			updates := make([]string, 0, len(columns)-len(table.primaryKey))
			for _, column := range columns {
				if !containsString(table.primaryKey, column) {
					updates = append(updates, quoteSQLiteIdentifier(column)+" = excluded."+quoteSQLiteIdentifier(column))
				}
			}
			if len(updates) > 0 {
				insertSQL += ` ON CONFLICT (` + strings.Join(table.primaryKey, ", ") + `) DO UPDATE SET ` + strings.Join(updates, ", ")
			}
		}
		for _, record := range records {
			if _, err := tx.ExecContext(queryContext, insertSQL, record...); err != nil {
				return err
			}
		}
		if !full {
			localRows, err := tx.QueryContext(queryContext, `SELECT `+strings.Join(table.primaryKey, ", ")+` FROM `+actualTable)
			if err != nil {
				return err
			}
			var staleKeys [][]any
			for localRows.Next() {
				values := make([]any, len(table.primaryKey))
				destinations := make([]any, len(values))
				for index := range values {
					destinations[index] = &values[index]
				}
				if err := localRows.Scan(destinations...); err != nil {
					_ = localRows.Close()
					return err
				}
				key := make(map[string]any, len(values))
				for index, name := range table.primaryKey {
					key[name] = values[index]
				}
				encoded, err := json.Marshal(key)
				if err != nil {
					_ = localRows.Close()
					return err
				}
				if !remoteKeys[string(encoded)] {
					staleKeys = append(staleKeys, values)
				}
			}
			if err := localRows.Err(); err != nil {
				_ = localRows.Close()
				return err
			}
			if err := localRows.Close(); err != nil {
				return err
			}
			for _, values := range staleKeys {
				where := make([]string, len(values))
				for index, name := range table.primaryKey {
					where[index] = name + ` IS ?`
				}
				if _, err := tx.ExecContext(queryContext, `DELETE FROM `+actualTable+` WHERE `+strings.Join(where, ` AND `), values...); err != nil {
					return err
				}
			}
		}
		_, err := tx.ExecContext(queryContext, `INSERT INTO cache_meta(table_name, synced_at, watermark) VALUES(?, ?, ?) ON CONFLICT(table_name) DO UPDATE SET synced_at = excluded.synced_at, watermark = excluded.watermark`, "srv_"+table.name, time.Now().UTC().Format(time.RFC3339Nano), watermark)
		return err
	})
}

func remoteTableColumns(ctx context.Context, queryer mirrorQueryer, dialect SQLDialect, table mirrorTable) ([]string, map[string]string, error) {
	var query string
	switch dialect {
	case dialectLibSQL:
		query = `PRAGMA table_info(srv_` + table.name + `)`
	case dialectPostgres:
		query = `SELECT column_name, data_type FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = ? ORDER BY ordinal_position`
	case dialectMySQL:
		query = `SELECT column_name, data_type FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = ? ORDER BY ordinal_position`
	case dialectMSSQL:
		query = `SELECT c.name, t.name FROM sys.columns c JOIN sys.types t ON c.user_type_id = t.user_type_id WHERE c.object_id = OBJECT_ID(N'dbo.srv_` + table.name + `') ORDER BY c.column_id`
	default:
		return nil, nil, fmt.Errorf("unsupported mirror source dialect %q", dialect)
	}
	var rows *sql.Rows
	var err error
	if dialect == dialectMySQL || dialect == dialectPostgres {
		rows, err = queryer.QueryContext(ctx, query, "srv_"+table.name)
	} else {
		rows, err = queryer.QueryContext(ctx, query)
	}
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = rows.Close() }()
	columns := make([]string, 0, 16)
	types := make(map[string]string)
	for rows.Next() {
		var name, databaseType string
		if dialect == dialectLibSQL {
			var ordinal, notNull, primary int
			var defaultValue sql.NullString
			if err := rows.Scan(&ordinal, &name, &databaseType, &notNull, &defaultValue, &primary); err != nil {
				return nil, nil, err
			}
		} else if err := rows.Scan(&name, &databaseType); err != nil {
			return nil, nil, err
		}
		if !identifierRE.MatchString(name) {
			return nil, nil, fmt.Errorf("remote table %q contains unsupported column name %q", table.name, name)
		}
		columns = append(columns, name)
		types[name] = sqliteTypeFor(databaseType)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, nil, err
	}
	if len(columns) == 0 {
		return nil, nil, fmt.Errorf("remote table %q has no columns", table.name)
	}
	return columns, types, nil
}

func createMirrorTable(ctx context.Context, mirror *Store, table mirrorTable, columns []string, types map[string]string) error {
	if len(columns) == 0 || len(table.primaryKey) == 0 {
		return fmt.Errorf("cannot create mirror table %q without columns and primary key", table.name)
	}
	definitions := make([]string, 0, len(columns)+1)
	for _, column := range columns {
		definitions = append(definitions, quoteSQLiteIdentifier(column)+" "+types[column])
	}
	keys := make([]string, len(table.primaryKey))
	for index, key := range table.primaryKey {
		keys[index] = quoteSQLiteIdentifier(key)
	}
	definitions = append(definitions, "PRIMARY KEY ("+strings.Join(keys, ", ")+")")
	return mirror.writeWithTimeout(ctx, 60*time.Second, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS `+quoteSQLiteIdentifier("srv_"+table.name)+` (`+strings.Join(definitions, ", ")+`)`)
		return err
	})
}

func sqliteTypeFor(databaseType string) string {
	databaseType = strings.ToUpper(databaseType)
	if strings.Contains(databaseType, "BLOB") || strings.Contains(databaseType, "BINARY") || strings.Contains(databaseType, "BYTEA") || strings.Contains(databaseType, "IMAGE") {
		return "BLOB"
	}
	if strings.Contains(databaseType, "INT") || strings.Contains(databaseType, "BIT") || strings.Contains(databaseType, "BOOL") || strings.Contains(databaseType, "REAL") || strings.Contains(databaseType, "FLOAT") || strings.Contains(databaseType, "DOUBLE") || strings.Contains(databaseType, "DECIMAL") || strings.Contains(databaseType, "NUMERIC") {
		return "NUMERIC"
	}
	return "TEXT"
}

func (s *Store) encryptSecretRecord(ctx context.Context, columns []string, values []any) error {
	if s.mirrorConfig.Cipher == nil {
		return errors.New("database mirror requires an encryption-key-backed secret cipher")
	}
	for index, column := range columns {
		if column != "value" {
			continue
		}
		value, ok := values[index].(string)
		if !ok {
			return errors.New("application secret value is not text")
		}
		if strings.HasPrefix(value, "enc:v1:") {
			return nil
		}
		ciphertext, err := s.mirrorConfig.Cipher.Encrypt(ctx, value)
		if err != nil {
			return err
		}
		if !strings.HasPrefix(ciphertext, "enc:v1:") {
			return errors.New("mirror cipher returned invalid ciphertext")
		}
		values[index] = ciphertext
		return nil
	}
	return nil
}

type mirrorJournalEntry struct {
	seq           int64
	table         string
	rowKey        string
	op            string
	rowData       sql.NullString
	baseUpdatedAt any
	baseRow       sql.NullString
}

func (s *Store) replayMirrorJournal(ctx context.Context) (MirrorRecoveryResult, error) {
	result := MirrorRecoveryResult{}
	for {
		var entry mirrorJournalEntry
		err := s.mirror.read.QueryRowContext(ctx, `SELECT seq, table_name, row_key, op, row_data, base_updated_at, base_row FROM mirror_journal ORDER BY seq LIMIT 1`).Scan(&entry.seq, &entry.table, &entry.rowKey, &entry.op, &entry.rowData, &entry.baseUpdatedAt, &entry.baseRow)
		if errors.Is(err, sql.ErrNoRows) {
			return result, nil
		}
		if err != nil {
			return result, err
		}
		outcome, localUpdatedAt, remoteUpdatedAt, err := s.replayMirrorEntry(ctx, entry)
		if err != nil {
			return result, err
		}
		if outcome == "conflict" && s.mirrorConfig.OnConflict != nil {
			s.mirrorConfig.OnConflict(MirrorConflict{Table: entry.table, RowKey: entry.rowKey, BaseUpdatedAt: normalizeMirrorTimestamp(entry.baseUpdatedAt), LocalUpdatedAt: normalizeMirrorTimestamp(localUpdatedAt), RemoteUpdatedAt: normalizeMirrorTimestamp(remoteUpdatedAt)})
		}
		switch outcome {
		case "applied":
			result.Applied++
		case "already_applied":
			result.AlreadyApplied++
		case "conflict":
			result.Conflicts++
		default:
			return result, fmt.Errorf("unknown mirror replay outcome %q", outcome)
		}
		if err := s.mirror.Write(ctx, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `DELETE FROM mirror_journal WHERE seq = ?`, entry.seq)
			return err
		}); err != nil {
			return result, err
		}
	}
}

func normalizeMirrorTimestamp(value any) any {
	parsed, err := timestamp.Parse(value)
	if err != nil {
		return value
	}
	return parsed.Format(time.RFC3339Nano)
}

func (s *Store) replayMirrorEntry(ctx context.Context, entry mirrorJournalEntry) (string, any, any, error) {
	var key, desired, base map[string]any
	if err := decodeMirrorJSON([]byte(entry.rowKey), &key); err != nil {
		return "", nil, nil, err
	}
	if entry.rowData.Valid {
		if err := decodeMirrorJSON([]byte(entry.rowData.String), &desired); err != nil {
			return "", nil, nil, err
		}
	}
	if entry.baseRow.Valid {
		if err := decodeMirrorJSON([]byte(entry.baseRow.String), &base); err != nil {
			return "", nil, nil, err
		}
	}
	if entry.table == "app_secrets" {
		if err := s.decryptSecretRow(ctx, desired); err != nil {
			return "", nil, nil, err
		}
		if err := s.decryptSecretRow(ctx, base); err != nil {
			return "", nil, nil, err
		}
	}
	localUpdatedAt := entry.baseUpdatedAt
	if updated, ok := desired["updated_at"]; ok {
		localUpdatedAt = updated
	}
	outcome := ""
	var remoteUpdatedAt any
	err := s.writePrimary(ctx, 30*time.Second, func(tx *sql.Tx) error {
		current, exists, err := s.remoteRowFrom(ctx, tx, entry.table, key, true)
		if err != nil {
			return err
		}
		if entry.op == "delete" && !exists {
			outcome = "already_applied"
			return nil
		}
		if entry.op != "delete" && exists && equalRows(current, desired) {
			outcome = "already_applied"
			return nil
		}
		canApply := !exists && entry.op == "insert"
		if exists && entry.op != "insert" {
			if updated, ok := current["updated_at"]; ok {
				canApply = equalMirrorValue(updated, entry.baseUpdatedAt)
			} else {
				canApply = equalRows(current, base)
			}
		}
		if !canApply {
			outcome = "conflict"
			remoteUpdatedAt = current["updated_at"]
			return nil
		}
		if err := applyRemoteEntryTx(ctx, tx, entry.table, entry.op, key, desired); err != nil {
			return err
		}
		outcome = "applied"
		return nil
	})
	return outcome, localUpdatedAt, remoteUpdatedAt, err
}

type mirrorQueryer interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

func (s *Store) remoteRowFrom(ctx context.Context, queryer mirrorQueryer, table string, key map[string]any, lockRow bool) (map[string]any, bool, error) {
	logicalTable := strings.TrimPrefix(table, "srv_")
	var schema mirrorTable
	for _, candidate := range mirrorTables {
		if candidate.name == logicalTable {
			schema = candidate
			break
		}
	}
	if schema.name == "" || table != "srv_"+logicalTable {
		return nil, false, fmt.Errorf("unsupported mirror journal table %q", table)
	}
	columns, _, err := remoteTableColumns(ctx, queryer, s.dialect, schema)
	if err != nil {
		return nil, false, err
	}
	selectColumns := strings.Join(columns, ", ")
	keys := sortedMirrorKeys(key)
	where := make([]string, len(keys))
	args := make([]any, len(keys))
	for index, column := range keys {
		if !identifierRE.MatchString(column) || !containsString(columns, column) {
			return nil, false, fmt.Errorf("unsupported mirror row key %q", column)
		}
		where[index] = column + ` IS ?`
		args[index] = key[column]
	}
	from := logicalTable
	if lockRow && s.dialect == dialectMSSQL {
		from += ` WITH (UPDLOCK, HOLDLOCK)`
	}
	query := `SELECT ` + selectColumns + ` FROM ` + from + ` WHERE ` + strings.Join(where, ` AND `)
	if lockRow && (s.dialect == dialectPostgres || s.dialect == dialectMySQL) {
		query += ` FOR UPDATE`
	}
	rows, err := queryer.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = rows.Close() }()
	if !rows.Next() {
		return nil, false, rows.Err()
	}
	rowColumns, err := rows.Columns()
	if err != nil {
		return nil, false, err
	}
	values := make([]any, len(rowColumns))
	destinations := make([]any, len(rowColumns))
	for index := range values {
		destinations[index] = &values[index]
	}
	if err := rows.Scan(destinations...); err != nil {
		return nil, false, err
	}
	result := make(map[string]any, len(rowColumns))
	for index, column := range rowColumns {
		result[column] = values[index]
	}
	return result, true, rows.Err()
}

func applyRemoteEntryTx(ctx context.Context, tx *sql.Tx, table, operation string, key, row map[string]any) error {
	logicalTable := strings.TrimPrefix(table, "srv_")
	knownTable := false
	for _, candidate := range mirrorTables {
		if candidate.name == logicalTable && table == "srv_"+logicalTable {
			knownTable = true
			break
		}
	}
	if !knownTable {
		return fmt.Errorf("unsupported mirror journal table %q", table)
	}
	keys := sortedMirrorKeys(key)
	if operation == "delete" {
		where := make([]string, len(keys))
		args := make([]any, len(keys))
		for index, column := range keys {
			where[index] = column + ` IS ?`
			args[index] = key[column]
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM `+logicalTable+` WHERE `+strings.Join(where, ` AND `), args...)
		return err
	}
	columns := sortedMirrorKeys(row)
	for _, column := range append(append([]string(nil), keys...), columns...) {
		if !identifierRE.MatchString(column) {
			return fmt.Errorf("unsupported mirror journal column %q", column)
		}
	}
	placeholders := make([]string, len(columns))
	values := make([]any, len(columns))
	for index, column := range columns {
		placeholders[index] = "?"
		values[index] = row[column]
	}
	updates := make([]string, 0, len(columns)-len(keys))
	for _, column := range columns {
		if !containsString(keys, column) {
			updates = append(updates, column+" = excluded."+column)
		}
	}
	action := "DO NOTHING"
	if len(updates) > 0 {
		action = "DO UPDATE SET " + strings.Join(updates, ", ")
	}
	query := `INSERT INTO ` + logicalTable + ` (` + strings.Join(columns, ", ") + `) VALUES (` + strings.Join(placeholders, ", ") + `) ON CONFLICT (` + strings.Join(keys, ", ") + `) ` + action
	_, err := tx.ExecContext(ctx, query, values...)
	return err
}

func decodeMirrorJSON(data []byte, destination *map[string]any) error {
	var values map[string]any
	if err := json.Unmarshal(data, &values); err != nil {
		return err
	}
	for key, value := range values {
		decoded, err := decodeMirrorValue(value)
		if err != nil {
			return fmt.Errorf("decode mirror value %q: %w", key, err)
		}
		values[key] = decoded
	}
	*destination = values
	return nil
}

func decodeMirrorValue(value any) (any, error) {
	switch typed := value.(type) {
	case map[string]any:
		if len(typed) == 1 {
			if encoded, ok := typed["$mirror_blob"].(string); ok {
				decoded, err := hex.DecodeString(encoded)
				return decoded, err
			}
		}
		for key, nested := range typed {
			decoded, err := decodeMirrorValue(nested)
			if err != nil {
				return nil, err
			}
			typed[key] = decoded
		}
		return typed, nil
	case []any:
		for index, nested := range typed {
			decoded, err := decodeMirrorValue(nested)
			if err != nil {
				return nil, err
			}
			typed[index] = decoded
		}
		return typed, nil
	default:
		return value, nil
	}
}

func (s *Store) decryptSecretRow(ctx context.Context, row map[string]any) error {
	if row == nil {
		return nil
	}
	value, ok := row["value"].(string)
	if !ok || !strings.HasPrefix(value, "enc:v1:") {
		return nil
	}
	if s.mirrorConfig.Cipher == nil {
		return errors.New("database mirror cannot decrypt application secrets")
	}
	plaintext, err := s.mirrorConfig.Cipher.Decrypt(ctx, value)
	if err != nil {
		return err
	}
	row["value"] = plaintext
	return nil
}

func equalRows(left, right map[string]any) bool {
	if left == nil || right == nil || len(left) != len(right) {
		return left == nil && right == nil
	}
	for key, value := range left {
		other, exists := right[key]
		if !exists || !equalMirrorValue(value, other) {
			return false
		}
	}
	return true
}

func equalMirrorValue(left, right any) bool {
	left = normalizeMirrorValue(left)
	right = normalizeMirrorValue(right)
	if left == nil || right == nil {
		return left == nil && right == nil
	}
	leftJSON, leftErr := json.Marshal(left)
	rightJSON, rightErr := json.Marshal(right)
	if leftErr == nil && rightErr == nil && string(leftJSON) == string(rightJSON) {
		return true
	}
	return fmt.Sprint(left) == fmt.Sprint(right)
}

func normalizeMirrorValue(value any) any {
	switch typed := value.(type) {
	case time.Time:
		return typed.UTC().Format(time.RFC3339Nano)
	case []byte:
		return string(typed)
	case string:
		for _, layout := range []string{time.RFC3339Nano, "2006-01-02 15:04:05.999999999", "2006-01-02 15:04:05"} {
			if parsed, err := time.Parse(layout, typed); err == nil {
				return parsed.UTC().Format(time.RFC3339Nano)
			}
		}
		return typed
	default:
		return typed
	}
}

func sortedMirrorKeys(values map[string]any) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}
