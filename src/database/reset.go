package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	sqlite "modernc.org/sqlite"
)

var applicationTableName = regexp.MustCompile(`^srv_[A-Za-z0-9_]+$`)

var sqliteApplicationTableDropOrder = []string{
	"api_tokens", "token_view_nonces", "security_thanks", "security_reports",
	"security_pgp_key_metadata", "captcha_challenges", "ip_blocks", "rate_limits",
	"health_request_buckets", "health_request_totals", "scheduler_history", "scheduler_tasks", "update_check_state", "backups",
	"app_secrets", "audit_log", "owners", "server_state",
}

// ReadSpecVersion inspects the current database without creating or changing its schema.
func ReadSpecVersion(ctx context.Context, options DatabaseOptions) (string, bool, error) {
	dialect, err := databaseDialect(options.Driver, options.URL)
	if err != nil {
		return "", false, err
	}
	var database *sql.DB
	if dialect == dialectSQLite {
		path, err := SQLitePath(options.URL, options.Directory)
		if err != nil {
			return "", false, err
		}
		_, err = os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			return "", false, nil
		} else if err != nil {
			return "", false, fmt.Errorf("inspect SQLite database: %w", err)
		}
		path, err = filepath.EvalSymlinks(path)
		if errors.Is(err, os.ErrNotExist) {
			return "", false, nil
		} else if err != nil {
			return "", true, fmt.Errorf("resolve SQLite database path: %w", err)
		}
		connector, err := sqlite.NewConnector(sqliteDSN(path, "mode=ro&_pragma=query_only(1)&_pragma=busy_timeout(10000)"))
		if err != nil {
			return "", true, err
		}
		database = sql.OpenDB(connector)
	} else {
		connector, err := databaseConnector(dialect, options)
		if err != nil {
			return "", false, err
		}
		database = sql.OpenDB(connector)
	}
	defer func() { _ = database.Close() }()
	readContext, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := database.PingContext(readContext); err != nil {
		return "", false, fmt.Errorf("inspect configured database: %w", err)
	}
	if dialect == dialectSQLite {
		placeholders := strings.TrimSuffix(strings.Repeat("?,", len(sqliteApplicationTableDropOrder)), ",")
		arguments := make([]any, len(sqliteApplicationTableDropOrder))
		for index, name := range sqliteApplicationTableDropOrder {
			arguments[index] = name
		}
		var hasApplicationTables bool
		if err := database.QueryRowContext(readContext, `SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name IN (`+placeholders+`))`, arguments...).Scan(&hasApplicationTables); err != nil {
			return "", true, fmt.Errorf("inspect SQLite application tables: %w", err)
		}
		if !hasApplicationTables {
			return "", false, nil
		}
		var value string
		err := database.QueryRowContext(readContext, `SELECT value FROM server_state WHERE key = ?`, "server.spec_version").Scan(&value)
		if errors.Is(err, sql.ErrNoRows) || isMissingSchemaObject(err) {
			return "", true, nil
		}
		if err != nil {
			return "", true, fmt.Errorf("read database specification version: %w", err)
		}
		return value, true, nil
	}
	tables, err := remoteApplicationTables(readContext, database, dialect)
	if err != nil {
		return "", false, err
	}
	if len(tables) == 0 {
		return "", false, nil
	}
	var value string
	query := `SELECT value FROM srv_server_state WHERE key = ?`
	if dialect == dialectPostgres {
		query = `SELECT value FROM srv_server_state WHERE key = $1`
	}
	err = database.QueryRowContext(readContext, query, "server.spec_version").Scan(&value)
	if errors.Is(err, sql.ErrNoRows) || isMissingSchemaObject(err) {
		return "", true, nil
	}
	if err != nil {
		return "", true, fmt.Errorf("read database specification version: %w", err)
	}
	return value, true, nil
}

// ResetDatabase removes the application's SQLite databases or remote tables.
func ResetDatabase(ctx context.Context, options DatabaseOptions) error {
	dialect, err := databaseDialect(options.Driver, options.URL)
	if err != nil {
		return err
	}
	if dialect == dialectSQLite {
		path, err := SQLitePath(options.URL, options.Directory)
		if err != nil {
			return err
		}
		info, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			return removeSQLiteDatabase(mirrorDatabasePath(options))
		}
		if err != nil {
			return fmt.Errorf("inspect SQLite database for reset: %w", err)
		}
		linked := info.Mode()&os.ModeSymlink != 0
		if linked {
			path, err = filepath.EvalSymlinks(path)
			if errors.Is(err, os.ErrNotExist) {
				return removeSQLiteDatabase(mirrorDatabasePath(options))
			}
			if err != nil {
				return fmt.Errorf("resolve SQLite database for reset: %w", err)
			}
		}
		if err := resetSQLiteApplicationTables(ctx, path); err != nil {
			return err
		}
		if linked {
			if err := removeSQLiteDatabase(path); err != nil {
				return err
			}
		}
		return removeSQLiteDatabase(mirrorDatabasePath(options))
	}
	connector, err := databaseConnector(dialect, options)
	if err != nil {
		return err
	}
	database := sql.OpenDB(connector)
	defer func() { _ = database.Close() }()
	resetContext, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	if err := database.PingContext(resetContext); err != nil {
		return fmt.Errorf("connect to configured database for reset: %w", err)
	}
	tables, err := remoteApplicationTables(resetContext, database, dialect)
	if err != nil {
		return err
	}
	sort.Slice(tables, func(i, j int) bool {
		if tables[i] == "srv_server_state" {
			return false
		}
		if tables[j] == "srv_server_state" {
			return true
		}
		return tables[i] < tables[j]
	})
	if dialect == dialectMySQL && len(tables) > 0 {
		if _, err := database.ExecContext(resetContext, `SET FOREIGN_KEY_CHECKS = 0`); err != nil {
			return fmt.Errorf("disable database foreign keys for reset: %w", err)
		}
		defer func() { _, _ = database.ExecContext(context.Background(), `SET FOREIGN_KEY_CHECKS = 1`) }()
	}
	for _, table := range tables {
		if !applicationTableName.MatchString(table) {
			return fmt.Errorf("refusing to reset unexpected database table %q", table)
		}
		var statement string
		switch dialect {
		case dialectMSSQL:
			statement = `DROP TABLE dbo.[` + table + `]`
		case dialectMySQL:
			statement = "DROP TABLE `" + table + "`"
		default:
			statement = `DROP TABLE "` + table + `"`
			if dialect == dialectPostgres {
				statement += ` CASCADE`
			}
		}
		if _, err := database.ExecContext(resetContext, statement); err != nil {
			return fmt.Errorf("remove application table %q during reset: %w", table, err)
		}
	}
	return removeSQLiteDatabase(mirrorDatabasePath(options))
}

func resetSQLiteApplicationTables(ctx context.Context, path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return fmt.Errorf("refusing to reset non-regular database path %q", path)
	}
	connector, err := sqlite.NewConnector(sqliteDSN(path, "_pragma=busy_timeout(10000)"))
	if err != nil {
		return err
	}
	database := sql.OpenDB(connector)
	defer func() { _ = database.Close() }()
	resetContext, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	if err := database.PingContext(resetContext); err != nil {
		return fmt.Errorf("open SQLite database for reset: %w", err)
	}
	if _, err := database.ExecContext(resetContext, `PRAGMA foreign_keys = OFF`); err != nil {
		return fmt.Errorf("disable SQLite foreign keys for reset: %w", err)
	}
	defer func() { _, _ = database.ExecContext(context.Background(), `PRAGMA foreign_keys = ON`) }()
	for _, table := range sqliteApplicationTableDropOrder {
		if _, err := database.ExecContext(resetContext, `DROP TABLE IF EXISTS "`+table+`"`); err != nil {
			return fmt.Errorf("remove application table %q during reset: %w", table, err)
		}
	}
	return nil
}

func remoteApplicationTables(ctx context.Context, database *sql.DB, dialect SQLDialect) ([]string, error) {
	var query string
	switch dialect {
	case dialectLibSQL:
		query = `SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE 'srv_%'`
	case dialectPostgres:
		query = `SELECT table_name FROM information_schema.tables WHERE table_schema = current_schema() AND LEFT(table_name, 4) = 'srv_'`
	case dialectMySQL:
		query = `SELECT table_name FROM information_schema.tables WHERE table_schema = DATABASE() AND LEFT(table_name, 4) = 'srv_'`
	case dialectMSSQL:
		query = `SELECT name FROM sys.tables WHERE name LIKE 'srv[_]%'`
	default:
		return nil, fmt.Errorf("unsupported database dialect %q", dialect)
	}
	rows, err := database.QueryContext(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("list application database tables: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var tables []string
	for rows.Next() {
		var table string
		if err := rows.Scan(&table); err != nil {
			return nil, err
		}
		if applicationTableName.MatchString(table) {
			tables = append(tables, table)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return tables, nil
}

func isMissingSchemaObject(err error) bool {
	if err == nil {
		return false
	}
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "no such table") || strings.Contains(message, "does not exist") || strings.Contains(message, "invalid object name")
}

func removeSQLiteDatabase(path string) error {
	if strings.TrimSpace(path) == "" {
		return nil
	}
	for _, candidate := range []string{path, path + "-wal", path + "-shm", path + "-journal"} {
		info, err := os.Lstat(candidate)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			if err := os.Remove(candidate); err != nil {
				return fmt.Errorf("remove SQLite database symlink %q: %w", candidate, err)
			}
			continue
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("refusing to remove non-regular database path %q", candidate)
		}
		if err := os.Remove(candidate); err != nil {
			return fmt.Errorf("remove SQLite database file %q: %w", candidate, err)
		}
	}
	return nil
}

func mirrorDatabasePath(options DatabaseOptions) string {
	if path := strings.TrimSpace(options.MirrorPath); path != "" {
		return path
	}
	if strings.TrimSpace(options.Directory) == "" {
		return ""
	}
	return filepath.Join(options.Directory, "db", "db.cache.db")
}
