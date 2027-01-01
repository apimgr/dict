package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	sqlite "modernc.org/sqlite"
)

// SeedFromSQLite copies a verified SQLite snapshot into an empty remote Store.
func (s *Store) SeedFromSQLite(ctx context.Context, path string, preserveApplicationSecrets bool) error {
	if s == nil || !s.remote || s.write == nil || s.read == nil {
		return errors.New("SQLite restore seeding requires a remote database")
	}
	if !filepath.IsAbs(path) {
		return errors.New("SQLite restore seed path must be absolute")
	}
	empty, err := s.IsEmptyForRestore(ctx)
	if err != nil {
		return fmt.Errorf("check remote database before restore seed: %w", err)
	}
	if !empty {
		return errors.New("remote database is not empty; refusing SQLite restore seed")
	}
	connector, err := sqlite.NewConnector(sqliteDSN(path, "mode=ro&_pragma=query_only(1)"))
	if err != nil {
		return fmt.Errorf("configure archived SQLite database: %w", err)
	}
	source := sql.OpenDB(connector)
	defer func() { _ = source.Close() }()
	if err := VerifySQLiteIntegrity(ctx, path); err != nil {
		return err
	}
	tables, err := readSeedTables(ctx, source)
	if err != nil {
		return err
	}
	order, err := seedTableOrder(ctx, source, tables)
	if err != nil {
		return err
	}
	tx, err := s.write.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin remote database seed: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()
	for index := len(order) - 1; index >= 0; index-- {
		if preserveApplicationSecrets && order[index] == "app_secrets" {
			continue
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM "+order[index]); err != nil {
			return fmt.Errorf("clear empty remote table %s: %w", order[index], err)
		}
	}
	for _, table := range order {
		if preserveApplicationSecrets && table == "app_secrets" {
			continue
		}
		columns, err := seedColumns(ctx, source, table)
		if err != nil {
			return err
		}
		remoteColumns, err := remoteSeedColumns(ctx, s.read, table)
		if err != nil {
			return err
		}
		selected := make([]string, 0, len(columns))
		for _, column := range columns {
			generatedID := column == "id" && (table == "audit_log" || table == "scheduler_history" || table == "backups")
			if remoteColumns[column] && column != "primary_owner_id" && column != "linked_owner_name" && !generatedID {
				selected = append(selected, column)
			}
		}
		if len(selected) == 0 {
			continue
		}
		selectColumns := quotedColumns(selected, dialectSQLite)
		rows, err := source.QueryContext(ctx, "SELECT "+strings.Join(selectColumns, ", ")+" FROM "+table)
		if err != nil {
			return fmt.Errorf("read archived table %s: %w", table, err)
		}
		insertColumns := quotedColumns(selected, s.dialect)
		placeholders := make([]string, len(selected))
		for index := range placeholders {
			placeholders[index] = "?"
		}
		insert := "INSERT INTO " + table + " (" + strings.Join(insertColumns, ", ") + ") VALUES (" + strings.Join(placeholders, ", ") + ")"
		for rows.Next() {
			values := make([]any, len(selected))
			destinations := make([]any, len(selected))
			for index := range values {
				destinations[index] = &values[index]
			}
			if err := rows.Scan(destinations...); err != nil {
				_ = rows.Close()
				return fmt.Errorf("scan archived table %s: %w", table, err)
			}
			if _, err := tx.ExecContext(ctx, insert, values...); err != nil {
				_ = rows.Close()
				return fmt.Errorf("seed remote table %s: %w", table, err)
			}
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return fmt.Errorf("read archived table %s: %w", table, err)
		}
		if err := rows.Close(); err != nil {
			return fmt.Errorf("close archived table %s: %w", table, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit remote database seed: %w", err)
	}
	committed = true
	if s.mirror != nil {
		return s.SyncMirror(ctx)
	}
	return nil
}

func readSeedTables(ctx context.Context, source *sql.DB) ([]string, error) {
	rows, err := source.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name`)
	if err != nil {
		return nil, fmt.Errorf("list archived SQLite tables: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var tables []string
	for rows.Next() {
		var table string
		if err := rows.Scan(&table); err != nil {
			return nil, err
		}
		if !identifierRE.MatchString(table) {
			return nil, fmt.Errorf("archived database contains invalid table name %q", table)
		}
		if _, known := databaseTableNames[table]; !known {
			continue
		}
		tables = append(tables, table)
	}
	return tables, rows.Err()
}

func seedTableOrder(ctx context.Context, source *sql.DB, tables []string) ([]string, error) {
	tableSet := make(map[string]bool, len(tables))
	for _, table := range tables {
		tableSet[table] = true
	}
	dependencies := make(map[string][]string, len(tables))
	for _, table := range tables {
		rows, err := source.QueryContext(ctx, "PRAGMA foreign_key_list("+quoteSQLiteIdentifier(table)+")")
		if err != nil {
			return nil, fmt.Errorf("inspect archived table dependencies: %w", err)
		}
		for rows.Next() {
			var id, sequence int
			var target, from, to, onUpdate, onDelete, match string
			if err := rows.Scan(&id, &sequence, &target, &from, &to, &onUpdate, &onDelete, &match); err != nil {
				_ = rows.Close()
				return nil, err
			}
			if tableSet[target] {
				dependencies[table] = append(dependencies[table], target)
			}
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return nil, err
		}
		_ = rows.Close()
		sort.Strings(dependencies[table])
	}
	var order []string
	visited := make(map[string]bool, len(tables))
	visiting := make(map[string]bool, len(tables))
	var visit func(string)
	visit = func(table string) {
		if visited[table] || visiting[table] {
			return
		}
		visiting[table] = true
		for _, dependency := range dependencies[table] {
			visit(dependency)
		}
		delete(visiting, table)
		visited[table] = true
		order = append(order, table)
	}
	sort.Strings(tables)
	for _, table := range tables {
		visit(table)
	}
	return order, nil
}

func seedColumns(ctx context.Context, source *sql.DB, table string) ([]string, error) {
	rows, err := source.QueryContext(ctx, "PRAGMA table_info("+quoteSQLiteIdentifier(table)+")")
	if err != nil {
		return nil, fmt.Errorf("inspect archived table %s: %w", table, err)
	}
	defer func() { _ = rows.Close() }()
	var columns []string
	for rows.Next() {
		var sequence, notNull, primary int
		var name, kind string
		var defaultValue any
		if err := rows.Scan(&sequence, &name, &kind, &notNull, &defaultValue, &primary); err != nil {
			return nil, err
		}
		if !identifierRE.MatchString(name) {
			return nil, fmt.Errorf("archived table %s contains invalid column name %q", table, name)
		}
		columns = append(columns, name)
	}
	return columns, rows.Err()
}

func remoteSeedColumns(ctx context.Context, handle *sql.DB, table string) (map[string]bool, error) {
	rows, err := handle.QueryContext(ctx, "SELECT * FROM "+table+" WHERE 1 = 0")
	if err != nil {
		return nil, fmt.Errorf("inspect remote table %s: %w", table, err)
	}
	columns, err := rows.Columns()
	_ = rows.Close()
	if err != nil {
		return nil, fmt.Errorf("read remote table %s columns: %w", table, err)
	}
	result := make(map[string]bool, len(columns))
	for _, column := range columns {
		result[column] = true
	}
	return result, nil
}

func quotedColumns(columns []string, dialect SQLDialect) []string {
	result := make([]string, len(columns))
	for index, column := range columns {
		quoted := `"` + strings.ReplaceAll(column, `"`, `""`) + `"`
		switch dialect {
		case dialectMySQL:
			quoted = "`" + strings.ReplaceAll(column, "`", "``") + "`"
		case dialectMSSQL:
			quoted = "[" + strings.ReplaceAll(column, "]", "]]") + "]"
		}
		result[index] = quoted
	}
	return result
}
