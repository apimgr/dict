package database

import (
	"context"
	"database/sql/driver"
	"errors"
	"io"
	"reflect"
	"strings"
	"time"
)

type instrumentingConnector struct {
	driver.Connector
	observer func() WriteMetricsObserver
}

func (connector instrumentingConnector) Connect(ctx context.Context) (driver.Conn, error) {
	connection, err := connector.Connector.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return instrumentedConnection{Conn: connection, observer: connector.observer}, nil
}

func (connector instrumentingConnector) Driver() driver.Driver {
	return connector.Connector.Driver()
}

type instrumentedConnection struct {
	driver.Conn
	observer func() WriteMetricsObserver
}

type legacyConnectionBeginner interface {
	Begin() (driver.Tx, error)
}

type legacyStatementExecutor interface {
	Exec([]driver.Value) (driver.Result, error)
}

type legacyStatementQueryer interface {
	Query([]driver.Value) (driver.Rows, error)
}

func (connection instrumentedConnection) Prepare(query string) (driver.Stmt, error) {
	statement, err := connection.Conn.Prepare(query)
	if err != nil {
		return nil, err
	}
	return instrumentedStatement{Stmt: statement, query: query, observer: connection.observer}, nil
}

func (connection instrumentedConnection) PrepareContext(ctx context.Context, query string) (driver.Stmt, error) {
	if preparer, ok := connection.Conn.(driver.ConnPrepareContext); ok {
		statement, err := preparer.PrepareContext(ctx, query)
		if err != nil {
			return nil, err
		}
		return instrumentedStatement{Stmt: statement, query: query, observer: connection.observer}, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return connection.Prepare(query)
}

func (connection instrumentedConnection) BeginTx(ctx context.Context, options driver.TxOptions) (driver.Tx, error) {
	if beginner, ok := connection.Conn.(driver.ConnBeginTx); ok {
		return beginner.BeginTx(ctx, options)
	}
	if options.Isolation != driver.IsolationLevel(0) || options.ReadOnly {
		return nil, errors.New("SQLite driver does not support requested transaction options")
	}
	beginner, ok := connection.Conn.(legacyConnectionBeginner)
	if !ok {
		return nil, errors.New("SQLite driver cannot begin a transaction")
	}
	return beginner.Begin()
}

func (connection instrumentedConnection) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	executor, ok := connection.Conn.(driver.ExecerContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	started := time.Now()
	result, err := executor.ExecContext(ctx, query, args)
	connection.record(query, time.Since(started), err)
	return result, err
}

func (connection instrumentedConnection) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	queryer, ok := connection.Conn.(driver.QueryerContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	started := time.Now()
	rows, err := queryer.QueryContext(ctx, query, args)
	connection.record(query, time.Since(started), err)
	if err == nil {
		rows = instrumentedRows{Rows: rows, operation: queryOperation(query), observer: connection.observer}
	}
	return rows, err
}

func (connection instrumentedConnection) Ping(ctx context.Context) error {
	if pinger, ok := connection.Conn.(driver.Pinger); ok {
		return pinger.Ping(ctx)
	}
	return driver.ErrSkip
}

func (connection instrumentedConnection) ResetSession(ctx context.Context) error {
	if resetter, ok := connection.Conn.(driver.SessionResetter); ok {
		return resetter.ResetSession(ctx)
	}
	return nil
}

func (connection instrumentedConnection) IsValid() bool {
	if validator, ok := connection.Conn.(driver.Validator); ok {
		return validator.IsValid()
	}
	return true
}

func (connection instrumentedConnection) CheckNamedValue(value *driver.NamedValue) error {
	if checker, ok := connection.Conn.(driver.NamedValueChecker); ok {
		return checker.CheckNamedValue(value)
	}
	return driver.ErrSkip
}

func (connection instrumentedConnection) record(query string, elapsed time.Duration, err error) {
	operation, table, ok := queryIdentity(query)
	if ok {
		if observer := connection.observer(); observer != nil {
			errorType := ""
			if err != nil {
				errorType = classifyDatabaseError(err)
			}
			observer.DatabaseQuery(operation, table, elapsed, errorType)
		}
	}
}

type instrumentedStatement struct {
	driver.Stmt
	query    string
	observer func() WriteMetricsObserver
}

func (statement instrumentedStatement) Exec(args []driver.Value) (driver.Result, error) {
	executor, ok := statement.Stmt.(legacyStatementExecutor)
	if !ok {
		return nil, errors.New("SQLite driver statement cannot execute")
	}
	started := time.Now()
	result, err := executor.Exec(args)
	statement.record(time.Since(started), err)
	return result, err
}

func (statement instrumentedStatement) Query(args []driver.Value) (driver.Rows, error) {
	queryer, ok := statement.Stmt.(legacyStatementQueryer)
	if !ok {
		return nil, errors.New("SQLite driver statement cannot query")
	}
	started := time.Now()
	rows, err := queryer.Query(args)
	statement.record(time.Since(started), err)
	if err == nil {
		rows = instrumentedRows{Rows: rows, operation: queryOperation(statement.query), observer: statement.observer}
	}
	return rows, err
}

type instrumentedRows struct {
	driver.Rows
	operation string
	observer  func() WriteMetricsObserver
}

func (rows instrumentedRows) Next(dest []driver.Value) error {
	err := rows.Rows.Next(dest)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, driver.ErrSkip) {
		if observer := rows.observer(); observer != nil {
			observer.DatabaseQueryError(rows.operation, classifyDatabaseError(err))
		}
	}
	return err
}

func (rows instrumentedRows) HasNextResultSet() bool {
	if resultSets, ok := rows.Rows.(driver.RowsNextResultSet); ok {
		return resultSets.HasNextResultSet()
	}
	return false
}

func (rows instrumentedRows) NextResultSet() error {
	resultSets, ok := rows.Rows.(driver.RowsNextResultSet)
	if !ok {
		return io.EOF
	}
	err := resultSets.NextResultSet()
	if err != nil && !errors.Is(err, io.EOF) {
		if observer := rows.observer(); observer != nil {
			observer.DatabaseQueryError(rows.operation, classifyDatabaseError(err))
		}
	}
	return err
}

func (rows instrumentedRows) ColumnTypeDatabaseTypeName(index int) string {
	if typed, ok := rows.Rows.(driver.RowsColumnTypeDatabaseTypeName); ok {
		return typed.ColumnTypeDatabaseTypeName(index)
	}
	return ""
}

func (rows instrumentedRows) ColumnTypeLength(index int) (int64, bool) {
	if typed, ok := rows.Rows.(driver.RowsColumnTypeLength); ok {
		return typed.ColumnTypeLength(index)
	}
	return 0, false
}

func (rows instrumentedRows) ColumnTypeNullable(index int) (bool, bool) {
	if typed, ok := rows.Rows.(driver.RowsColumnTypeNullable); ok {
		return typed.ColumnTypeNullable(index)
	}
	return false, false
}

func (rows instrumentedRows) ColumnTypePrecisionScale(index int) (int64, int64, bool) {
	if typed, ok := rows.Rows.(driver.RowsColumnTypePrecisionScale); ok {
		return typed.ColumnTypePrecisionScale(index)
	}
	return 0, 0, false
}

func (rows instrumentedRows) ColumnTypeScanType(index int) reflect.Type {
	if typed, ok := rows.Rows.(driver.RowsColumnTypeScanType); ok {
		return typed.ColumnTypeScanType(index)
	}
	return reflect.TypeOf(new(any)).Elem()
}

func queryOperation(query string) string {
	operation, _, ok := queryIdentity(query)
	if !ok {
		return "select"
	}
	return operation
}

func (statement instrumentedStatement) record(elapsed time.Duration, err error) {
	operation, table, ok := queryIdentity(statement.query)
	if ok {
		if observer := statement.observer(); observer != nil {
			errorType := ""
			if err != nil {
				errorType = classifyDatabaseError(err)
			}
			observer.DatabaseQuery(operation, table, elapsed, errorType)
		}
	}
}

func queryIdentity(query string) (operation, table string, ok bool) {
	fields := strings.Fields(strings.ToLower(strings.TrimSpace(query)))
	if len(fields) == 0 {
		return "", "", false
	}
	var index int
	switch strings.Trim(fields[0], "(") {
	case "select":
		operation = "select"
		index = findSQLWord(fields, "from", 1) + 1
	case "insert", "replace":
		operation = "insert"
		index = findSQLWord(fields, "into", 1) + 1
	case "update":
		operation = "update"
		index = 1
	case "delete":
		operation = "delete"
		index = findSQLWord(fields, "from", 1) + 1
	default:
		return "", "", false
	}
	if index <= 0 || index >= len(fields) {
		return operation, "other", true
	}
	table = strings.Trim(fields[index], "`\"[](),;")
	if name, _, found := strings.Cut(table, "("); found {
		table = name
	}
	if strings.Contains(table, ".") {
		parts := strings.Split(table, ".")
		table = parts[len(parts)-1]
	}
	if table == "" || table == "(" {
		table = "other"
	}
	return operation, table, true
}

func findSQLWord(fields []string, target string, start int) int {
	for index := start; index < len(fields); index++ {
		if strings.Trim(fields[index], "`\"[](),;") == target {
			return index
		}
	}
	return -1
}

func classifyDatabaseError(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	if errors.Is(err, driver.ErrBadConn) {
		return "connection"
	}
	message := strings.ToLower(err.Error())
	if strings.Contains(message, "unique constraint") || strings.Contains(message, "duplicate") {
		return "duplicate"
	}
	if strings.Contains(message, "constraint") {
		return "constraint"
	}
	if strings.Contains(message, "connection") || strings.Contains(message, "closed") {
		return "connection"
	}
	return "other"
}
