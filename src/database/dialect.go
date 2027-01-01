package database

import (
	"context"
	"database/sql/driver"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode"
)

type SQLDialect string

const (
	dialectSQLite   SQLDialect = "sqlite"
	dialectLibSQL   SQLDialect = "libsql"
	dialectPostgres SQLDialect = "postgres"
	dialectMySQL    SQLDialect = "mysql"
	dialectMSSQL    SQLDialect = "mssql"
)

var databaseTableNames = map[string]struct{}{
	"app_secrets": {}, "api_tokens": {}, "audit_log": {}, "backups": {},
	"captcha_challenges": {}, "config_audit": {}, "consent_audit": {}, "ip_blocks": {},
	"owners": {}, "rate_limits": {}, "scheduler_history": {},
	"scheduler_tasks": {}, "security_reports": {}, "security_thanks": {},
	"security_pgp_key_metadata": {},
	"server_state":              {}, "token_view_nonces": {}, "update_check_state": {},
	"webhook_deliveries": {}, "cache_meta": {}, "mirror_journal": {},
}

var databaseIndexNames = map[string]struct{}{
	"idx_rate_limits_window": {}, "idx_audit_timestamp": {},
	"idx_audit_category": {}, "idx_audit_actor_ip": {}, "idx_audit_target": {},
	"idx_scheduler_history_task": {}, "idx_scheduler_history_started": {},
	"idx_backups_created": {}, "idx_api_tokens_primary": {},
	"idx_api_tokens_hash": {}, "idx_api_tokens_prefix": {},
	"idx_api_tokens_owner": {}, "idx_api_tokens_owner_name": {},
	"idx_api_tokens_active": {}, "idx_captcha_challenges_expires": {},
	"idx_security_reports_status": {}, "idx_ip_blocks_expiry": {}, "idx_config_audit_created": {},
	"idx_consent_audit_created": {},
}

var (
	insertConflictRE   = regexp.MustCompile(`(?is)^(\s*INSERT\s+INTO\s+([\w.\[\]"` + "`" + `]+)\s*\(([^)]*)\)\s*VALUES\s*\(([^)]*)\))\s+ON\s+CONFLICT\s*\(([^)]*)\)\s+DO\s+(NOTHING|UPDATE\s+SET\s+(.+?))\s*;?\s*$`)
	insertSelectNoopRE = regexp.MustCompile(`(?is)^\s*INSERT\s+INTO\s+([\w.\[\]"` + "`" + `]+)\s*\(([^)]*)\)\s*(SELECT\s+.+?)\s+ON\s+CONFLICT\s*\(([^)]*)\)\s+DO\s+NOTHING\s*;?\s*$`)
	limitRE            = regexp.MustCompile(`(?is)\s+LIMIT\s+(\?|\d+)\s*;?\s*$`)
	identifierRE       = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	textPrimaryRE      = regexp.MustCompile(`(?i)\bTEXT\s+PRIMARY\s+KEY`)
	textUniqueRE       = regexp.MustCompile(`(?i)\bTEXT\s+NOT\s+NULL\s+UNIQUE`)
)

func normalizeSQLDialect(value string) (SQLDialect, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "sqlite", "sqlite2", "sqlite3":
		return dialectSQLite, nil
	case "libsql", "turso":
		return dialectLibSQL, nil
	case "postgres", "pgsql", "postgresql", "pgx":
		return dialectPostgres, nil
	case "mysql", "mariadb":
		return dialectMySQL, nil
	case "mssql", "sqlserver":
		return dialectMSSQL, nil
	default:
		return "", fmt.Errorf("unsupported database driver %q", value)
	}
}

func rewriteSQL(query string, dialect SQLDialect) (string, error) {
	if dialect == dialectSQLite || dialect == dialectLibSQL {
		return rewriteIdentifiers(query, dialect), nil
	}
	query = rewriteConflictSQL(query, dialect)
	query = rewriteSQLiteFunctions(query, dialect)
	query = rewriteDDLTypes(query, dialect)
	query = rewriteIndexes(query, dialect)
	if dialect == dialectMSSQL {
		query = rewriteMSSQLLimit(query)
	}
	query, err := rewriteParametersAndIdentifiers(query, dialect)
	if err != nil {
		return "", err
	}
	return query, nil
}

func rewriteIdentifiers(query string, dialect SQLDialect) string {
	var output strings.Builder
	output.Grow(len(query) + 32)
	for index := 0; index < len(query); {
		if query[index] == '\'' {
			end := quotedEnd(query, index, '\'')
			output.WriteString(query[index:end])
			index = end
			continue
		}
		if query[index] == '"' || query[index] == '`' || query[index] == '[' {
			end := bracketedEnd(query, index)
			output.WriteString(query[index:end])
			index = end
			continue
		}
		if isIdentifierStart(query[index]) {
			end := index + 1
			for end < len(query) && isIdentifierContinue(query[end]) {
				end++
			}
			word := query[index:end]
			if _, ok := databaseTableNames[strings.ToLower(word)]; ok {
				if dialect != dialectSQLite {
					if dialect == dialectMSSQL {
						output.WriteString("dbo.")
					}
					output.WriteString("srv_")
				}
				output.WriteString(word)
			} else if _, ok := databaseIndexNames[strings.ToLower(word)]; ok && dialect != dialectSQLite {
				output.WriteString("srv_")
				output.WriteString(word)
			} else {
				output.WriteString(word)
			}
			index = end
			continue
		}
		output.WriteByte(query[index])
		index++
	}
	return output.String()
}

func rewriteParametersAndIdentifiers(query string, dialect SQLDialect) (string, error) {
	var output strings.Builder
	output.Grow(len(query) + 32)
	parameter := 0
	for index := 0; index < len(query); {
		current := query[index]
		if current == '\'' {
			end := quotedEnd(query, index, '\'')
			output.WriteString(query[index:end])
			index = end
			continue
		}
		if current == '"' || current == '`' || current == '[' {
			end := bracketedEnd(query, index)
			output.WriteString(query[index:end])
			index = end
			continue
		}
		if current != '?' {
			if isIdentifierStart(current) {
				end := index + 1
				for end < len(query) && isIdentifierContinue(query[end]) {
					end++
				}
				word := query[index:end]
				if _, ok := databaseTableNames[strings.ToLower(word)]; ok {
					if dialect != dialectSQLite {
						if dialect == dialectMSSQL {
							output.WriteString("dbo.")
						}
						output.WriteString("srv_")
					}
					output.WriteString(word)
				} else if _, ok := databaseIndexNames[strings.ToLower(word)]; ok && dialect != dialectSQLite {
					output.WriteString("srv_")
					output.WriteString(word)
				} else {
					output.WriteString(word)
				}
				index = end
				continue
			}
			output.WriteByte(current)
			index++
			continue
		}
		parameter++
		previous := strings.TrimRightFunc(output.String(), unicode.IsSpace)
		if column, ok := nullSafeColumn(previous); ok {
			output.Reset()
			output.WriteString(strings.TrimRightFunc(previous[:len(previous)-len(column)-4], unicode.IsSpace))
			placeholder := sqlPlaceholder(dialect, parameter)
			switch dialect {
			case dialectPostgres:
				output.WriteString(" ")
				output.WriteString(column)
				output.WriteString(" IS NOT DISTINCT FROM ")
				output.WriteString(placeholder)
			case dialectMySQL:
				output.WriteString(" ")
				output.WriteString(column)
				output.WriteString(" <=> ")
				output.WriteString(placeholder)
			case dialectMSSQL:
				output.WriteString(" ((")
				output.WriteString(column)
				output.WriteString(" = ")
				output.WriteString(placeholder)
				output.WriteString(" OR (")
				output.WriteString(column)
				output.WriteString(" IS NULL AND ")
				output.WriteString(placeholder)
				output.WriteString(" IS NULL)) ")
			default:
				output.WriteString(" ")
				output.WriteString(column)
				output.WriteString(" IS ")
				output.WriteString(placeholder)
			}
		} else {
			output.WriteString(sqlPlaceholder(dialect, parameter))
		}
		index++
	}
	return output.String(), nil
}

func nullSafeColumn(previous string) (string, bool) {
	upper := strings.ToUpper(previous)
	position := strings.LastIndex(upper, " IS")
	if position < 0 || position+3 < len(previous) && !unicode.IsSpace(rune(previous[position+3])) {
		return "", false
	}
	column := strings.TrimSpace(previous[:position])
	if column == "" {
		return "", false
	}
	start := len(column)
	for start > 0 && (isIdentifierContinue(column[start-1]) || column[start-1] == '.') {
		start--
	}
	column = column[start:]
	if !identifierRE.MatchString(strings.TrimPrefix(column, "srv_")) && !strings.Contains(column, ".") {
		return "", false
	}
	return column, true
}

func sqlPlaceholder(dialect SQLDialect, parameter int) string {
	switch dialect {
	case dialectPostgres:
		return fmt.Sprintf("$%d", parameter)
	case dialectMSSQL:
		return fmt.Sprintf("@p%d", parameter)
	default:
		return "?"
	}
}

func rewriteConflictSQL(query string, dialect SQLDialect) string {
	if dialect == dialectPostgres {
		return query
	}
	if match := insertSelectNoopRE.FindStringSubmatch(query); match != nil {
		table, columns, selectSQL, keys := match[1], match[2], match[3], splitSQLList(match[4])
		if dialect == dialectMySQL {
			return "INSERT IGNORE INTO " + table + " (" + columns + ") " + selectSQL
		}
		if dialect == dialectMSSQL && len(keys) > 0 {
			var output strings.Builder
			fmt.Fprintf(&output, "MERGE %s WITH (HOLDLOCK) AS target USING (%s) AS source (%s) ON ", table, selectSQL, columns)
			for index, key := range keys {
				if index != 0 {
					output.WriteString(" AND ")
				}
				key = strings.TrimSpace(key)
				fmt.Fprintf(&output, "target.%s = source.%s", key, key)
			}
			output.WriteString(" WHEN NOT MATCHED THEN INSERT (")
			output.WriteString(columns)
			output.WriteString(") VALUES (")
			for index, column := range splitSQLList(columns) {
				if index != 0 {
					output.WriteString(", ")
				}
				fmt.Fprintf(&output, "source.%s", strings.TrimSpace(column))
			}
			output.WriteString(");")
			return output.String()
		}
		return query
	}
	match := insertConflictRE.FindStringSubmatch(query)
	if match == nil {
		return query
	}
	prefix, table, columns, values, keys, action, updates := match[1], match[2], match[3], match[4], match[5], strings.ToUpper(match[6]), match[7]
	if dialect == dialectMySQL {
		if action == "NOTHING" {
			key := strings.TrimSpace(strings.Split(keys, ",")[0])
			return prefix + " ON DUPLICATE KEY UPDATE " + key + " = " + key
		}
		updates = regexp.MustCompile(`(?i)excluded\.([A-Za-z_][A-Za-z0-9_]*)`).ReplaceAllString(updates, "VALUES($1)")
		return prefix + " ON DUPLICATE KEY UPDATE " + updates
	}
	if dialect != dialectMSSQL {
		return query
	}
	columnNames := splitSQLList(columns)
	valueItems := splitSQLList(values)
	keyNames := splitSQLList(keys)
	if len(columnNames) == 0 || len(columnNames) != len(valueItems) || len(keyNames) == 0 {
		return query
	}
	join := make([]string, 0, len(keyNames))
	for _, key := range keyNames {
		key = strings.TrimSpace(key)
		join = append(join, "target."+key+" = source."+key)
	}
	quotedTable := strings.TrimSpace(table)
	var output strings.Builder
	fmt.Fprintf(&output, "MERGE %s AS target USING (VALUES (%s)) AS source (%s) ON %s ", quotedTable, values, columns, strings.Join(join, " AND "))
	if action == "UPDATE SET" && strings.TrimSpace(updates) != "" {
		output.WriteString("WHEN MATCHED THEN UPDATE SET ")
		output.WriteString(regexp.MustCompile(`(?i)excluded\.([A-Za-z_][A-Za-z0-9_]*)`).ReplaceAllString(updates, "source.$1"))
		output.WriteByte(' ')
	}
	output.WriteString("WHEN NOT MATCHED THEN INSERT (")
	output.WriteString(columns)
	output.WriteString(") VALUES (")
	for index, column := range columnNames {
		if index != 0 {
			output.WriteString(", ")
		}
		output.WriteString("source.")
		output.WriteString(strings.TrimSpace(column))
	}
	output.WriteString(");")
	return output.String()
}

func splitSQLList(value string) []string {
	var result []string
	start := 0
	depth := 0
	quote := byte(0)
	for index := 0; index < len(value); index++ {
		current := value[index]
		if quote != 0 {
			if current == quote {
				if index+1 < len(value) && value[index+1] == quote {
					index++
				} else {
					quote = 0
				}
			}
			continue
		}
		if current == '\'' || current == '"' || current == '`' {
			quote = current
			continue
		}
		switch current {
		case '(':
			depth++
		case ')':
			depth--
		case ',':
			if depth == 0 {
				result = append(result, strings.TrimSpace(value[start:index]))
				start = index + 1
			}
		}
	}
	if strings.TrimSpace(value[start:]) != "" {
		result = append(result, strings.TrimSpace(value[start:]))
	}
	return result
}

func rewriteSQLiteFunctions(query string, dialect SQLDialect) string {
	if dialect == dialectSQLite || dialect == dialectLibSQL {
		return query
	}
	query = strings.ReplaceAll(query, "date('now')", "CURRENT_DATE")
	query = strings.ReplaceAll(query, "DATE('now')", "CURRENT_DATE")
	if dialect == dialectPostgres {
		query = strings.ReplaceAll(query, "strftime('%s', 'now')", "EXTRACT(EPOCH FROM CURRENT_TIMESTAMP)::BIGINT")
		query = strings.ReplaceAll(query, "strftime('%s','now')", "EXTRACT(EPOCH FROM CURRENT_TIMESTAMP)::BIGINT")
		query = strings.ReplaceAll(query, "strftime('%Y-%m-%dT%H:%M:%SZ', created_at)", `TO_CHAR(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')`)
		query = strings.ReplaceAll(query, "strftime('%Y-%m-%dT%H:%M:%SZ', updated_at)", `TO_CHAR(updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')`)
		query = strings.ReplaceAll(query, "strftime('%Y-%m-%d', disclosed_on)", `TO_CHAR(disclosed_on, 'YYYY-MM-DD')`)
		query = strings.ReplaceAll(query, "strftime('%Y-%m-%d', disclosure_date)", `TO_CHAR(disclosure_date, 'YYYY-MM-DD')`)
		query = strings.ReplaceAll(query, "strftime('%Y-%m-%d', token_last_used)", `TO_CHAR(token_last_used, 'YYYY-MM-DD')`)
		query = strings.ReplaceAll(query, "CAST(strftime('%s', closed_at) AS INTEGER)", "EXTRACT(EPOCH FROM closed_at)::BIGINT")
		query = strings.ReplaceAll(query, "CAST(strftime('%s', created_at) AS INTEGER)", "EXTRACT(EPOCH FROM created_at)::BIGINT")
		return query
	}
	if dialect == dialectMySQL {
		query = strings.ReplaceAll(query, "strftime('%s', 'now')", "UNIX_TIMESTAMP()")
		query = strings.ReplaceAll(query, "strftime('%s','now')", "UNIX_TIMESTAMP()")
		query = strings.ReplaceAll(query, "strftime('%Y-%m-%dT%H:%M:%SZ', created_at)", "DATE_FORMAT(created_at, '%Y-%m-%dT%H:%i:%sZ')")
		query = strings.ReplaceAll(query, "strftime('%Y-%m-%dT%H:%M:%SZ', updated_at)", "DATE_FORMAT(updated_at, '%Y-%m-%dT%H:%i:%sZ')")
		query = strings.ReplaceAll(query, "strftime('%Y-%m-%d', disclosed_on)", "DATE_FORMAT(disclosed_on, '%Y-%m-%d')")
		query = strings.ReplaceAll(query, "strftime('%Y-%m-%d', disclosure_date)", "DATE_FORMAT(disclosure_date, '%Y-%m-%d')")
		query = strings.ReplaceAll(query, "strftime('%Y-%m-%d', token_last_used)", "DATE_FORMAT(token_last_used, '%Y-%m-%d')")
		query = strings.ReplaceAll(query, "CAST(strftime('%s', closed_at) AS INTEGER)", "UNIX_TIMESTAMP(closed_at)")
		query = strings.ReplaceAll(query, "CAST(strftime('%s', created_at) AS INTEGER)", "UNIX_TIMESTAMP(created_at)")
		return query
	}
	query = strings.ReplaceAll(query, "strftime('%s', 'now')", "DATEDIFF_BIG(SECOND, '1970-01-01', SYSUTCDATETIME())")
	query = strings.ReplaceAll(query, "strftime('%s','now')", "DATEDIFF_BIG(SECOND, '1970-01-01', SYSUTCDATETIME())")
	query = strings.ReplaceAll(query, "strftime('%Y-%m-%dT%H:%M:%SZ', created_at)", "CONVERT(varchar(19), created_at, 126) + 'Z'")
	query = strings.ReplaceAll(query, "strftime('%Y-%m-%dT%H:%M:%SZ', updated_at)", "CONVERT(varchar(19), updated_at, 126) + 'Z'")
	query = strings.ReplaceAll(query, "strftime('%Y-%m-%d', disclosed_on)", "CONVERT(char(10), disclosed_on, 23)")
	query = strings.ReplaceAll(query, "strftime('%Y-%m-%d', disclosure_date)", "CONVERT(char(10), disclosure_date, 23)")
	query = strings.ReplaceAll(query, "strftime('%Y-%m-%d', token_last_used)", "CONVERT(char(10), token_last_used, 23)")
	query = strings.ReplaceAll(query, "CAST(strftime('%s', closed_at) AS INTEGER)", "DATEDIFF_BIG(SECOND, '1970-01-01', closed_at)")
	query = strings.ReplaceAll(query, "CAST(strftime('%s', created_at) AS INTEGER)", "DATEDIFF_BIG(SECOND, '1970-01-01', created_at)")
	return query
}

func rewriteDDLTypes(query string, dialect SQLDialect) string {
	if dialect == dialectSQLite || dialect == dialectLibSQL {
		return query
	}
	trimmed := strings.TrimSpace(query)
	if !strings.HasPrefix(strings.ToUpper(trimmed), "CREATE TABLE") {
		return query
	}
	switch dialect {
	case dialectPostgres:
		query = regexp.MustCompile(`(?i)\bINTEGER\s+PRIMARY\s+KEY\s+AUTOINCREMENT\b`).ReplaceAllString(query, "BIGSERIAL PRIMARY KEY")
		query = regexp.MustCompile(`(?i)\bINTEGER\b`).ReplaceAllString(query, "BIGINT")
		query = regexp.MustCompile(`(?i)\bBLOB\b`).ReplaceAllString(query, "BYTEA")
	case dialectMySQL:
		query = regexp.MustCompile(`(?i)\bINTEGER\s+PRIMARY\s+KEY\s+AUTOINCREMENT\b`).ReplaceAllString(query, "BIGINT PRIMARY KEY AUTO_INCREMENT")
		query = regexp.MustCompile(`(?i)\bINTEGER\b`).ReplaceAllString(query, "BIGINT")
		query = regexp.MustCompile(`(?i)\bBOOLEAN\b`).ReplaceAllString(query, "TINYINT(1)")
		query = regexp.MustCompile(`(?i)\bBLOB\b`).ReplaceAllString(query, "LONGBLOB")
		query = textPrimaryRE.ReplaceAllString(query, "VARCHAR(255) PRIMARY KEY")
		query = textUniqueRE.ReplaceAllString(query, "VARCHAR(255) NOT NULL UNIQUE")
		query = regexp.MustCompile(`(?i)\bTEXT\b`).ReplaceAllString(query, "LONGTEXT")
		query = regexp.MustCompile(`(?i)\bTIMESTAMP\b`).ReplaceAllString(query, "DATETIME(6)")
		if regexp.MustCompile(`(?i)^CREATE TABLE IF NOT EXISTS api_tokens\s*\(`).MatchString(trimmed) {
			closing := strings.LastIndex(query, ")")
			if closing > 0 {
				query = query[:closing] + ", primary_owner_id VARCHAR(255) GENERATED ALWAYS AS (CASE WHEN kind = 'primary' AND revoked_at IS NULL THEN owner_id ELSE NULL END) STORED, linked_owner_name VARCHAR(255) GENERATED ALWAYS AS (CASE WHEN kind = 'linked' THEN CONCAT(owner_id, ':', name) ELSE NULL END) STORED" + query[closing:]
			}
		}
	case dialectMSSQL:
		query = regexp.MustCompile(`(?i)\bINTEGER\s+PRIMARY\s+KEY\s+AUTOINCREMENT\b`).ReplaceAllString(query, "BIGINT IDENTITY(1,1) PRIMARY KEY")
		query = regexp.MustCompile(`(?i)\bINTEGER\b`).ReplaceAllString(query, "BIGINT")
		query = regexp.MustCompile(`(?i)\bBOOLEAN\b`).ReplaceAllString(query, "BIT")
		query = regexp.MustCompile(`(?i)\bBLOB\b`).ReplaceAllString(query, "VARBINARY(MAX)")
		query = textPrimaryRE.ReplaceAllString(query, "NVARCHAR(255) PRIMARY KEY")
		query = textUniqueRE.ReplaceAllString(query, "NVARCHAR(255) NOT NULL UNIQUE")
		query = regexp.MustCompile(`(?i)\bTEXT\b`).ReplaceAllString(query, "NVARCHAR(MAX)")
		query = regexp.MustCompile(`(?i)\bTIMESTAMP\b`).ReplaceAllString(query, "DATETIME2(6)")
		query = regexp.MustCompile(`(?i)\bCREATE\s+TABLE\s+IF\s+NOT\s+EXISTS\s+((?:dbo\.)?([A-Za-z0-9_]+))`).ReplaceAllString(query, "IF OBJECT_ID(N'dbo.srv_$2', N'U') IS NULL CREATE TABLE dbo.srv_$2")
	}
	return query
}

func rewriteIndexes(query string, dialect SQLDialect) string {
	if dialect == dialectSQLite || dialect == dialectLibSQL || dialect == dialectPostgres {
		return query
	}
	if dialect == dialectMySQL {
		query = regexp.MustCompile(`(?i)(CREATE\s+UNIQUE\s+INDEX\s+IF\s+NOT\s+EXISTS\s+idx_api_tokens_primary\s+ON\s+api_tokens\s*)\(owner_id\)\s+WHERE\s+kind\s*=\s*'primary'\s+AND\s+revoked_at\s+IS\s+NULL`).ReplaceAllString(query, `${1}(primary_owner_id)`)
		query = regexp.MustCompile(`(?i)(CREATE\s+UNIQUE\s+INDEX\s+IF\s+NOT\s+EXISTS\s+idx_api_tokens_owner_name\s+ON\s+api_tokens\s*)\(owner_id,\s*name\)\s+WHERE\s+kind\s*=\s*'linked'`).ReplaceAllString(query, `${1}(owner_id, linked_owner_name)`)
		query = regexp.MustCompile(`(?i)\s+WHERE\s+revoked_at\s+IS\s+NULL\s*$`).ReplaceAllString(query, "")
		query = regexp.MustCompile(`(?i)\s+WHERE\s+kind\s*=\s*'linked'\s*$`).ReplaceAllString(query, "")
		query = regexp.MustCompile(`(?i)\bINDEX\s+IF\s+NOT\s+EXISTS\b`).ReplaceAllString(query, "INDEX")
		return query
	}
	return regexp.MustCompile(`(?i)CREATE\s+(UNIQUE\s+)?INDEX\s+IF\s+NOT\s+EXISTS\s+([^\s]+)\s+ON\s+([^\s(]+)`).ReplaceAllStringFunc(query, func(statement string) string {
		match := regexp.MustCompile(`(?i)CREATE\s+(UNIQUE\s+)?INDEX\s+IF\s+NOT\s+EXISTS\s+([^\s]+)\s+ON\s+([^\s(]+)`).FindStringSubmatch(statement)
		if match == nil {
			return statement
		}
		table := strings.TrimPrefix(match[3], "dbo.")
		qualified := "dbo." + table
		indexName := match[2]
		if !strings.HasPrefix(strings.ToLower(indexName), "srv_") {
			indexName = "srv_" + indexName
		}
		return "IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'" + indexName + "' AND object_id = OBJECT_ID(N'" + qualified + "')) CREATE " + match[1] + "INDEX " + match[2] + " ON " + match[3]
	})
}

func rewriteMSSQLLimit(query string) string {
	match := limitRE.FindStringSubmatch(query)
	if match == nil {
		return query
	}
	query = limitRE.ReplaceAllString(query, "")
	if strings.Contains(strings.ToUpper(query), " ORDER BY ") {
		return query + " OFFSET 0 ROWS FETCH NEXT " + match[1] + " ROWS ONLY"
	}
	selectIndex := strings.Index(strings.ToUpper(query), "SELECT ")
	if selectIndex < 0 {
		return query
	}
	return query[:selectIndex+7] + "TOP (" + match[1] + ") " + query[selectIndex+7:]
}

func quotedEnd(query string, start int, quote byte) int {
	for index := start + 1; index < len(query); index++ {
		if query[index] != quote {
			continue
		}
		if index+1 < len(query) && query[index+1] == quote {
			index++
			continue
		}
		return index + 1
	}
	return len(query)
}

func bracketedEnd(query string, start int) int {
	opening := query[start]
	closing := opening
	if opening == '[' {
		closing = ']'
	}
	for index := start + 1; index < len(query); index++ {
		if query[index] == closing {
			if index+1 < len(query) && query[index+1] == closing {
				index++
				continue
			}
			return index + 1
		}
	}
	return len(query)
}

func isIdentifierStart(value byte) bool {
	return value == '_' || value >= 'a' && value <= 'z' || value >= 'A' && value <= 'Z'
}

func isIdentifierContinue(value byte) bool {
	return isIdentifierStart(value) || value >= '0' && value <= '9'
}

type sqlRewriteConnector struct {
	driver.Connector
	dialect SQLDialect
}

func (connector sqlRewriteConnector) Connect(ctx context.Context) (driver.Conn, error) {
	connection, err := connector.Connector.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return sqlRewriteConnection{Conn: connection, dialect: connector.dialect}, nil
}

func (connector sqlRewriteConnector) Driver() driver.Driver {
	return sqlRewriteDriver{Driver: connector.Connector.Driver(), dialect: connector.dialect}
}

type sqlRewriteDriver struct {
	driver.Driver
	dialect SQLDialect
}

func (driver sqlRewriteDriver) Open(name string) (driver.Conn, error) {
	connection, err := driver.Driver.Open(name)
	if err != nil {
		return nil, err
	}
	return sqlRewriteConnection{Conn: connection, dialect: driver.dialect}, nil
}

type sqlRewriteConnection struct {
	driver.Conn
	dialect SQLDialect
}

func (connection sqlRewriteConnection) BeginTx(ctx context.Context, options driver.TxOptions) (driver.Tx, error) {
	beginner, ok := connection.Conn.(driver.ConnBeginTx)
	if !ok {
		if options.Isolation != driver.IsolationLevel(0) || options.ReadOnly {
			return nil, errors.New("database driver does not support requested transaction options")
		}
		//lint:ignore SA1019 database/sql's driver.Conn interface still requires this fallback.
		//nolint:staticcheck // database/sql still requires the legacy driver.Conn fallback.
		return connection.Conn.Begin()
	}
	return beginner.BeginTx(ctx, options)
}

func (connection sqlRewriteConnection) Ping(ctx context.Context) error {
	pinger, ok := connection.Conn.(driver.Pinger)
	if !ok {
		return nil
	}
	return pinger.Ping(ctx)
}

func (connection sqlRewriteConnection) ResetSession(ctx context.Context) error {
	resetter, ok := connection.Conn.(driver.SessionResetter)
	if !ok {
		return nil
	}
	return resetter.ResetSession(ctx)
}

func (connection sqlRewriteConnection) IsValid() bool {
	validator, ok := connection.Conn.(driver.Validator)
	return !ok || validator.IsValid()
}

func (connection sqlRewriteConnection) Prepare(query string) (driver.Stmt, error) {
	rewritten, err := rewriteSQL(query, connection.dialect)
	if err != nil {
		return nil, err
	}
	statement, err := connection.Conn.Prepare(rewritten)
	if err != nil {
		return nil, err
	}
	return sqlRewriteStatement{Stmt: statement, dialect: connection.dialect}, nil
}

func (connection sqlRewriteConnection) PrepareContext(ctx context.Context, query string) (driver.Stmt, error) {
	rewritten, err := rewriteSQL(query, connection.dialect)
	if err != nil {
		return nil, err
	}
	if preparer, ok := connection.Conn.(driver.ConnPrepareContext); ok {
		statement, err := preparer.PrepareContext(ctx, rewritten)
		if err != nil {
			return nil, err
		}
		return sqlRewriteStatement{Stmt: statement, dialect: connection.dialect}, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return connection.Prepare(rewritten)
}

func (connection sqlRewriteConnection) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	executor, ok := connection.Conn.(driver.ExecerContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	rewritten, err := rewriteSQL(query, connection.dialect)
	if err != nil {
		return nil, err
	}
	return executor.ExecContext(ctx, rewritten, args)
}

func (connection sqlRewriteConnection) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	queryer, ok := connection.Conn.(driver.QueryerContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	rewritten, err := rewriteSQL(query, connection.dialect)
	if err != nil {
		return nil, err
	}
	return queryer.QueryContext(ctx, rewritten, args)
}

func (connection sqlRewriteConnection) CheckNamedValue(value *driver.NamedValue) error {
	if checker, ok := connection.Conn.(driver.NamedValueChecker); ok {
		return checker.CheckNamedValue(value)
	}
	return driver.ErrSkip
}

type sqlRewriteStatement struct {
	driver.Stmt
	dialect SQLDialect
}

func (statement sqlRewriteStatement) Exec(args []driver.Value) (driver.Result, error) {
	if executor, ok := statement.Stmt.(driver.StmtExecContext); ok {
		named := make([]driver.NamedValue, len(args))
		for index, value := range args {
			named[index] = driver.NamedValue{Ordinal: index + 1, Value: value}
		}
		return executor.ExecContext(context.Background(), named)
	}
	//lint:ignore SA1019 database/sql's driver.Stmt interface still requires this fallback.
	//nolint:staticcheck // database/sql still requires the legacy driver.Stmt fallback.
	return statement.Stmt.Exec(args)
}

func (statement sqlRewriteStatement) ExecContext(ctx context.Context, args []driver.NamedValue) (driver.Result, error) {
	if executor, ok := statement.Stmt.(driver.StmtExecContext); ok {
		return executor.ExecContext(ctx, args)
	}
	values := make([]driver.Value, len(args))
	for index, value := range args {
		converted, err := driver.DefaultParameterConverter.ConvertValue(value.Value)
		if err != nil {
			return nil, err
		}
		values[index] = converted
	}
	//lint:ignore SA1019 database/sql's driver.Stmt interface still requires this fallback.
	//nolint:staticcheck // database/sql still requires the legacy driver.Stmt fallback.
	return statement.Stmt.Exec(values)
}

func (statement sqlRewriteStatement) Query(args []driver.Value) (driver.Rows, error) {
	if queryer, ok := statement.Stmt.(driver.StmtQueryContext); ok {
		named := make([]driver.NamedValue, len(args))
		for index, value := range args {
			named[index] = driver.NamedValue{Ordinal: index + 1, Value: value}
		}
		return queryer.QueryContext(context.Background(), named)
	}
	//lint:ignore SA1019 database/sql's driver.Stmt interface still requires this fallback.
	//nolint:staticcheck // database/sql still requires the legacy driver.Stmt fallback.
	return statement.Stmt.Query(args)
}

func (statement sqlRewriteStatement) QueryContext(ctx context.Context, args []driver.NamedValue) (driver.Rows, error) {
	if queryer, ok := statement.Stmt.(driver.StmtQueryContext); ok {
		return queryer.QueryContext(ctx, args)
	}
	values := make([]driver.Value, len(args))
	for index, value := range args {
		converted, err := driver.DefaultParameterConverter.ConvertValue(value.Value)
		if err != nil {
			return nil, err
		}
		values[index] = converted
	}
	//lint:ignore SA1019 database/sql's driver.Stmt interface still requires this fallback.
	//nolint:staticcheck // database/sql still requires the legacy driver.Stmt fallback.
	return statement.Stmt.Query(values)
}

var _ driver.Connector = sqlRewriteConnector{}
var _ driver.Driver = sqlRewriteDriver{}
var _ driver.Conn = sqlRewriteConnection{}
var _ driver.ExecerContext = sqlRewriteConnection{}
var _ driver.QueryerContext = sqlRewriteConnection{}
var _ driver.ConnPrepareContext = sqlRewriteConnection{}
var _ driver.NamedValueChecker = sqlRewriteConnection{}
var _ driver.ConnBeginTx = sqlRewriteConnection{}
var _ driver.Pinger = sqlRewriteConnection{}
var _ driver.SessionResetter = sqlRewriteConnection{}
var _ driver.Validator = sqlRewriteConnection{}
var _ driver.Stmt = sqlRewriteStatement{}
var _ driver.StmtExecContext = sqlRewriteStatement{}
var _ driver.StmtQueryContext = sqlRewriteStatement{}
