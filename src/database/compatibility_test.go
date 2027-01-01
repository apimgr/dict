package database

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/dict/src/common/timestamp"
	_ "modernc.org/sqlite"
)

var compatibilityEpochs = []int64{2147483647, 2147483648, 2208988800, 253402207200}

var compatibilityDates = []string{"2038-01-19T03:14:07Z", "2038-01-19T03:14:08Z", "2040-01-01T00:00:00Z", "9999-12-30T22:00:00Z"}

func TestSchemaTextTimestampEpochRoundTrips(t *testing.T) {
	columns := []string{"app_secrets.updated_at", "cache_meta.synced_at", "mirror_journal.written_at"}
	for index, epoch := range compatibilityEpochs {
		want := compatibilityDates[index]
		formatted := time.Unix(epoch, 0).UTC().Format(time.RFC3339)
		if formatted != want {
			t.Errorf("epoch %d formatted as %q; want %q", epoch, formatted, want)
		}
		for _, column := range columns {
			t.Run(column+"/"+want, func(t *testing.T) {
				parsed, err := timestamp.Parse(want)
				if err != nil || parsed.Unix() != epoch || parsed.UTC().Format(time.RFC3339) != want {
					t.Fatalf("%s text timestamp did not round-trip for epoch %d", column, epoch)
				}
			})
		}
	}
}

type compatibilityDriver struct {
	name     string
	driver   string
	urlEnv   string
	tokenEnv string
}

type compatibilityTypeMapping struct {
	epochDDL     string
	datetimeDDL  string
	textDDL      string
	epochType    string
	datetimeType string
	textType     string
}

func TestDatabaseCompatibility(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	drivers := []compatibilityDriver{
		{name: "sqlite", driver: "sqlite", urlEnv: "DICT_TEST_SQLITE_URL"},
		{name: "libsql", driver: "libsql", urlEnv: "DICT_TEST_LIBSQL_URL", tokenEnv: "DICT_TEST_LIBSQL_TOKEN"},
		{name: "postgres", driver: "postgres", urlEnv: "DICT_TEST_POSTGRES_URL"},
		{name: "mysql", driver: "mysql", urlEnv: "DICT_TEST_MYSQL_URL"},
		{name: "mariadb", driver: "mariadb", urlEnv: "DICT_TEST_MARIADB_URL"},
		{name: "mssql", driver: "mssql", urlEnv: "DICT_TEST_MSSQL_URL"},
	}
	requiredDrivers := compatibilityRequiredDrivers(t)
	for _, item := range drivers {
		t.Run(item.name, func(t *testing.T) {
			endpoint := strings.TrimSpace(os.Getenv(item.urlEnv))
			if endpoint == "" {
				if requiredDrivers[item.name] {
					t.Fatal("required disposable local endpoint is not configured")
				}
				t.Skip("disposable local endpoint is not configured")
			}
			if item.tokenEnv != "" && strings.TrimSpace(os.Getenv(item.tokenEnv)) == "" {
				if requiredDrivers[item.name] {
					t.Fatal("required local endpoint authentication is not configured")
				}
				t.Skip("local endpoint authentication is not configured")
			}
			if err := validateLocalCompatibilityEndpoint(item.driver, endpoint); err != nil {
				t.Fatal(err)
			}
			options := DatabaseOptions{Driver: item.driver, URL: endpoint}
			if item.tokenEnv != "" {
				options.Token = os.Getenv(item.tokenEnv)
			}
			dialect, err := normalizeSQLDialect(item.driver)
			if err != nil {
				t.Fatalf("unsupported compatibility driver %s", item.name)
			}
			var db *sql.DB
			if dialect == dialectSQLite {
				db, err = sql.Open("sqlite", endpoint)
			} else {
				var connector driver.Connector
				connector, err = databaseConnector(dialect, options)
				if err == nil {
					db = sql.OpenDB(connector)
				}
			}
			if err != nil {
				t.Fatalf("configure local %s connection failed", item.name)
			}
			db.SetMaxOpenConns(1)
			defer func() { _ = db.Close() }()
			if err := waitForCompatibilityDatabase(ctx, db); err != nil {
				t.Fatalf("connect to local %s database failed", item.name)
			}
			runCompatibilityCases(t, ctx, db, item)
		})
	}
}

func compatibilityRequiredDrivers(t *testing.T) map[string]bool {
	t.Helper()
	required := make(map[string]bool)
	for _, name := range strings.Split(os.Getenv("DICT_TEST_REQUIRED_DRIVERS"), ",") {
		name = strings.TrimSpace(strings.ToLower(name))
		if name != "" {
			required[name] = true
		}
	}
	for name := range required {
		supported := false
		for _, item := range []string{"sqlite", "libsql", "postgres", "mysql", "mariadb", "mssql"} {
			if item == name {
				supported = true
				break
			}
		}
		if !supported {
			t.Fatalf("unknown required compatibility driver %q", name)
		}
	}
	return required
}

func waitForCompatibilityDatabase(ctx context.Context, db *sql.DB) error {
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		pingContext, cancel := context.WithTimeout(ctx, 2*time.Second)
		err := db.PingContext(pingContext)
		cancel()
		if err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func TestCompatibilityEndpointValidationIsLocal(t *testing.T) {
	tests := []struct {
		name     string
		driver   string
		endpoint string
		valid    bool
	}{
		{name: "in-memory SQLite", driver: "sqlite", endpoint: ":memory:", valid: true},
		{name: "loopback PostgreSQL", driver: "postgres", endpoint: "postgres://postgres@127.0.0.1:5432/postgres", valid: true},
		{name: "local CI service", driver: "mssql", endpoint: "sqlserver://sa:temporary@mssql:1433?database=master", valid: true},
		{name: "public database", driver: "postgres", endpoint: "postgres://user@db.example.com:5432/data", valid: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := validateLocalCompatibilityEndpoint(test.driver, test.endpoint)
			if (err == nil) != test.valid {
				t.Fatalf("local endpoint validation returned an unexpected result")
			}
		})
	}
}

func runCompatibilityCases(t *testing.T, ctx context.Context, db *sql.DB, item compatibilityDriver) {
	t.Helper()
	mapping, err := compatibilityTypes(item.driver)
	if err != nil {
		t.Fatal("unsupported compatibility schema mapping")
	}
	dialect, err := normalizeSQLDialect(item.driver)
	if err != nil {
		t.Fatal("unsupported compatibility driver")
	}
	table := fmt.Sprintf("dict_compat_%s_%d", item.name, time.Now().UnixNano())
	quoted := quoteCompatibilityIdentifier(table, item.driver)
	canonicalDDL := `CREATE TABLE ` + quoted + ` (epoch_value INTEGER NOT NULL, datetime_value TIMESTAMP NOT NULL, updated_at TEXT NOT NULL)`
	mappedDDL := rewriteDDLTypes(canonicalDDL, dialect)
	for _, columnType := range []string{
		"epoch_value " + mapping.epochDDL,
		"datetime_value " + mapping.datetimeDDL,
		"updated_at " + mapping.textDDL,
	} {
		if !strings.Contains(strings.ToLower(mappedDDL), strings.ToLower(columnType)) {
			t.Fatalf("%s schema type mapping does not produce the required column type", item.name)
		}
	}
	if _, err := db.ExecContext(ctx, mappedDDL); err != nil {
		t.Fatalf("create isolated %s compatibility table failed", item.name)
	}
	defer func() {
		cleanupContext, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := db.ExecContext(cleanupContext, "DROP TABLE "+quoted); err != nil {
			t.Errorf("remove isolated %s compatibility table failed", item.name)
		}
	}()
	actualEpoch, actualDatetime, actualText, err := compatibilityColumnTypes(ctx, db, table, item.driver)
	if err != nil {
		t.Fatalf("inspect %s schema mapping failed", item.name)
	}
	if !strings.EqualFold(actualEpoch, mapping.epochType) {
		t.Fatalf("%s epoch column is not the mapped signed 64-bit type", item.name)
	}
	if !strings.HasPrefix(strings.ToLower(actualDatetime), strings.ToLower(mapping.datetimeType)) {
		t.Fatalf("%s date/time column does not match its mapped type", item.name)
	}
	if (item.driver == "mysql" || item.driver == "mariadb") && strings.Contains(strings.ToUpper(actualDatetime), "TIMESTAMP") {
		t.Fatalf("%s date/time column must use DATETIME, never TIMESTAMP", item.name)
	}
	if !strings.EqualFold(actualText, mapping.textType) {
		t.Fatalf("%s updated_at column is not the mapped textual type", item.name)
	}
	for index, epoch := range compatibilityEpochs {
		date, err := timestamp.Parse(compatibilityDates[index])
		if err != nil {
			t.Fatal("invalid UTC compatibility fixture")
		}
		datetimeValue := date.UTC().Format("2006-01-02 15:04:05")
		textValue := date.UTC().Format(time.RFC3339)
		insert := `INSERT INTO ` + quoted + ` (epoch_value, datetime_value, updated_at) VALUES (` + placeholder(item.driver) + `, ` + placeholderN(item.driver, 2) + `, ` + placeholderN(item.driver, 3) + `)`
		if _, err := db.ExecContext(ctx, insert, epoch, datetimeValue, textValue); err != nil {
			t.Fatalf("bind %s compatibility fixture %d failed", item.name, index)
		}
		query := `SELECT epoch_value, ` + dateSelect(item.driver) + `, updated_at FROM ` + quoted + ` WHERE epoch_value = ` + placeholder(item.driver)
		var gotEpoch int64
		var gotDatetime, gotText string
		if err := db.QueryRowContext(ctx, query, epoch).Scan(&gotEpoch, &gotDatetime, &gotText); err != nil {
			t.Fatalf("read %s compatibility fixture %d failed", item.name, index)
		}
		if gotEpoch != epoch || normalizeCompatibilityDate(gotDatetime) != datetimeValue {
			t.Fatalf("%s compatibility fixture %d did not round-trip", item.name, index)
		}
		parsed, err := timestamp.Parse(gotText)
		if err != nil || parsed.UTC().Format(time.RFC3339) != textValue {
			t.Fatalf("%s text timestamp fixture %d did not round-trip through the RFC 3339 parser", item.name, index)
		}
	}
}

func validateLocalCompatibilityEndpoint(driver, endpoint string) error {
	if driver == "sqlite" {
		if endpoint == ":memory:" {
			return nil
		}
		path := endpoint
		if strings.HasPrefix(strings.ToLower(path), "file:") {
			parsed, err := url.Parse(path)
			if err != nil || parsed.Host != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
				return fmt.Errorf("%s compatibility endpoint must be an isolated local SQLite file", driver)
			}
			path = filepath.FromSlash(parsed.Path)
		}
		absolute, err := filepath.Abs(path)
		if err != nil {
			return fmt.Errorf("%s compatibility endpoint must use a local temporary SQLite file", driver)
		}
		temporaryRoot, err := filepath.Abs(os.TempDir())
		if err != nil {
			return fmt.Errorf("%s compatibility endpoint must use a local temporary SQLite file", driver)
		}
		relative, err := filepath.Rel(temporaryRoot, absolute)
		if err != nil || relative == "." || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
			return fmt.Errorf("%s compatibility endpoint must use a local temporary SQLite file", driver)
		}
		if _, err := os.Lstat(absolute); err == nil || !os.IsNotExist(err) {
			return fmt.Errorf("%s compatibility endpoint must name a new temporary SQLite file", driver)
		}
		return nil
	}
	host, err := compatibilityEndpointHost(driver, endpoint)
	if err != nil || !isLocalCompatibilityHost(host) {
		return fmt.Errorf("%s compatibility endpoint must use a local disposable database", driver)
	}
	return nil
}

func compatibilityEndpointHost(driver, endpoint string) (string, error) {
	if driver == "mysql" || driver == "mariadb" {
		if strings.HasPrefix(strings.ToLower(endpoint), "mysql://") {
			parsed, err := url.Parse(endpoint)
			if err != nil {
				return "", err
			}
			return parsed.Hostname(), nil
		}
		marker := strings.Index(endpoint, "@tcp(")
		if marker < 0 {
			return "", fmt.Errorf("unsupported local MySQL endpoint format")
		}
		address := endpoint[marker+5:]
		end := strings.IndexByte(address, ')')
		if end < 0 {
			return "", fmt.Errorf("unsupported local MySQL endpoint format")
		}
		address = address[:end]
		if host, _, err := net.SplitHostPort(address); err == nil {
			return host, nil
		}
		return strings.Trim(address, "[]"), nil
	}
	parsed, err := url.Parse(endpoint)
	if err != nil || parsed.Hostname() == "" {
		return "", fmt.Errorf("unsupported local database endpoint format")
	}
	return parsed.Hostname(), nil
}

func isLocalCompatibilityHost(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	switch host {
	case "libsql", "postgres", "mysql", "mariadb", "mssql":
		return true
	}
	address := net.ParseIP(host)
	return address != nil && address.IsLoopback()
}

func compatibilityTypes(driver string) (compatibilityTypeMapping, error) {
	switch driver {
	case "sqlite", "libsql":
		return compatibilityTypeMapping{epochDDL: "INTEGER", datetimeDDL: "TIMESTAMP", textDDL: "TEXT", epochType: "INTEGER", datetimeType: "TIMESTAMP", textType: "TEXT"}, nil
	case "postgres":
		return compatibilityTypeMapping{epochDDL: "BIGINT", datetimeDDL: "TIMESTAMP", textDDL: "TEXT", epochType: "BIGINT", datetimeType: "TIMESTAMP", textType: "TEXT"}, nil
	case "mysql", "mariadb":
		return compatibilityTypeMapping{epochDDL: "BIGINT", datetimeDDL: "DATETIME(6)", textDDL: "LONGTEXT", epochType: "BIGINT", datetimeType: "DATETIME", textType: "LONGTEXT"}, nil
	case "mssql":
		return compatibilityTypeMapping{epochDDL: "BIGINT", datetimeDDL: "DATETIME2(6)", textDDL: "NVARCHAR(MAX)", epochType: "BIGINT", datetimeType: "DATETIME2", textType: "NVARCHAR"}, nil
	default:
		return compatibilityTypeMapping{}, fmt.Errorf("unsupported compatibility driver")
	}
}

func quoteCompatibilityIdentifier(name, driver string) string {
	if driver == "mssql" {
		return "[" + name + "]"
	}
	if driver == "mysql" || driver == "mariadb" {
		return "`" + name + "`"
	}
	return `"` + name + `"`
}

func placeholder(driver string) string { return placeholderN(driver, 1) }

func placeholderN(driver string, index int) string {
	switch driver {
	case "postgres":
		return fmt.Sprintf("$%d", index)
	case "mssql":
		return fmt.Sprintf("@p%d", index)
	default:
		return "?"
	}
}

func dateSelect(driver string) string {
	switch driver {
	case "mysql", "mariadb":
		return "DATE_FORMAT(datetime_value, '%Y-%m-%d %H:%i:%s')"
	case "mssql":
		return "CONVERT(varchar(19), datetime_value, 120)"
	case "postgres":
		return "to_char(datetime_value, 'YYYY-MM-DD HH24:MI:SS')"
	default:
		return "datetime_value"
	}
}

func normalizeCompatibilityDate(value string) string {
	value = strings.ReplaceAll(strings.TrimSuffix(value, "Z"), "T", " ")
	if len(value) >= 19 {
		return value[:19]
	}
	return value
}

func compatibilityColumnTypes(ctx context.Context, db *sql.DB, table, driver string) (string, string, string, error) {
	if driver == "sqlite" || driver == "libsql" {
		rows, err := db.QueryContext(ctx, "PRAGMA table_info("+quoteCompatibilityIdentifier(table, driver)+")")
		if err != nil {
			return "", "", "", err
		}
		defer func() { _ = rows.Close() }()
		columns := map[string]string{}
		for rows.Next() {
			var cid, notNull, primary int
			var name, kind string
			var defaultValue any
			if err := rows.Scan(&cid, &name, &kind, &notNull, &defaultValue, &primary); err != nil {
				return "", "", "", err
			}
			columns[name] = kind
		}
		return columns["epoch_value"], columns["datetime_value"], columns["updated_at"], rows.Err()
	}
	query := "SELECT column_name, data_type FROM information_schema.columns WHERE table_name = " + placeholder(driver) + " AND column_name IN ('epoch_value', 'datetime_value', 'updated_at')"
	rows, err := db.QueryContext(ctx, query, table)
	if err != nil {
		return "", "", "", err
	}
	defer func() { _ = rows.Close() }()
	columns := map[string]string{}
	for rows.Next() {
		var name, kind string
		if err := rows.Scan(&name, &kind); err != nil {
			return "", "", "", err
		}
		columns[name] = kind
	}
	return columns["epoch_value"], columns["datetime_value"], columns["updated_at"], rows.Err()
}
