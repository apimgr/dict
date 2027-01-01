package database

import (
	"net/url"
	"strings"
	"testing"
)

func TestRewriteSQLTableNamesAndPlaceholders(t *testing.T) {
	tests := []struct {
		name    string
		dialect SQLDialect
		want    []string
		query   string
	}{
		{"sqlite stays local", dialectSQLite, []string{"FROM owners", "id = ?"}, `SELECT id FROM owners WHERE id = ?`},
		{"libsql prefixes remote tables", dialectLibSQL, []string{"FROM srv_owners", "id = ?"}, `SELECT id FROM owners WHERE id = ?`},
		{"postgres rewrites placeholders", dialectPostgres, []string{"FROM srv_owners", "id = $1", "name = $2"}, `SELECT id FROM owners WHERE id = ? AND name = ?`},
		{"mysql prefixes remote tables", dialectMySQL, []string{"FROM srv_owners", "id = ?"}, `SELECT id FROM owners WHERE id = ?`},
		{"mssql qualifies remote tables", dialectMSSQL, []string{"FROM dbo.srv_owners", "id = @p1"}, `SELECT id FROM owners WHERE id = ?`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := rewriteSQL(test.query, test.dialect)
			if err != nil {
				t.Fatal(err)
			}
			for _, part := range test.want {
				if !strings.Contains(got, part) {
					t.Errorf("rewriteSQL() = %q, missing %q", got, part)
				}
			}
		})
	}
}

func TestDatabaseTLSSettingsAreForwarded(t *testing.T) {
	postgres, err := applyPostgresTLSSettings("postgres://user@example.test/db", DatabaseOptions{SSLMode: "verify-full", SSLCA: "/config/ca.pem", SSLCert: "/config/client.pem", SSLKey: "/config/client.key"})
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := url.Parse(postgres)
	if err != nil {
		t.Fatal(err)
	}
	query := parsed.Query()
	for key, want := range map[string]string{"sslmode": "verify-full", "sslrootcert": "/config/ca.pem", "sslcert": "/config/client.pem", "sslkey": "/config/client.key"} {
		if query.Get(key) != want {
			t.Errorf("PostgreSQL %s = %q, want %q", key, query.Get(key), want)
		}
	}
	mssql, err := applyMSSQLTLSSettings("sqlserver://user@example.test?database=db", DatabaseOptions{SSLMode: "disable"})
	if err != nil {
		t.Fatal(err)
	}
	parsed, err = url.Parse(mssql)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Query().Get("encrypt") != "disable" {
		t.Fatalf("MSSQL encrypt = %q, want disable", parsed.Query().Get("encrypt"))
	}
	mssql, err = applyMSSQLTLSSettings("sqlserver://user@example.test?database=db&encrypt=true&TrustServerCertificate=true", DatabaseOptions{SSLMode: "verify-full", SSLCA: "/config/private-ca.pem"})
	if err != nil {
		t.Fatal(err)
	}
	parsed, err = url.Parse(mssql)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Query().Get("certificate") != "/config/private-ca.pem" || parsed.Query().Get("ssl_ca") != "" {
		t.Fatalf("MSSQL CA settings = %#v, want certificate path and no unsupported ssl_ca option", parsed.Query())
	}
	if parsed.Query().Get("encrypt") != "true" || parsed.Query().Get("TrustServerCertificate") != "true" {
		t.Fatalf("MSSQL URL options were overridden: %#v", parsed.Query())
	}
	native := applyNativeMSSQLTLSSettings("Server=db.example;Database=app", "", DatabaseOptions{SSLCA: "/config/private ca.pem"})
	if !strings.Contains(native, "Encrypt=True") || !strings.Contains(native, "TrustServerCertificate=False") || !strings.Contains(native, "certificate={/config/private ca.pem}") {
		t.Fatalf("native MSSQL TLS options = %q", native)
	}
	if _, err := applyMSSQLTLSSettings("sqlserver://user@example.test?database=db", DatabaseOptions{SSLMode: "disable", SSLCert: "/config/client.pem", SSLKey: "/config/client.key"}); err == nil {
		t.Fatal("MSSQL accepted a client certificate with TLS disabled")
	}
}

func TestDatabaseTLSOptionsRequirePairsAndRejectDisabledMaterial(t *testing.T) {
	for _, test := range []struct {
		name    string
		options DatabaseOptions
	}{
		{name: "certificate without key", options: DatabaseOptions{SSLCert: "/client.pem"}},
		{name: "key without certificate", options: DatabaseOptions{SSLKey: "/client.key"}},
		{name: "disabled with CA", options: DatabaseOptions{SSLMode: "disable", SSLCA: "/ca.pem"}},
		{name: "disabled with client pair", options: DatabaseOptions{SSLMode: "disable", SSLCert: "/client.pem", SSLKey: "/client.key"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := validateDatabaseTLSOptions(test.options); err == nil {
				t.Fatal("invalid database TLS options were accepted")
			}
		})
	}
	for _, dsn := range []string{
		"postgres://db.example/app?sslmode=disable&sslrootcert=%2Fca.pem",
		"postgres://db.example/app?sslmode=disable&sslcert=%2Fclient.pem&sslkey=%2Fclient.key",
		"postgres://db.example/app?sslmode=require&sslcert=%2Fclient.pem",
	} {
		if _, err := applyPostgresTLSSettings(dsn, DatabaseOptions{}); err == nil {
			t.Errorf("applyPostgresTLSSettings(%q) accepted invalid TLS options", dsn)
		}
	}
	for _, dsn := range []string{
		"sqlserver://db.example/app?encrypt=disable",
		"Server=db.example;Database=app;Encrypt=False",
	} {
		if _, err := applyMSSQLTLSSettings(dsn, DatabaseOptions{SSLCA: "/ca.pem"}); err == nil {
			t.Errorf("applyMSSQLTLSSettings(%q) accepted a CA with TLS disabled", dsn)
		}
	}
	if _, err := applyPostgresTLSSettings("postgres://db.example/app?sslmode=disable", DatabaseOptions{SSLMode: "require"}); err != nil {
		t.Fatalf("URL TLS option should take precedence over separate mode when no files are set: %v", err)
	}
}

func TestRewriteSQLNullSafeComparison(t *testing.T) {
	got, err := rewriteSQL(`SELECT id FROM scheduler_tasks WHERE locked_by IS ?`, dialectPostgres)
	if err != nil {
		t.Fatal(err)
	}
	if want := `locked_by IS NOT DISTINCT FROM $1`; !strings.Contains(got, want) {
		t.Fatalf("rewriteSQL() = %q, want substring %q", got, want)
	}
}

func TestRewriteSQLMSSQLSchemaAndLimit(t *testing.T) {
	got, err := rewriteSQL(`SELECT id FROM audit_log ORDER BY timestamp DESC LIMIT ?`, dialectMSSQL)
	if err != nil {
		t.Fatal(err)
	}
	for _, part := range []string{"FROM dbo.srv_audit_log", "ORDER BY timestamp DESC OFFSET 0 ROWS FETCH NEXT @p1 ROWS ONLY"} {
		if !strings.Contains(got, part) {
			t.Errorf("rewriteSQL() = %q, missing %q", got, part)
		}
	}
	selectTimestamp, err := rewriteSQL(`SELECT timestamp FROM audit_log ORDER BY timestamp DESC LIMIT ?`, dialectMSSQL)
	if err != nil || !strings.Contains(selectTimestamp, "SELECT timestamp FROM dbo.srv_audit_log") {
		t.Fatalf("rewriteSQL() changed a timestamp identifier: %q, %v", selectTimestamp, err)
	}
}

func TestRewriteSQLMySQLFilteredTokenIndexes(t *testing.T) {
	got, err := rewriteSQL(`CREATE UNIQUE INDEX IF NOT EXISTS idx_api_tokens_primary ON api_tokens(owner_id) WHERE kind = 'primary' AND revoked_at IS NULL`, dialectMySQL)
	if err != nil {
		t.Fatal(err)
	}
	for _, part := range []string{"INDEX srv_idx_api_tokens_primary", "ON srv_api_tokens(primary_owner_id)"} {
		if !strings.Contains(got, part) {
			t.Errorf("rewriteSQL() = %q, missing %q", got, part)
		}
	}
}

func TestRewriteSQLMSSQLCreateTableIsIdempotent(t *testing.T) {
	got, err := rewriteSQL(`CREATE TABLE IF NOT EXISTS owners (id TEXT PRIMARY KEY)`, dialectMSSQL)
	if err != nil {
		t.Fatal(err)
	}
	for _, part := range []string{"OBJECT_ID(N'dbo.srv_owners'", "CREATE TABLE dbo.srv_owners", "id NVARCHAR(255) PRIMARY KEY"} {
		if !strings.Contains(got, part) {
			t.Errorf("rewriteSQL() = %q, missing %q", got, part)
		}
	}
}
