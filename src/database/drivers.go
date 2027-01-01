package database

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	mysql "github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	mssql "github.com/microsoft/go-mssqldb"
	"github.com/microsoft/go-mssqldb/msdsn"
	"github.com/tursodatabase/libsql-client-go/libsql"
	sqlite "modernc.org/sqlite"
)

type DatabaseOptions struct {
	Driver             string
	URL                string
	Directory          string
	Host               string
	Port               int
	Name               string
	Username           string
	Password           string
	Token              string
	SSLMode            string
	SSLCA              string
	SSLCert            string
	SSLKey             string
	MaxOpen            int
	MaxIdle            int
	MaxLifetime        time.Duration
	MaxIdleTime        time.Duration
	MirrorPath         string
	MirrorSyncInterval time.Duration
	MirrorMaxAge       time.Duration
	MirrorCipher       MirrorSecretCipher
	OnMirrorDegraded   func(error)
	OnMirrorRecovered  func(MirrorRecoveryResult)
	OnMirrorConflict   func(MirrorConflict)
}

// OpenDatabase opens a local SQLite Store or a remote primary with its required local mirror.
func OpenDatabase(ctx context.Context, options DatabaseOptions) (*Store, error) {
	dialect, err := databaseDialect(options.Driver, options.URL)
	if err != nil {
		return nil, err
	}
	if dialect == dialectSQLite {
		path, err := SQLitePath(options.URL, options.Directory)
		if err != nil {
			return nil, err
		}
		return OpenSQLite(path, options.MaxOpen)
	}
	connector, err := databaseConnector(dialect, options)
	if err != nil {
		return nil, err
	}
	store := &Store{dialect: dialect, remote: true, writeTimeout: 30 * time.Second}
	rewritten := sqlRewriteConnector{Connector: connector, dialect: dialect}
	database := sql.OpenDB(instrumentingConnector{Connector: rewritten, observer: store.writeMetricsObserver})
	store.write = database
	store.read = database
	maxOpen := options.MaxOpen
	if maxOpen < 1 {
		maxOpen = 25
	}
	maxIdle := options.MaxIdle
	if maxIdle < 0 {
		maxIdle = 0
	} else if maxIdle == 0 {
		maxIdle = 5
	}
	database.SetMaxOpenConns(maxOpen)
	database.SetMaxIdleConns(maxIdle)
	database.SetConnMaxLifetime(options.MaxLifetime)
	database.SetConnMaxIdleTime(options.MaxIdleTime)

	mirrorPath := strings.TrimSpace(options.MirrorPath)
	if mirrorPath == "" && options.Directory != "" {
		mirrorPath = options.Directory + "/db/cache.db"
	}
	mirrorOptions := MirrorOptions{Path: mirrorPath, SyncInterval: options.MirrorSyncInterval, MaxAge: options.MirrorMaxAge, Cipher: options.MirrorCipher, OnDegraded: options.OnMirrorDegraded, OnRecovered: options.OnMirrorRecovered, OnConflict: options.OnMirrorConflict}
	if strings.TrimSpace(mirrorPath) == "" {
		_ = database.Close()
		return nil, errors.New("remote database requires the local cache.db mirror path")
	}
	if options.MirrorCipher == nil {
		_ = database.Close()
		return nil, errors.New("remote database mirror requires the security encryption key cipher")
	}
	if err := store.attachMirror(ctx, mirrorOptions); err != nil {
		_ = database.Close()
		return nil, err
	}

	pingContext, cancel := context.WithTimeout(ctx, 5*time.Second)
	pingErr := database.PingContext(pingContext)
	cancel()
	if pingErr != nil {
		if store.mirrorReady(ctx) {
			store.degrade(pingErr)
			return store, nil
		}
		_ = store.mirror.Close()
		_ = database.Close()
		return nil, fmt.Errorf("remote database is unavailable and no synced local mirror exists: %w", pingErr)
	}
	existingTables, tableErr := remoteApplicationTables(ctx, database, dialect)
	if tableErr != nil {
		_ = store.mirror.Close()
		_ = database.Close()
		return nil, fmt.Errorf("inspect remote application tables: %w", tableErr)
	}
	store.createdOnOpen = len(existingTables) == 0

	schemaContext, cancelSchema := context.WithTimeout(ctx, 5*time.Minute)
	defer cancelSchema()
	if err := store.primary.EnsureSchema(schemaContext); err != nil {
		_ = store.mirror.Close()
		_ = database.Close()
		return nil, fmt.Errorf("ensure %s schema: %w", dialect, err)
	}
	if err := store.primary.EnsureSystemOwner(schemaContext); err != nil {
		_ = store.mirror.Close()
		_ = database.Close()
		return nil, fmt.Errorf("ensure %s system owner: %w", dialect, err)
	}
	if err := store.SyncMirror(schemaContext); err != nil {
		if store.mirrorReady(ctx) {
			store.degrade(err)
			return store, nil
		}
		_ = store.mirror.Close()
		_ = database.Close()
		return nil, fmt.Errorf("initial %s mirror sync failed without a usable snapshot: %w", dialect, err)
	}
	return store, nil
}

// IsDatabaseEmptyForRestore inspects the configured primary without creating or
// changing a database schema. A missing local file or identity table is empty.
func IsDatabaseEmptyForRestore(ctx context.Context, options DatabaseOptions) (bool, error) {
	dialect, err := databaseDialect(options.Driver, options.URL)
	if err != nil {
		return false, err
	}
	var connector driver.Connector
	if dialect == dialectSQLite {
		path, err := SQLitePath(options.URL, options.Directory)
		if err != nil {
			return false, err
		}
		if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
			return true, nil
		} else if err != nil {
			return false, fmt.Errorf("inspect SQLite database path: %w", err)
		}
		connector, err = sqlite.NewConnector(sqliteDSN(path, "mode=ro&_pragma=query_only(1)&_pragma=busy_timeout(10000)"))
		if err != nil {
			return false, fmt.Errorf("configure read-only SQLite inspection: %w", err)
		}
	} else {
		connector, err = databaseConnector(dialect, options)
		if err != nil {
			return false, err
		}
	}
	db := sql.OpenDB(sqlRewriteConnector{Connector: connector, dialect: dialect})
	defer func() { _ = db.Close() }()
	inspectContext, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := db.PingContext(inspectContext); err != nil {
		return false, fmt.Errorf("inspect primary database: %w", err)
	}
	for _, table := range []string{"owners", "api_tokens"} {
		physicalTable := table
		if dialect != dialectSQLite {
			physicalTable = "srv_" + table
		}
		var exists bool
		var query string
		switch dialect {
		case dialectSQLite:
			query = `SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = '` + physicalTable + `')`
		case dialectLibSQL:
			query = `SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = '` + physicalTable + `')`
		case dialectPostgres:
			query = `SELECT EXISTS(SELECT 1 FROM information_schema.tables WHERE table_schema = current_schema() AND table_name = '` + physicalTable + `')`
		case dialectMySQL:
			query = `SELECT EXISTS(SELECT 1 FROM information_schema.tables WHERE table_schema = DATABASE() AND table_name = '` + physicalTable + `')`
		case dialectMSSQL:
			query = `SELECT CASE WHEN OBJECT_ID(N'dbo.` + physicalTable + `', N'U') IS NULL THEN 0 ELSE 1 END`
		default:
			return false, fmt.Errorf("unsupported database dialect %q", dialect)
		}
		if err := db.QueryRowContext(inspectContext, query).Scan(&exists); err != nil {
			return false, fmt.Errorf("inspect %s table: %w", table, err)
		}
		if !exists {
			continue
		}
		var count int64
		countQuery := `SELECT COUNT(*) FROM ` + table
		if table == "owners" {
			countQuery += ` WHERE id <> 'system'`
		} else {
			countQuery += ` WHERE owner_id <> 'system' OR kind <> 'primary'`
		}
		if err := db.QueryRowContext(inspectContext, countQuery).Scan(&count); err != nil {
			return false, fmt.Errorf("count user rows in %s: %w", table, err)
		}
		if count > 0 {
			return false, nil
		}
	}
	return true, nil
}

func databaseDialect(driverName, databaseURL string) (SQLDialect, error) {
	driverName = strings.TrimSpace(driverName)
	if driverName == "" && strings.TrimSpace(databaseURL) != "" {
		parsed, err := url.Parse(databaseURL)
		if err != nil {
			return "", fmt.Errorf("parse database URL: %w", err)
		}
		driverName = parsed.Scheme
	}
	return normalizeSQLDialect(driverName)
}

func databaseConnector(dialect SQLDialect, options DatabaseOptions) (driver.Connector, error) {
	dsn := strings.TrimSpace(options.URL)
	var err error
	if dsn == "" {
		dsn, err = buildDatabaseURL(dialect, options)
		if err != nil {
			return nil, err
		}
	}
	switch dialect {
	case dialectLibSQL:
		if strings.TrimSpace(options.Token) == "" {
			return nil, errors.New("libSQL requires db.token outside the connection URL")
		}
		connector, err := libsql.NewConnector(dsn, libsql.WithAuthToken(options.Token))
		if err != nil {
			return nil, fmt.Errorf("configure libSQL connector: %w", err)
		}
		return connector, nil
	case dialectPostgres:
		dsn, err = applyPostgresTLSSettings(dsn, options)
		if err != nil {
			return nil, err
		}
		config, err := pgx.ParseConfig(dsn)
		if err != nil {
			return nil, fmt.Errorf("parse PostgreSQL URL: %w", err)
		}
		return stdlib.GetConnector(*config), nil
	case dialectMySQL:
		if err := validateDatabaseTLSOptions(options); err != nil {
			return nil, err
		}
		dsn, err := normalizeMySQLURL(dsn)
		if err != nil {
			return nil, err
		}
		config, err := mysql.ParseDSN(dsn)
		if err != nil {
			return nil, fmt.Errorf("parse MySQL URL: %w", err)
		}
		if (strings.EqualFold(config.TLSConfig, "false") || strings.EqualFold(config.TLSConfig, "disabled")) && (options.SSLCA != "" || options.SSLCert != "" || options.SSLKey != "") {
			return nil, errors.New("db.tls.mode: disable cannot be combined with db.tls.ca, db.tls.cert, or db.tls.key")
		}
		config.ParseTime = true
		config.Loc = time.UTC
		if options.SSLMode == "prefer" && options.SSLCA == "" && options.SSLCert == "" && options.SSLKey == "" {
			config.TLSConfig = "preferred"
		} else if options.SSLMode != "" || options.SSLCA != "" || options.SSLCert != "" || options.SSLKey != "" {
			serverName := config.Addr
			if host, _, splitErr := net.SplitHostPort(config.Addr); splitErr == nil {
				serverName = host
			}
			tlsConfig, err := databaseTLSConfig(options, serverName)
			if err != nil {
				return nil, err
			}
			if tlsConfig != nil {
				name := fmt.Sprintf("dict-db-%x", sha256.Sum256([]byte(options.SSLMode+options.SSLCA+options.SSLCert+options.SSLKey)))
				if err := mysql.RegisterTLSConfig(name, tlsConfig); err != nil {
					return nil, fmt.Errorf("register MySQL TLS settings: %w", err)
				}
				config.TLSConfig = name
			} else {
				config.TLSConfig = ""
			}
		}
		connector, err := mysql.NewConnector(config)
		if err != nil {
			return nil, fmt.Errorf("configure MySQL connector: %w", err)
		}
		return connector, nil
	case dialectMSSQL:
		dsn, err = applyMSSQLTLSSettings(dsn, options)
		if err != nil {
			return nil, err
		}
		config, err := msdsn.Parse(dsn)
		if err != nil {
			return nil, fmt.Errorf("configure MSSQL connector: %w", err)
		}
		if options.SSLCert != "" {
			pair, err := tls.LoadX509KeyPair(options.SSLCert, options.SSLKey)
			if err != nil {
				return nil, fmt.Errorf("load MSSQL client certificate: %w", err)
			}
			if config.TLSConfig == nil {
				return nil, errors.New("MSSQL client certificate requires TLS to be enabled")
			}
			config.TLSConfig.Certificates = []tls.Certificate{pair}
		}
		return mssql.NewConnectorConfig(config), nil
	default:
		return nil, fmt.Errorf("database driver %q is not a remote SQL driver", dialect)
	}
}

func buildDatabaseURL(dialect SQLDialect, options DatabaseOptions) (string, error) {
	if dialect == dialectLibSQL {
		if strings.TrimSpace(options.Host) == "" || strings.TrimSpace(options.Token) == "" {
			return "", errors.New("libSQL requires a host and db.token")
		}
		return "libsql://" + strings.TrimPrefix(strings.TrimSpace(options.Host), "libsql://"), nil
	}
	if options.Host == "" || options.Name == "" || options.Username == "" {
		return "", errors.New("remote database requires a host, database name, and username")
	}
	port := options.Port
	if port < 1 {
		switch dialect {
		case dialectPostgres:
			port = 5432
		case dialectMySQL:
			port = 3306
		case dialectMSSQL:
			port = 1433
		}
	}
	host := options.Host
	if strings.HasPrefix(host, "unix://") {
		host = strings.TrimPrefix(host, "unix://")
		if dialect == dialectPostgres {
			query := url.Values{"host": []string{host}, "dbname": []string{options.Name}, "user": []string{options.Username}}
			if options.Password != "" {
				query.Set("password", options.Password)
			}
			return "postgres://localhost/" + url.PathEscape(options.Name) + "?" + query.Encode(), nil
		}
		if dialect == dialectMySQL {
			config := mysql.NewConfig()
			config.User = options.Username
			config.Passwd = options.Password
			config.Net = "unix"
			config.Addr = host
			config.DBName = options.Name
			config.ParseTime = true
			config.Loc = time.UTC
			return config.FormatDSN(), nil
		}
		return "", errors.New("MSSQL does not support Unix socket database URLs")
	}
	address := net.JoinHostPort(host, strconv.Itoa(port))
	user := url.UserPassword(options.Username, options.Password)
	switch dialect {
	case dialectPostgres:
		mode, err := validateSSLMode(options.SSLMode)
		if err != nil {
			return "", err
		}
		query := url.Values{}
		if mode == "" {
			mode = "disable"
		}
		query.Set("sslmode", mode)
		if options.SSLCA != "" {
			query.Set("sslrootcert", options.SSLCA)
		}
		if options.SSLCert != "" {
			query.Set("sslcert", options.SSLCert)
		}
		if options.SSLKey != "" {
			query.Set("sslkey", options.SSLKey)
		}
		return (&url.URL{Scheme: "postgres", User: user, Host: address, Path: "/" + options.Name, RawQuery: query.Encode()}).String(), nil
	case dialectMySQL:
		config := mysql.NewConfig()
		config.User = options.Username
		config.Passwd = options.Password
		config.Net = "tcp"
		config.Addr = address
		config.DBName = options.Name
		config.ParseTime = true
		config.Loc = time.UTC
		return config.FormatDSN(), nil
	case dialectMSSQL:
		mode, err := validateSSLMode(options.SSLMode)
		if err != nil {
			return "", err
		}
		encrypt := "false"
		if mode != "" && mode != "disable" {
			encrypt = "true"
		}
		query := url.Values{"database": []string{options.Name}, "encrypt": []string{encrypt}}
		if mode == "require" || mode == "prefer" {
			query.Set("TrustServerCertificate", "true")
		}
		if mode == "verify-ca" || mode == "verify-full" {
			query.Set("TrustServerCertificate", "false")
		}
		if options.SSLCert != "" {
			query.Set("certificate", options.SSLCert)
		}
		if options.SSLKey != "" {
			query.Set("key", options.SSLKey)
		}
		if options.SSLCA != "" {
			query.Set("ssl_ca", options.SSLCA)
		}
		return (&url.URL{Scheme: "sqlserver", User: user, Host: address, RawQuery: query.Encode()}).String(), nil
	case dialectLibSQL:
		if options.Token == "" {
			return "", errors.New("libSQL requires db.token outside the connection URL")
		}
		return "libsql://" + host, nil
	default:
		return "", fmt.Errorf("unsupported remote driver %q", dialect)
	}
}

func normalizeMySQLURL(dsn string) (string, error) {
	if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(dsn)), "mysql://") {
		return dsn, nil
	}
	parsed, err := url.Parse(dsn)
	if err != nil || parsed.Host == "" || parsed.Path == "" {
		return "", errors.New("MySQL URL must include a host and database name")
	}
	config := mysql.NewConfig()
	config.Net = "tcp"
	config.Addr = parsed.Host
	config.DBName = strings.TrimPrefix(parsed.Path, "/")
	if parsed.User != nil {
		config.User = parsed.User.Username()
		config.Passwd, _ = parsed.User.Password()
	}
	config.ParseTime = true
	config.Loc = time.UTC
	for key, values := range parsed.Query() {
		if len(values) != 1 {
			return "", fmt.Errorf("MySQL URL option %q must appear once", key)
		}
		if strings.EqualFold(key, "parseTime") || strings.EqualFold(key, "loc") {
			continue
		}
		if config.Params == nil {
			config.Params = make(map[string]string)
		}
		config.Params[key] = values[0]
	}
	return config.FormatDSN(), nil
}

func validateSSLMode(mode string) (string, error) {
	mode = strings.ToLower(strings.TrimSpace(mode))
	switch mode {
	case "", "disable", "prefer", "require", "verify-ca", "verify-full":
		return mode, nil
	default:
		return "", fmt.Errorf("unsupported db.tls.mode %q", mode)
	}
}

func applyPostgresTLSSettings(dsn string, options DatabaseOptions) (string, error) {
	mode, err := validateSSLMode(options.SSLMode)
	if err != nil {
		return "", err
	}
	parsed, parseErr := url.Parse(dsn)
	if parseErr != nil {
		return "", fmt.Errorf("parse PostgreSQL URL: %w", parseErr)
	}
	if parsed.Scheme == "" {
		if mode != "" || options.SSLCA != "" || options.SSLCert != "" || options.SSLKey != "" {
			return "", errors.New("db.tls.mode and certificate paths require a PostgreSQL URL")
		}
		return dsn, nil
	}
	query := parsed.Query()
	effective := options
	if query.Get("sslmode") != "" {
		effective.SSLMode = query.Get("sslmode")
		if strings.EqualFold(effective.SSLMode, "allow") {
			effective.SSLMode = "prefer"
		}
	}
	if query.Get("sslrootcert") != "" {
		effective.SSLCA = query.Get("sslrootcert")
	}
	if query.Get("sslcert") != "" {
		effective.SSLCert = query.Get("sslcert")
	}
	if query.Get("sslkey") != "" {
		effective.SSLKey = query.Get("sslkey")
	}
	if err := validateDatabaseTLSOptions(effective); err != nil {
		return "", err
	}
	if mode != "" && query.Get("sslmode") == "" {
		query.Set("sslmode", mode)
	} else if query.Get("sslmode") == "" && (options.SSLCA != "" || options.SSLCert != "" || options.SSLKey != "") {
		query.Set("sslmode", "verify-full")
	} else if query.Get("sslmode") == "" {
		query.Set("sslmode", "disable")
	}
	if options.SSLCA != "" && query.Get("sslrootcert") == "" {
		query.Set("sslrootcert", options.SSLCA)
	}
	if options.SSLCert != "" && query.Get("sslcert") == "" {
		query.Set("sslcert", options.SSLCert)
	}
	if options.SSLKey != "" && query.Get("sslkey") == "" {
		query.Set("sslkey", options.SSLKey)
	}
	parsed.RawQuery = query.Encode()
	return parsed.String(), nil
}

func applyMSSQLTLSSettings(dsn string, options DatabaseOptions) (string, error) {
	mode, err := validateSSLMode(options.SSLMode)
	if err != nil {
		return "", err
	}
	options.SSLMode = mode
	if err := validateDatabaseTLSOptions(options); err != nil {
		return "", err
	}
	parsed, err := url.Parse(dsn)
	if err != nil {
		return "", fmt.Errorf("parse MSSQL URL: %w", err)
	}
	if parsed.Scheme == "" {
		parameters := make(map[string]string)
		for _, part := range strings.Split(dsn, ";") {
			key, value, ok := strings.Cut(part, "=")
			if ok {
				parameters[strings.ToLower(strings.TrimSpace(key))] = strings.TrimSpace(value)
			}
		}
		if (strings.EqualFold(parameters["encrypt"], "disable") || strings.EqualFold(parameters["encrypt"], "false") || strings.EqualFold(parameters["encrypt"], "no")) && (options.SSLCA != "" || options.SSLCert != "" || options.SSLKey != "") {
			return "", errors.New("db.tls.mode: disable cannot be combined with db.tls.ca, db.tls.cert, or db.tls.key")
		}
		return applyNativeMSSQLTLSSettings(dsn, mode, options), nil
	}
	query := parsed.Query()
	encrypt := strings.ToLower(strings.TrimSpace(query.Get("encrypt")))
	if (encrypt == "disable" || encrypt == "false" || encrypt == "no") && (options.SSLCA != "" || options.SSLCert != "" || options.SSLKey != "") {
		return "", errors.New("db.tls.mode: disable cannot be combined with db.tls.ca, db.tls.cert, or db.tls.key")
	}
	if mode != "" && query.Get("encrypt") == "" {
		if mode == "disable" {
			query.Set("encrypt", "disable")
		} else {
			query.Set("encrypt", "true")
		}
		if query.Get("TrustServerCertificate") == "" {
			query.Set("TrustServerCertificate", strconv.FormatBool((mode == "require" || mode == "prefer") && options.SSLCA == ""))
		}
	} else if options.SSLCA != "" || options.SSLCert != "" || options.SSLKey != "" {
		if query.Get("encrypt") == "" {
			query.Set("encrypt", "true")
		}
		if query.Get("TrustServerCertificate") == "" {
			query.Set("TrustServerCertificate", strconv.FormatBool(options.SSLCA == ""))
		}
	} else if query.Get("encrypt") != "" && query.Get("encrypt") != "disable" && query.Get("TrustServerCertificate") == "" {
		query.Set("TrustServerCertificate", "true")
	}
	if options.SSLCA != "" && query.Get("certificate") == "" {
		query.Set("certificate", options.SSLCA)
	}
	parsed.RawQuery = query.Encode()
	return parsed.String(), nil
}

func applyNativeMSSQLTLSSettings(dsn, mode string, options DatabaseOptions) string {
	parameters := make(map[string]string)
	for _, part := range strings.Split(dsn, ";") {
		key, value, ok := strings.Cut(part, "=")
		if ok {
			parameters[strings.ToLower(strings.TrimSpace(key))] = strings.TrimSpace(value)
		}
	}
	var additions []string
	if parameters["encrypt"] == "" {
		if mode == "disable" {
			additions = append(additions, "Encrypt=False")
		} else if mode != "" || options.SSLCA != "" || options.SSLCert != "" {
			additions = append(additions, "Encrypt=True")
		}
	}
	if parameters["trustservercertificate"] == "" {
		if mode == "require" || mode == "prefer" || (mode == "" && options.SSLCA == "" && options.SSLCert != "") {
			additions = append(additions, "TrustServerCertificate=True")
		} else if mode == "verify-ca" || mode == "verify-full" || options.SSLCA != "" {
			additions = append(additions, "TrustServerCertificate=False")
		} else if parameters["encrypt"] != "" && !strings.EqualFold(parameters["encrypt"], "false") && !strings.EqualFold(parameters["encrypt"], "disable") && !strings.EqualFold(parameters["encrypt"], "no") {
			additions = append(additions, "TrustServerCertificate=True")
		}
	}
	if options.SSLCA != "" && parameters["certificate"] == "" {
		additions = append(additions, "certificate="+adoConnectionValue(options.SSLCA))
	}
	if len(additions) == 0 {
		return dsn
	}
	separator := ""
	if !strings.HasSuffix(dsn, ";") {
		separator = ";"
	}
	return dsn + separator + strings.Join(additions, ";")
}

func adoConnectionValue(value string) string {
	if strings.ContainsAny(value, ";{} \t\r\n") {
		return "{" + strings.ReplaceAll(value, "}", "}}") + "}"
	}
	return value
}

func databaseTLSConfig(options DatabaseOptions, serverName string) (*tls.Config, error) {
	mode, err := validateSSLMode(options.SSLMode)
	if err != nil {
		return nil, err
	}
	options.SSLMode = mode
	if err := validateDatabaseTLSOptions(options); err != nil {
		return nil, err
	}
	if mode == "disable" {
		return nil, nil
	}
	config := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: serverName}
	if options.SSLCA != "" {
		certificate, err := os.ReadFile(options.SSLCA)
		if err != nil {
			return nil, fmt.Errorf("read database CA certificate: %w", err)
		}
		roots, err := x509.SystemCertPool()
		if err != nil || roots == nil {
			roots = x509.NewCertPool()
		}
		if !roots.AppendCertsFromPEM(certificate) {
			return nil, errors.New("database CA file contains no PEM certificates")
		}
		config.RootCAs = roots
	}
	if options.SSLCert != "" {
		pair, err := tls.LoadX509KeyPair(options.SSLCert, options.SSLKey)
		if err != nil {
			return nil, fmt.Errorf("load database client certificate: %w", err)
		}
		config.Certificates = []tls.Certificate{pair}
	}
	return config, nil
}

func validateDatabaseTLSOptions(options DatabaseOptions) error {
	mode, err := validateSSLMode(options.SSLMode)
	if err != nil {
		return err
	}
	if (options.SSLCert == "") != (options.SSLKey == "") {
		return errors.New("db.tls.cert and db.tls.key must be configured together")
	}
	if mode == "disable" && (options.SSLCA != "" || options.SSLCert != "" || options.SSLKey != "") {
		return errors.New("db.tls.mode: disable cannot be combined with db.tls.ca, db.tls.cert, or db.tls.key")
	}
	return nil
}
