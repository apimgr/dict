package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// ReadRemoteRestoreKeyMaterial reads key metadata without creating schema or rows.
func ReadRemoteRestoreKeyMaterial(ctx context.Context, options DatabaseOptions) (map[string]ApplicationSecret, string, error) {
	dialect, err := databaseDialect(options.Driver, options.URL)
	if err != nil {
		return nil, "", err
	}
	if dialect == dialectSQLite {
		return nil, "", errors.New("remote restore key inspection requires a remote database")
	}
	connector, err := databaseConnector(dialect, options)
	if err != nil {
		return nil, "", err
	}
	handle := sql.OpenDB(sqlRewriteConnector{Connector: connector, dialect: dialect})
	defer func() { _ = handle.Close() }()
	inspectContext, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := handle.PingContext(inspectContext); err != nil {
		return nil, "", fmt.Errorf("inspect remote database: %w", err)
	}
	secrets := make(map[string]ApplicationSecret)
	rows, err := handle.QueryContext(inspectContext, "SELECT name, value, updated_at FROM app_secrets")
	if err != nil && !missingRemoteTable(err) {
		return nil, "", fmt.Errorf("read remote application secrets: %w", err)
	}
	if err == nil {
		for rows.Next() {
			var secret ApplicationSecret
			if err := rows.Scan(&secret.Name, &secret.Value, &secret.UpdatedAt); err != nil {
				_ = rows.Close()
				return nil, "", fmt.Errorf("scan remote application secret: %w", err)
			}
			secrets[secret.Name] = secret
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return nil, "", fmt.Errorf("read remote application secrets: %w", err)
		}
		if err := rows.Close(); err != nil {
			return nil, "", fmt.Errorf("close remote application secrets: %w", err)
		}
	}
	var fingerprint string
	err = handle.QueryRowContext(inspectContext, "SELECT fingerprint FROM security_pgp_key_metadata WHERE id = 1").Scan(&fingerprint)
	if errors.Is(err, sql.ErrNoRows) || missingRemoteTable(err) {
		err = nil
	}
	if err != nil {
		return nil, "", fmt.Errorf("read remote PGP key metadata: %w", err)
	}
	return secrets, strings.TrimSpace(fingerprint), nil
}

func missingRemoteTable(err error) bool {
	if err == nil {
		return false
	}
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "no such table") || strings.Contains(message, "does not exist") || strings.Contains(message, "unknown table") || strings.Contains(message, "invalid object name")
}
