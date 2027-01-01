package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

var applicationSecretNamePattern = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,128}$`)

type ApplicationSecret struct {
	Name      string `json:"name"`
	Value     string `json:"value"`
	UpdatedAt string `json:"updated_at"`
}

// RestoreApplicationSecrets restores archived rows, optionally only into an
// empty remote store whose application-secret rows are not yet initialized.
func (s *Store) RestoreApplicationSecrets(ctx context.Context, values map[string]ApplicationSecret, onlyIfEmpty bool) error {
	if s == nil {
		return errors.New("application secret restore requires a database")
	}
	for name, secret := range values {
		if !applicationSecretNamePattern.MatchString(name) || secret.Name != name || strings.ContainsRune(secret.Value, '\x00') || len(secret.Value) > 1<<20 {
			return errors.New("application secret backup contains an invalid row")
		}
	}
	if len(values) == 0 {
		return nil
	}
	return s.Write(ctx, func(tx *sql.Tx) error {
		if onlyIfEmpty {
			var count int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM app_secrets`).Scan(&count); err != nil {
				return fmt.Errorf("inspect existing application secrets: %w", err)
			}
			if count != 0 {
				return nil
			}
		}
		now := time.Now().UTC().Format(time.RFC3339)
		for _, secret := range values {
			updatedAt := secret.UpdatedAt
			if strings.TrimSpace(updatedAt) == "" {
				updatedAt = now
			}
			query := `INSERT INTO app_secrets(name, value, updated_at) VALUES(?, ?, ?) ON CONFLICT(name) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`
			if _, err := tx.ExecContext(ctx, query, secret.Name, secret.Value, updatedAt); err != nil {
				return fmt.Errorf("restore application secret %s: %w", secret.Name, err)
			}
		}
		return nil
	})
}

// ExportApplicationSecrets returns every application secret row with readable values.
func (s *Store) ExportApplicationSecrets(ctx context.Context) (map[string]ApplicationSecret, error) {
	if s == nil {
		return nil, errors.New("application secret export requires a database")
	}
	secrets := make(map[string]ApplicationSecret)
	err := s.Read(ctx, func(queryContext context.Context, db *sql.DB) error {
		rows, err := db.QueryContext(queryContext, `SELECT name, value, updated_at FROM app_secrets ORDER BY name`)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var secret ApplicationSecret
			if err := rows.Scan(&secret.Name, &secret.Value, &secret.UpdatedAt); err != nil {
				return err
			}
			secret.Value, err = s.decryptMirroredSecret(queryContext, secret.Value)
			if err != nil {
				return fmt.Errorf("decrypt application secret %s: %w", secret.Name, err)
			}
			secrets[secret.Name] = secret
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("read application secrets: %w", err)
	}
	return secrets, nil
}
