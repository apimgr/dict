package database

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	sqlite "modernc.org/sqlite"
)

var pgpFingerprintPattern = regexp.MustCompile(`^[0-9A-F]{40}$`)

type PGPKeyMetadata struct {
	Fingerprint         string
	CreatedAt           time.Time
	ExpiresAt           *time.Time
	LastRotatedAt       *time.Time
	KeyserversPublished string
	Revoked             bool
}

type PGPKeyStatus struct {
	Fingerprint string
	Revoked     bool
	Exists      bool
}

type PGPKeyserverPublication struct {
	Host        string    `json:"host"`
	PublishedAt time.Time `json:"published_at"`
}

// PGPKeyFingerprint reads the primary database's current PGP key metadata.
func (s *Store) PGPKeyFingerprint(ctx context.Context) (string, error) {
	if s == nil {
		return "", errors.New("database store is unavailable")
	}
	fingerprint := ""
	err := s.Read(ctx, func(ctx context.Context, handle *sql.DB) error {
		err := handle.QueryRowContext(ctx, "SELECT fingerprint FROM security_pgp_key_metadata WHERE id = 1").Scan(&fingerprint)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		return err
	})
	if err != nil {
		return "", fmt.Errorf("read PGP key fingerprint: %w", err)
	}
	return strings.TrimSpace(fingerprint), nil
}

func (s *Store) PGPKeyStatus(ctx context.Context) (PGPKeyStatus, error) {
	if s == nil {
		return PGPKeyStatus{}, errors.New("database store is unavailable")
	}
	var status PGPKeyStatus
	err := s.Read(ctx, func(ctx context.Context, handle *sql.DB) error {
		err := handle.QueryRowContext(ctx, "SELECT fingerprint, revoked FROM security_pgp_key_metadata WHERE id = 1").Scan(&status.Fingerprint, &status.Revoked)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err == nil {
			status.Exists = true
		}
		return err
	})
	if err != nil {
		return PGPKeyStatus{}, fmt.Errorf("read PGP key status: %w", err)
	}
	status.Fingerprint = strings.TrimSpace(status.Fingerprint)
	return status, nil
}

// RevokePGPKey keeps the current fingerprint for audit history while marking
// the key unavailable for future security-report encryption.
func (s *Store) RevokePGPKey(ctx context.Context) error {
	if s == nil {
		return errors.New("database store is unavailable")
	}
	return s.Write(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `UPDATE security_pgp_key_metadata SET revoked = TRUE WHERE id = 1`)
		if err != nil {
			return err
		}
		rows, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if rows != 1 {
			return errors.New("security PGP key metadata is unavailable")
		}
		return nil
	})
}

func (s *Store) PGPKeyserverPublished(ctx context.Context) ([]PGPKeyserverPublication, error) {
	if s == nil {
		return nil, errors.New("database store is unavailable")
	}
	var value string
	err := s.Read(ctx, func(ctx context.Context, handle *sql.DB) error {
		return handle.QueryRowContext(ctx, `SELECT keyservers_published FROM security_pgp_key_metadata WHERE id = 1`).Scan(&value)
	})
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read PGP keyserver publication metadata: %w", err)
	}
	var published []PGPKeyserverPublication
	if err := json.Unmarshal([]byte(value), &published); err != nil {
		return nil, fmt.Errorf("parse PGP keyserver publication metadata: %w", err)
	}
	for _, entry := range published {
		if strings.TrimSpace(entry.Host) == "" || entry.PublishedAt.IsZero() {
			return nil, errors.New("PGP keyserver publication metadata contains an invalid entry")
		}
	}
	return published, nil
}

func (s *Store) RecordPGPKeyserverPublished(ctx context.Context, fingerprint, host string, publishedAt time.Time) error {
	if s == nil {
		return errors.New("database store is unavailable")
	}
	fingerprint = strings.TrimSpace(fingerprint)
	host = strings.ToLower(strings.TrimSpace(host))
	if !pgpFingerprintPattern.MatchString(fingerprint) || host == "" || publishedAt.IsZero() {
		return errors.New("PGP keyserver publication metadata is invalid")
	}
	return s.Write(ctx, func(tx *sql.Tx) error {
		var currentFingerprint, encoded string
		if err := tx.QueryRowContext(ctx, `SELECT fingerprint, keyservers_published FROM security_pgp_key_metadata WHERE id = 1`).Scan(&currentFingerprint, &encoded); err != nil {
			return err
		}
		if currentFingerprint != fingerprint {
			return errors.New("PGP key changed before publication metadata could be recorded")
		}
		var published []PGPKeyserverPublication
		if err := json.Unmarshal([]byte(encoded), &published); err != nil {
			return errors.New("PGP keyserver publication metadata is invalid")
		}
		updated := false
		for index := range published {
			if strings.EqualFold(published[index].Host, host) {
				published[index].Host = host
				published[index].PublishedAt = publishedAt.UTC().Truncate(time.Second)
				updated = true
				break
			}
		}
		if !updated {
			published = append(published, PGPKeyserverPublication{Host: host, PublishedAt: publishedAt.UTC().Truncate(time.Second)})
		}
		encodedBytes, err := json.Marshal(published)
		if err != nil {
			return fmt.Errorf("encode PGP keyserver publication metadata: %w", err)
		}
		_, err = tx.ExecContext(ctx, `UPDATE security_pgp_key_metadata SET keyservers_published = ? WHERE id = 1`, string(encodedBytes))
		return err
	})
}

func (s *Store) SetPGPKeyMetadata(ctx context.Context, metadata PGPKeyMetadata) error {
	if s == nil {
		return errors.New("database store is unavailable")
	}
	if metadata.KeyserversPublished == "" {
		metadata.KeyserversPublished = "[]"
	}
	if err := validatePGPKeyMetadata(metadata); err != nil {
		return err
	}
	createdAt := metadata.CreatedAt.UTC().Format(time.RFC3339)
	expiresAt := nullablePGPTime(metadata.ExpiresAt)
	lastRotatedAt := nullablePGPTime(metadata.LastRotatedAt)
	return s.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO security_pgp_key_metadata(id, fingerprint, created_at, expires_at, last_rotated_at, keyservers_published, revoked) VALUES(1, ?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET fingerprint = excluded.fingerprint, created_at = excluded.created_at, expires_at = excluded.expires_at, last_rotated_at = excluded.last_rotated_at, keyservers_published = excluded.keyservers_published, revoked = excluded.revoked`, metadata.Fingerprint, createdAt, expiresAt, lastRotatedAt, metadata.KeyserversPublished, metadata.Revoked)
		return err
	})
}

func (s *Store) AdoptPGPKeyMetadata(ctx context.Context, metadata PGPKeyMetadata) error {
	if s == nil {
		return errors.New("database store is unavailable")
	}
	if metadata.KeyserversPublished == "" {
		metadata.KeyserversPublished = "[]"
	}
	if err := validatePGPKeyMetadata(metadata); err != nil {
		return err
	}
	createdAt := metadata.CreatedAt.UTC().Format(time.RFC3339)
	expiresAt := nullablePGPTime(metadata.ExpiresAt)
	lastRotatedAt := nullablePGPTime(metadata.LastRotatedAt)
	return s.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO security_pgp_key_metadata(id, fingerprint, created_at, expires_at, last_rotated_at, keyservers_published, revoked) VALUES(1, ?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO NOTHING`, metadata.Fingerprint, createdAt, expiresAt, lastRotatedAt, metadata.KeyserversPublished, metadata.Revoked); err != nil {
			return err
		}
		var fingerprint string
		if err := tx.QueryRowContext(ctx, `SELECT fingerprint FROM security_pgp_key_metadata WHERE id = 1`).Scan(&fingerprint); err != nil {
			return err
		}
		if fingerprint != metadata.Fingerprint {
			return errors.New("PGP key metadata changed during startup adoption")
		}
		return nil
	})
}

func validatePGPKeyMetadata(metadata PGPKeyMetadata) error {
	if !pgpFingerprintPattern.MatchString(metadata.Fingerprint) || metadata.CreatedAt.IsZero() {
		return errors.New("PGP key metadata contains an invalid fingerprint or creation time")
	}
	if metadata.ExpiresAt != nil && !metadata.ExpiresAt.After(metadata.CreatedAt) {
		return errors.New("PGP key metadata expiry must follow its creation time")
	}
	if metadata.LastRotatedAt != nil && metadata.LastRotatedAt.Before(metadata.CreatedAt) {
		return errors.New("PGP key metadata rotation time precedes creation time")
	}
	if metadata.KeyserversPublished == "" {
		metadata.KeyserversPublished = "[]"
	}
	if !json.Valid([]byte(metadata.KeyserversPublished)) {
		return errors.New("PGP keyserver publication metadata is not valid JSON")
	}
	return nil
}

func nullablePGPTime(value *time.Time) any {
	if value == nil {
		return nil
	}
	return value.UTC().Format(time.RFC3339)
}

// SQLitePGPKeyFingerprint reads PGP key metadata from a verified SQLite snapshot.
func SQLitePGPKeyFingerprint(ctx context.Context, path string) (string, error) {
	if !filepath.IsAbs(path) {
		return "", errors.New("SQLite PGP metadata path must be absolute")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("SQLite PGP metadata path is not a regular file")
	}
	connector, err := sqlite.NewConnector(sqliteDSN(path, "mode=ro&_pragma=query_only(1)"))
	if err != nil {
		return "", fmt.Errorf("configure archived SQLite metadata: %w", err)
	}
	handle := sql.OpenDB(connector)
	defer func() { _ = handle.Close() }()
	var fingerprint string
	err = handle.QueryRowContext(ctx, "SELECT fingerprint FROM security_pgp_key_metadata WHERE id = 1").Scan(&fingerprint)
	if errors.Is(err, sql.ErrNoRows) || isMissingTable(err) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("read archived PGP key fingerprint: %w", err)
	}
	return strings.TrimSpace(fingerprint), nil
}
