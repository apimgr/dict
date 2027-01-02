package app

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"time"

	auditlog "github.com/apimgr/dict/src/audit"
	"github.com/apimgr/dict/src/config"
	"github.com/apimgr/dict/src/database"
)

type databaseSecretCipher struct {
	key []byte
}

func newDatabaseSecretCipher(encodedKey string) (*databaseSecretCipher, error) {
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encodedKey))
	if err != nil || len(key) != 32 {
		return nil, errors.New("security.encryption_key must decode to 32 bytes")
	}
	return &databaseSecretCipher{key: key}, nil
}

func (c *databaseSecretCipher) Encrypt(ctx context.Context, value string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	block, err := aes.NewCipher(c.key)
	if err != nil {
		return "", err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := aead.Seal(nonce, nonce, []byte(value), nil)
	return "enc:v1:" + base64.StdEncoding.EncodeToString(sealed), nil
}

func (c *databaseSecretCipher) Decrypt(ctx context.Context, value string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if !strings.HasPrefix(value, "enc:v1:") {
		return "", errors.New("unsupported mirrored secret encoding")
	}
	sealed, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(value, "enc:v1:"))
	if err != nil {
		return "", errors.New("invalid mirrored secret encoding")
	}
	block, err := aes.NewCipher(c.key)
	if err != nil {
		return "", err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil || len(sealed) < aead.NonceSize()+aead.Overhead() {
		return "", errors.New("invalid mirrored secret ciphertext")
	}
	nonce := sealed[:aead.NonceSize()]
	plaintext, err := aead.Open(nil, nonce, sealed[aead.NonceSize():], nil)
	if err != nil {
		return "", errors.New("cannot decrypt mirrored secret")
	}
	return string(plaintext), nil
}

func databaseOptionsFromSettings(settings config.Values, databaseDirectory, projectName string, callbacks databaseCallbacks) (database.DatabaseOptions, error) {
	driverName := strings.ToLower(strings.TrimSpace(settings.String("db.driver", "sqlite")))
	if driverName == "sqlite2" || driverName == "sqlite3" {
		driverName = "sqlite"
	}
	options := database.DatabaseOptions{
		Driver:            driverName,
		URL:               settings.String("db.url", ""),
		Directory:         databaseDirectory,
		Host:              settings.String("db.host", ""),
		Port:              settings.Int("db.port", 0),
		Name:              settings.String("db.name", projectName),
		Username:          settings.String("db.user", projectName),
		Password:          settings.String("db.password", ""),
		Token:             settings.String("db.token", ""),
		SSLMode:           settings.String("db.tls.mode", ""),
		SSLCA:             settings.String("db.tls.ca", ""),
		SSLCert:           settings.String("db.tls.cert", ""),
		SSLKey:            settings.String("db.tls.key", ""),
		MaxOpen:           settings.Int("db.pool.max_open", 25),
		MaxIdle:           settings.Int("db.pool.max_idle", 5),
		MaxLifetime:       databaseDuration(settings, "db.pool.max_lifetime", "m", 5*time.Minute),
		MaxIdleTime:       databaseDuration(settings, "db.pool.max_idle_time", "m", time.Minute),
		OnMirrorDegraded:  callbacks.degraded,
		OnMirrorRecovered: callbacks.recovered,
		OnMirrorConflict:  callbacks.conflict,
	}
	if driverName == "sqlite" {
		return options, nil
	}
	cipher, err := newDatabaseSecretCipher(settings.String("security.encryption_key", ""))
	if err != nil {
		return database.DatabaseOptions{}, err
	}
	options.MirrorPath = filepath.Join(databaseDirectory, "db.cache.db")
	options.MirrorSyncInterval = 30 * time.Second
	options.MirrorMaxAge = time.Hour
	options.MirrorCipher = cipher
	return options, nil
}

func databaseDuration(settings config.Values, path, bareUnit string, fallback time.Duration) time.Duration {
	parsed, err := settings.Duration(path, bareUnit)
	if err != nil || parsed <= 0 {
		return fallback
	}
	return parsed
}

type databaseCallbacks struct {
	degraded  func(error)
	recovered func(database.MirrorRecoveryResult)
	conflict  func(database.MirrorConflict)
}

type databaseMirrorEvent struct {
	kind     string
	err      error
	recovery database.MirrorRecoveryResult
	conflict database.MirrorConflict
	at       time.Time
}

type databaseMirrorEvents struct {
	mu    sync.Mutex
	queue []databaseMirrorEvent
	wake  chan struct{}
}

func newDatabaseMirrorEvents() *databaseMirrorEvents {
	return &databaseMirrorEvents{wake: make(chan struct{}, 1)}
}

func (events *databaseMirrorEvents) enqueue(event databaseMirrorEvent) {
	events.mu.Lock()
	events.queue = append(events.queue, event)
	events.mu.Unlock()
	select {
	case events.wake <- struct{}{}:
	default:
	}
}

func (events *databaseMirrorEvents) takeAll() []databaseMirrorEvent {
	events.mu.Lock()
	queued := events.queue
	events.queue = nil
	events.mu.Unlock()
	return queued
}

func (events *databaseMirrorEvents) callbacks() databaseCallbacks {
	return databaseCallbacks{
		degraded: func(err error) {
			events.enqueue(databaseMirrorEvent{kind: "degraded", err: err, at: time.Now().UTC()})
		},
		recovered: func(recovery database.MirrorRecoveryResult) {
			events.enqueue(databaseMirrorEvent{kind: "recovered", recovery: recovery, at: time.Now().UTC()})
		},
		conflict: func(conflict database.MirrorConflict) {
			events.enqueue(databaseMirrorEvent{kind: "conflict", conflict: conflict, at: time.Now().UTC()})
		},
	}
}

func (events *databaseMirrorEvents) recordAudit(store *database.Store, logger *auditlog.Logger, event databaseMirrorEvent, degradedSince time.Time) time.Time {
	switch event.kind {
	case "degraded":
		degradedSince = event.at
		recordAuditEvent(store, logger, auditlog.Event{
			Name: "db.degraded", Category: "database", Severity: "error", Actor: auditlog.Actor{Type: "system"},
			Result: "failure", Details: map[string]any{"since": event.at.Format(time.RFC3339), "error": mirrorErrorText(event.err)},
		})
	case "conflict":
		recordAuditEvent(store, logger, auditlog.Event{
			Name: "db.sync_conflict", Category: "database", Severity: "warning", Actor: auditlog.Actor{Type: "system"},
			Result: "failure", Details: map[string]any{
				"table": event.conflict.Table, "row_key": event.conflict.RowKey,
				"local_updated_at": event.conflict.LocalUpdatedAt, "remote_updated_at": event.conflict.RemoteUpdatedAt,
			},
		})
	case "recovered":
		if degradedSince.IsZero() {
			degradedSince = event.at
		}
		duration := event.at.Sub(degradedSince)
		if duration < 0 {
			duration = 0
		}
		replayed := event.recovery.Applied + event.recovery.AlreadyApplied
		recordAuditEvent(store, logger, auditlog.Event{
			Name: "db.recovered", Category: "database", Severity: "info", Actor: auditlog.Actor{Type: "system"},
			Result: "success", Details: map[string]any{
				"duration_seconds": int64(duration.Seconds()), "replayed": replayed,
				"applied": event.recovery.Applied, "already_applied": event.recovery.AlreadyApplied,
				"conflicts": event.recovery.Conflicts,
			},
		})
		degradedSince = time.Time{}
	}
	return degradedSince
}

func mirrorErrorText(err error) string {
	if err == nil {
		return "database connection failed"
	}
	return sanitizeAuditError(fmt.Sprintf("%v", err))
}
