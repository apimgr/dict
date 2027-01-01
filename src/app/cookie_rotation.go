package app

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"log"
	"time"

	auditlog "github.com/apimgr/dict/src/audit"
	"github.com/apimgr/dict/src/common/timestamp"
	"github.com/apimgr/dict/src/database"
	"github.com/apimgr/dict/src/server"
)

const cookieSigningKeyMaxAge = 90 * 24 * time.Hour

func configureOwnerTokenCookieSigningKeys(webApp *server.Server, store *database.Store, fallback string) error {
	if webApp == nil {
		return nil
	}
	current, err := decodeCookieSigningKey(fallback)
	if err != nil {
		return err
	}
	if store == nil {
		webApp.SetOwnerTokenCookieSigningKeys(current, nil, time.Time{})
		return nil
	}
	state, err := store.CookieSigningKeyState(context.Background())
	if err != nil {
		webApp.SetOwnerTokenCookieSigningKeys(current, nil, time.Time{})
		return err
	}
	current, err = decodeCookieSigningKey(state.Current)
	if err != nil {
		return err
	}
	var previous []byte
	var previousUntil time.Time
	if state.Previous != "" {
		previous, err = decodeCookieSigningKey(state.Previous)
		if err != nil {
			return errors.New("previous cookie signing key is invalid")
		}
		previousUntil, err = timestamp.Parse(state.PreviousUntil)
		if err != nil {
			return errors.New("previous cookie signing key expiration is invalid")
		}
		if !time.Now().UTC().Before(previousUntil) {
			previous = nil
			previousUntil = time.Time{}
		}
	}
	webApp.SetOwnerTokenCookieSigningKeys(current, previous, previousUntil)
	return nil
}

func decodeCookieSigningKey(value string) ([]byte, error) {
	key, err := base64.RawStdEncoding.DecodeString(value)
	if err != nil || len(key) != 32 {
		return nil, errors.New("cookie signing key is invalid")
	}
	return key, nil
}

func runCookieSigningKeyRotation(ctx context.Context, store *database.Store, webApp *server.Server, logger *auditlog.Logger, now time.Time) error {
	if store == nil || store.CurrentMirrorMode() == database.MirrorDegraded {
		return nil
	}
	if err := store.RetireExpiredCookieSigningKey(ctx, now); err != nil {
		if errors.Is(err, database.ErrDatabaseDegraded) {
			return nil
		}
		log.Printf("WARN: cookie signing key rotation could not retire an expired previous key: %v", err)
		return nil
	}
	state, err := store.CookieSigningKeyState(ctx)
	if err != nil {
		log.Printf("WARN: cookie signing key rotation could not read its key row: %v", err)
		return nil
	}
	if state.Previous != "" {
		return nil
	}
	due, parseErr := cookieSigningKeyAge(state.UpdatedAt, now)
	if parseErr != nil {
		log.Printf("WARN: app_secrets.cookie_signing_key.updated_at %q is unparseable; rotating because key age cannot be proven", state.UpdatedAt)
	} else if !due {
		return nil
	}
	previousKey, err := decodeCookieSigningKey(state.Current)
	if err != nil {
		log.Printf("WARN: cookie signing key rotation could not validate the current key row")
		return nil
	}
	nextBytes := make([]byte, 32)
	if _, err := rand.Read(nextBytes); err != nil {
		log.Printf("WARN: cookie signing key rotation could not generate a key: %v", err)
		return nil
	}
	next := base64.RawStdEncoding.EncodeToString(nextBytes)
	if err := store.RotateCookieSigningKey(ctx, next, now); err != nil {
		if errors.Is(err, database.ErrCookieKeyRotationPending) || errors.Is(err, database.ErrDatabaseDegraded) {
			return nil
		}
		log.Printf("WARN: cookie signing key rotation failed: %v", err)
		return nil
	}
	previousUntil := now.UTC().Truncate(time.Second).Add(7 * 24 * time.Hour)
	if webApp != nil {
		webApp.SetOwnerTokenCookieSigningKeys(nextBytes, previousKey, previousUntil)
	}
	recordAuditEvent(store, logger, auditlog.Event{
		Name: "security.cookie_signing_key_rotated", Category: "security", Severity: "info",
		Actor: auditlog.Actor{Type: "system"}, Source: "scheduler", Result: "success",
		Reason: "scheduled 90-day rotation", Target: map[string]any{"type": "secret", "id": "cookie_signing_key"},
		Details: map[string]any{"reason": "scheduled 90-day rotation", "recovered": false},
	})
	return nil
}

func cookieSigningKeyAge(updatedAt any, now time.Time) (bool, error) {
	parsed, err := timestamp.Parse(updatedAt)
	if err != nil {
		return true, err
	}
	return now.Sub(parsed) >= cookieSigningKeyMaxAge, nil
}
