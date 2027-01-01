package database

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"
)

type ConsentAuditValue struct {
	Essential   bool `json:"essential"`
	Preferences bool `json:"preferences"`
	Analytics   bool `json:"analytics"`
}

// ConsentOwnerID returns the owner for a valid token without updating last-used metadata.
func (s *Store) ConsentOwnerID(ctx context.Context, value string) (string, bool, error) {
	if !validOwnerToken(value) {
		return "", false, nil
	}
	hash := sha256.Sum256([]byte(value))
	hashText := hex.EncodeToString(hash[:])
	var storedHash, ownerID string
	var expiresAt, revokedAt sql.NullInt64
	err := s.Read(ctx, func(ctx context.Context, db *sql.DB) error {
		return db.QueryRowContext(ctx, `SELECT owner_id, token_hash, expires_at, revoked_at FROM api_tokens WHERE token_hash = ?`, hashText).
			Scan(&ownerID, &storedHash, &expiresAt, &revokedAt)
	})
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	if subtle.ConstantTimeCompare([]byte(storedHash), []byte(hashText)) != 1 || revokedAt.Valid || expiresAt.Valid && expiresAt.Int64 <= time.Now().Unix() {
		return "", false, nil
	}
	return ownerID, true, nil
}

// RecordConsentAudit stores consent choices and policy version without retaining a credential.
func (s *Store) RecordConsentAudit(ctx context.Context, value ConsentAuditValue, policyVersion, ownerID, actorIP string) error {
	actor := map[string]string{"type": "anonymous", "ip": actorIP}
	targetType, targetID := "visitor", ""
	if ownerID == "system" {
		actor["type"] = "operator"
	} else if ownerID != "" {
		actor["type"] = "owner"
		actor["id"] = ownerID
		targetType, targetID = "owner", ownerID
	}
	details := map[string]any{
		"consent_type":   "cookie",
		"new_value":      value,
		"policy_version": policyVersion,
		"actor":          actor,
	}
	encoded, err := json.Marshal(details)
	if err != nil {
		return err
	}
	return s.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO audit_log(category, action, actor_ip, target_type, target_id, details, success) VALUES('compliance', 'compliance.consent_updated', ?, ?, ?, ?, 1)`, actorIP, targetType, targetID, string(encoded))
		return err
	})
}
