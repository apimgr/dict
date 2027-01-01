package database

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
)

// RecordTokenAudit stores token metadata only; credential values must never be supplied.
func (s *Store) RecordTokenAudit(ctx context.Context, action, ownerID, tokenID, prefix, source, actor, actorIP string, attributes map[string]int) error {
	if action == "" || ownerID == "" {
		return errors.New("token audit action and owner ID are required")
	}
	details := map[string]any{"owner_id": ownerID, "token_prefix": prefix}
	if source != "" {
		details["source"] = source
	}
	if actor != "" {
		details["actor"] = actor
	}
	for key, value := range attributes {
		details[key] = value
	}
	return s.Write(ctx, func(tx *sql.Tx) error {
		return insertTokenAudit(tx, action, ownerID, tokenID, actorIP, details)
	})
}

func insertTokenAudit(tx *sql.Tx, action, ownerID, tokenID, actorIP string, details map[string]any) error {
	encoded, err := json.Marshal(details)
	if err != nil {
		return err
	}
	targetType, targetID := "owner", ownerID
	if tokenID != "" {
		targetType, targetID = "api_token", tokenID
	}
	_, err = tx.Exec(`INSERT INTO audit_log(category, action, actor_ip, target_type, target_id, details, success) VALUES('token', ?, ?, ?, ?, ?, 1)`, action, actorIP, targetType, targetID, string(encoded))
	return err
}
