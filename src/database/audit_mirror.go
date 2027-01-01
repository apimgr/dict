package database

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
)

// RecordAuditMirror stores an audit-file entry as a queryable, rebuildable row.
func (s *Store) RecordAuditMirror(ctx context.Context, auditID, category, event, severity, actorIP, targetType, targetID string, rawDetails json.RawMessage, succeeded bool) error {
	if strings.TrimSpace(auditID) == "" || strings.TrimSpace(category) == "" || strings.TrimSpace(event) == "" {
		return errors.New("audit mirror identity is required")
	}
	details := make(map[string]any)
	if len(rawDetails) > 0 {
		if err := json.Unmarshal(rawDetails, &details); err != nil {
			return errors.New("audit mirror details must be a JSON object")
		}
	}
	details["audit_id"] = auditID
	encoded, err := json.Marshal(details)
	if err != nil {
		return errors.New("cannot encode audit mirror details")
	}
	var success int
	if succeeded {
		success = 1
	}
	return s.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO audit_log(level, category, action, actor_ip, target_type, target_id, details, success) VALUES(?, ?, ?, ?, ?, ?, ?, ?)`, severity, category, event, nullableString(actorIP), nullableString(targetType), nullableString(targetID), string(encoded), success)
		return err
	})
}
