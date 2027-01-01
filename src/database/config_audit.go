package database

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"sort"
	"strings"
)

// RecordConfigUpdated stores the actor and changed setting names, never values.
func (s *Store) RecordConfigUpdated(ctx context.Context, actor string, keys []string) error {
	actor = strings.TrimSpace(actor)
	if actor == "" || len(keys) == 0 {
		return errors.New("configuration audit actor and keys are required")
	}
	changed := append([]string(nil), keys...)
	for _, key := range changed {
		if strings.TrimSpace(key) == "" {
			return errors.New("configuration audit key is empty")
		}
	}
	sort.Strings(changed)
	details, err := json.Marshal(map[string]any{"actor": actor, "keys": changed})
	if err != nil {
		return errors.New("cannot encode configuration audit details")
	}
	return s.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO audit_log(category, action, target_type, target_id, details, success) VALUES('configuration', 'config.updated', 'configuration', 'server', ?, 1)`, string(details))
		return err
	})
}
