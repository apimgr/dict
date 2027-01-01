package app

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	auditlog "github.com/apimgr/dict/src/audit"
	"github.com/apimgr/dict/src/common/i18n"
	"github.com/apimgr/dict/src/config"
	"github.com/apimgr/dict/src/database"
)

func runTokenMaintenance(parts []string, store *database.Store, settings config.Values, output io.Writer, auditLoggers ...*auditlog.Logger) error {
	var auditLogger *auditlog.Logger
	if len(auditLoggers) > 0 {
		auditLogger = auditLoggers[0]
	}
	if store == nil || len(parts) < 2 || parts[0] != "token" {
		return usageError{message: "usage: --maintenance token {list|revoke <prefix> [--yes]}"}
	}
	if parts[1] == "revoke" {
		return runTokenRevokeMaintenance(parts, store, output, auditLogger)
	}
	if len(parts) != 2 || parts[1] != "list" {
		return usageError{message: "usage: --maintenance token {list|revoke <prefix> [--yes]}"}
	}
	items, err := store.ListOwnerTokenSummaries(context.Background())
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintln(output, "PREFIX\tKIND\tOWNER\tNAME\tCREATED\tLAST USED\tEXPIRES\tSTATUS"); err != nil {
		return err
	}
	operatorToken := settings.String("server.operator_token", "")
	language := settings.String("i18n.default_language", "en")
	if len(operatorToken) >= 4 {
		if _, err := fmt.Fprintf(output, "adm_...%s\tprimary\tsystem\tOperator token\tunknown\tnever\tnever\tactive\n", operatorToken[len(operatorToken)-4:]); err != nil {
			return err
		}
	}
	for _, item := range items {
		lastUsed := "never"
		if item.Token.LastUsedAt.Valid {
			lastUsed = i18n.FormatTimeInZone(time.Unix(item.Token.LastUsedAt.Int64, 0), language, cliTimeLocation())
		}
		expires := "never"
		if item.Token.ExpiresAt.Valid {
			expires = i18n.FormatTimeInZone(time.Unix(item.Token.ExpiresAt.Int64, 0), language, cliTimeLocation())
		}
		createdAt := i18n.FormatTimeInZone(time.Unix(item.Token.CreatedAt, 0), language, cliTimeLocation())
		if _, err := fmt.Fprintf(output, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", item.Token.Prefix, item.Token.Kind, item.OwnerID, item.Token.Name, createdAt, lastUsed, expires, item.Token.Status); err != nil {
			return err
		}
	}
	return nil
}

func runTokenRevokeMaintenance(parts []string, store *database.Store, output io.Writer, auditLogger *auditlog.Logger) error {
	if len(parts) < 3 || len(parts) > 4 || parts[1] != "revoke" || len(parts) == 4 && parts[3] != "--yes" {
		return usageError{message: "usage: --maintenance token revoke <prefix> [--yes]"}
	}
	item, err := store.ResolveOwnerTokenPrefix(context.Background(), parts[2])
	if err != nil {
		return errors.New("owner token prefix was not found or is ambiguous")
	}
	confirmation := item.Token.Prefix
	if item.Token.Kind == "primary" {
		confirmation = item.OwnerID
	}
	if len(parts) != 4 {
		if _, err := fmt.Fprintf(output, "This will revoke %s token %s. Type %q to confirm: ", item.Token.Kind, item.Token.Prefix, confirmation); err != nil {
			return err
		}
		answer, err := bufio.NewReader(os.Stdin).ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		if strings.TrimSpace(answer) != confirmation {
			return errors.New("token revocation was not confirmed")
		}
	}
	if item.Token.Kind == "primary" {
		count, err := store.RevokeOwner(context.Background(), item.OwnerID, "", "cli", "operator")
		if err != nil {
			return err
		}
		if err := appendTokenRevocationAudit(auditLogger, item.OwnerID, "", item.Token.Prefix, "owner", count); err != nil {
			return err
		}
		_, err = fmt.Fprintf(output, "Revoked primary token %s and deleted owner %s with %d tokens and 0 resources.\n", item.Token.Prefix, item.OwnerID, count)
		return err
	}
	if err := store.RevokeLinkedOwnerToken(context.Background(), item.OwnerID, item.Token.ID); err != nil {
		return err
	}
	if err := store.RecordTokenAudit(context.Background(), "token.revoked", item.OwnerID, item.Token.ID, item.Token.Prefix, "cli", "operator", "", nil); err != nil {
		return err
	}
	if err := appendTokenRevocationAudit(auditLogger, item.OwnerID, item.Token.ID, item.Token.Prefix, "linked", 1); err != nil {
		return err
	}
	_, err = fmt.Fprintf(output, "Revoked linked token %s.\n", item.Token.Prefix)
	return err
}

func appendTokenRevocationAudit(logger *auditlog.Logger, ownerID, tokenID, prefix, scope string, tokenCount int) error {
	if logger == nil {
		return nil
	}
	targetType, targetID := "owner", ownerID
	if tokenID != "" {
		targetType, targetID = "api_token", tokenID
	}
	_, err := logger.Append(auditlog.Event{
		Name: "token.revoked", Category: "token", Severity: "info",
		Actor: auditlog.Actor{Type: "operator"}, Source: "cli", Result: "success",
		Target: map[string]any{"type": targetType, "id": targetID},
		Details: map[string]any{
			"owner_id": ownerID, "token_prefix": prefix, "scope": scope,
			"tokens": tokenCount, "resources": 0, "source": "cli",
		},
	})
	if err != nil {
		return fmt.Errorf("token was revoked, but the audit file could not be updated: %w", err)
	}
	return nil
}

type ownerDataExport struct {
	Format    int                    `json:"format"`
	Owner     ownerDataExportOwner   `json:"owner"`
	Tokens    []ownerDataExportToken `json:"tokens"`
	Resources []any                  `json:"resources"`
}

type ownerDataExportOwner struct {
	ID         string `json:"id"`
	CreatedAt  string `json:"created_at"`
	LastSeenAt string `json:"last_seen_at"`
}

type ownerDataExportToken struct {
	Prefix     string  `json:"prefix"`
	Kind       string  `json:"kind"`
	Name       string  `json:"name"`
	CreatedAt  string  `json:"created_at"`
	LastUsedAt *string `json:"last_used_at"`
	ExpiresAt  *string `json:"expires_at"`
	Status     string  `json:"status"`
}

func runDataMaintenance(parts []string, store *database.Store, output io.Writer, auditLoggers ...*auditlog.Logger) error {
	if store == nil {
		return errors.New("maintenance command requires an available database")
	}
	if len(parts) < 2 || parts[0] != "data" {
		return usageError{message: "usage: --maintenance data export --owner <prefix> [--output FILE]"}
	}
	ownerPrefix := ""
	path := ""
	outputSet := false
	yes := false
	for index := 2; index < len(parts); index++ {
		switch parts[index] {
		case "--owner":
			if ownerPrefix != "" || index+1 >= len(parts) {
				return usageError{message: "usage: --maintenance data {export|delete} --owner <prefix> [--output FILE|--yes]"}
			}
			index++
			ownerPrefix = parts[index]
		case "--output":
			if outputSet || index+1 >= len(parts) {
				return usageError{message: "usage: --maintenance data export --owner <prefix> [--output FILE]"}
			}
			index++
			path = parts[index]
			outputSet = true
		case "--yes":
			if yes {
				return usageError{message: "--yes was specified more than once"}
			}
			yes = true
		default:
			return usageError{message: "usage: --maintenance data {export|delete} --owner <prefix> [--output FILE|--yes]"}
		}
	}
	if ownerPrefix == "" {
		return usageError{message: "usage: --maintenance data {export|delete} --owner <prefix>"}
	}
	owner, err := store.ResolveOwnerTokenPrefix(context.Background(), ownerPrefix)
	if err != nil {
		return errors.New("owner token prefix was not found or is ambiguous")
	}
	if owner.OwnerID == "system" {
		return errors.New("the system owner is not a data subject")
	}
	if parts[1] == "delete" {
		if outputSet {
			return usageError{message: "usage: --maintenance data delete --owner <prefix> [--yes]"}
		}
		if !yes {
			if _, err := fmt.Fprintf(output, "This will delete owner %s and all of its tokens. Type the owner id to confirm: ", owner.OwnerID); err != nil {
				return err
			}
			answer, err := bufio.NewReader(os.Stdin).ReadString('\n')
			if err != nil && !errors.Is(err, io.EOF) {
				return err
			}
			if strings.TrimSpace(answer) != owner.OwnerID {
				return errors.New("owner deletion was not confirmed")
			}
		}
		deletedTokens, deletedResources, err := store.DeleteOwnerData(context.Background(), owner.OwnerID)
		if err != nil {
			return err
		}
		var auditLogger *auditlog.Logger
		if len(auditLoggers) > 0 {
			auditLogger = auditLoggers[0]
		}
		recordAuditEvent(store, auditLogger, auditlog.Event{
			Name: "compliance.data_deletion_completed", Category: "compliance", Severity: "info",
			Actor: auditlog.Actor{Type: "operator"}, Source: "cli", Result: "success",
			Target:  map[string]any{"type": "owner", "id": owner.OwnerID},
			Details: map[string]any{"deleted_tokens": deletedTokens, "deleted_resources": deletedResources, "anonymized_resources": 0},
		})
		tokenLabel := "tokens"
		if deletedTokens == 1 {
			tokenLabel = "token"
		}
		_, err = fmt.Fprintf(output, "Deleted owner %s: %d %s, %d resources; anonymized 0 resources.\n", owner.OwnerID, deletedTokens, tokenLabel, deletedResources)
		return err
	}
	if parts[1] != "export" || yes {
		return usageError{message: "usage: --maintenance data {export|delete} --owner <prefix> [--output FILE|--yes]"}
	}
	if outputSet && strings.TrimSpace(path) == "" {
		return usageError{message: "usage: --maintenance data export --owner <prefix> [--output FILE]"}
	}
	tokens, err := store.ListOwnerTokens(context.Background(), owner.OwnerID)
	if err != nil {
		return err
	}
	data := ownerDataExport{
		Format: 1,
		Owner: ownerDataExportOwner{
			ID: owner.OwnerID, CreatedAt: time.Unix(owner.OwnerCreated, 0).UTC().Format(time.RFC3339),
			LastSeenAt: time.Unix(owner.OwnerLastSeen, 0).UTC().Format(time.RFC3339),
		},
		Tokens: make([]ownerDataExportToken, 0, len(tokens)), Resources: []any{},
	}
	for _, token := range tokens {
		item := ownerDataExportToken{
			Prefix: token.Prefix, Kind: token.Kind, Name: token.Name,
			CreatedAt: time.Unix(token.CreatedAt, 0).UTC().Format(time.RFC3339), Status: token.Status,
		}
		if token.LastUsedAt.Valid {
			lastUsed := time.Unix(token.LastUsedAt.Int64, 0).UTC().Format(time.RFC3339)
			item.LastUsedAt = &lastUsed
		}
		if token.ExpiresAt.Valid {
			expires := time.Unix(token.ExpiresAt.Int64, 0).UTC().Format(time.RFC3339)
			item.ExpiresAt = &expires
		}
		data.Tokens = append(data.Tokens, item)
	}
	encoded, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		return fmt.Errorf("encode owner data export: %w", err)
	}
	encoded = append(encoded, '\n')
	if path == "-" {
		_, err := output.Write(encoded)
		return err
	}
	if path == "" {
		path = fmt.Sprintf("%s-export-%s-%s.json", projectNameFromExecutable(os.Args[0]), owner.OwnerID, time.Now().UTC().Format("20060102"))
	}
	path = filepath.Clean(path)
	if strings.TrimSpace(path) == "" {
		return errors.New("export output path is empty")
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create owner data export: %w", err)
	}
	writeErr := func() error {
		if _, err := io.Copy(file, bytes.NewReader(encoded)); err != nil {
			return err
		}
		return file.Sync()
	}()
	closeErr := file.Close()
	if writeErr != nil {
		_ = os.Remove(path)
		return fmt.Errorf("write owner data export: %w", writeErr)
	}
	if closeErr != nil {
		_ = os.Remove(path)
		return fmt.Errorf("close owner data export: %w", closeErr)
	}
	return nil
}
