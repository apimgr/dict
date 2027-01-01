package app

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/apimgr/dict/src/audit"
	"github.com/apimgr/dict/src/common/i18n"
	"github.com/apimgr/dict/src/common/securitypgp"
	"github.com/apimgr/dict/src/config"
	"github.com/apimgr/dict/src/database"
)

const (
	pgpPrivateExportStateFile = "pgp.private_export.state"
	pgpPrivateExportMaxBytes  = 1 << 20
)

type pgpMaintenanceAuthorization struct {
	IsRoot          bool
	TokenAuthorized bool
}

type pgpPrivateExportRecord struct {
	Username string    `json:"username"`
	Exported time.Time `json:"exported_at"`
}

func runPGPSensitiveMaintenance(parts []string, store *database.Store, manager *config.Manager, settings config.Values, output io.Writer, auditLogger *audit.Logger, authorization pgpMaintenanceAuthorization, input io.Reader) error {
	if len(parts) < 2 || parts[0] != "pgp" {
		return usageError{message: i18n.Text(settings.String("i18n.default_language", "en"), "maintenance.pgp.usage")}
	}
	language := settings.String("i18n.default_language", "en")
	if store == nil || manager == nil {
		return errors.New("PGP maintenance requires the configured database and configuration directory")
	}
	reader := bufio.NewReader(input)
	if len(parts) == 3 && parts[1] == "export" && parts[2] == "public" {
		return exportSecurityPGPPublicKey(context.Background(), manager.Directory(), "", output, language)
	}
	if len(parts) == 4 && parts[1] == "export" && parts[2] == "public" {
		return exportSecurityPGPPublicKey(context.Background(), manager.Directory(), parts[3], output, language)
	}
	if len(parts) == 4 && parts[1] == "export" && parts[2] == "private" {
		return exportSecurityPGPPrivateKey(context.Background(), parts[3], store, manager.Directory(), settings, output, reader, auditLogger, authorization)
	}
	if len(parts) == 3 && parts[1] == "import" {
		return importSecurityPGPPrivateKey(context.Background(), parts[2], store, manager.Directory(), settings, output, reader, auditLogger, authorization)
	}
	if len(parts) == 2 && parts[1] == "delete" {
		return deleteSecurityPGPKey(context.Background(), store, manager.Directory(), settings, output, reader, auditLogger, authorization)
	}
	return usageError{message: i18n.Text(language, "maintenance.pgp.usage")}
}

func exportSecurityPGPPublicKey(ctx context.Context, configDirectory, target string, output io.Writer, language string) error {
	securityDirectory := filepath.Join(configDirectory, "security")
	release, err := acquirePGPSecurityLock(ctx, securityDirectory)
	if err != nil {
		return err
	}
	defer func() { _ = release() }()
	key, err := readBoundedPrivatePGPFile(filepath.Join(securityDirectory, "pgp.pub.asc"), 1<<20)
	if err != nil {
		return errors.New(i18n.Text(language, "maintenance.pgp.public_missing"))
	}
	if target == "" {
		_, err = output.Write(key)
		return err
	}
	path, err := preparePGPExportTarget(target)
	if err != nil {
		return err
	}
	if err := createPGPExportFile(path, key, 0644); err != nil {
		return err
	}
	message := formatPGPMessage(language, "maintenance.pgp.public_exported", "{path}", target)
	_, err = fmt.Fprintln(output, message)
	return err
}

func exportSecurityPGPPrivateKey(ctx context.Context, target string, store *database.Store, configDirectory string, settings config.Values, output io.Writer, input *bufio.Reader, auditLogger *audit.Logger, authorization pgpMaintenanceAuthorization) error {
	language := settings.String("i18n.default_language", "en")
	if auditLogger == nil {
		return errors.New(i18n.Text(language, "maintenance.pgp.audit_required"))
	}
	username, err := currentPGPOperatorUsername()
	if err != nil {
		return err
	}
	reason, err := readPGPReason(input, output, language)
	if err != nil {
		return err
	}
	if err := confirmSensitivePGPOperation(input, output, language, "EXPORT PGP PRIVATE KEY", settings, authorization); err != nil {
		return err
	}
	securityDirectory := filepath.Join(configDirectory, "security")
	release, err := acquirePGPSecurityLock(ctx, securityDirectory)
	if err != nil {
		return err
	}
	defer func() { _ = release() }()
	status, err := store.PGPKeyStatus(ctx)
	if err != nil || !status.Exists || status.Revoked {
		return errors.New(i18n.Text(language, "maintenance.pgp.private_missing"))
	}
	exportPath, err := preparePGPExportTarget(target)
	if err != nil {
		return err
	}
	if err := enforcePGPPrivateExportLimit(securityDirectory, username, time.Now().UTC()); err != nil {
		return errors.New(i18n.Text(language, "maintenance.pgp.export_rate_limited"))
	}
	installationSecret, err := readInstallationSecretForPGP(ctx, store)
	if err != nil {
		return err
	}
	encrypted, err := readBoundedPrivatePGPFile(filepath.Join(securityDirectory, "pgp.priv.asc.enc"), 1<<20)
	if err != nil {
		return err
	}
	privateKey, err := decryptPGPPrivateKey(installationSecret, encrypted)
	if err != nil {
		return err
	}
	if _, err := parsePrivateSecurityPGPKey(privateKey); err != nil {
		return fmt.Errorf("validate decrypted security PGP key: %w", err)
	}
	if err := appendPGPPrivateExportRecord(securityDirectory, pgpPrivateExportRecord{Username: username, Exported: time.Now().UTC().Truncate(time.Second)}); err != nil {
		return err
	}
	if err := createPGPExportFile(exportPath, privateKey, 0600); err != nil {
		return err
	}
	_, err = auditLogger.Append(audit.Event{
		Name: "security.private_key_exported", Category: "security", Severity: "notice",
		Actor: audit.Actor{Type: "operator", ID: username}, Source: "maintenance", Result: "success",
		Target: map[string]any{"type": "pgp_key", "id": status.Fingerprint}, Reason: reason,
	})
	if err != nil {
		removeErr := os.Remove(exportPath)
		return errors.Join(fmt.Errorf("append private PGP export audit event: %w", err), removeErr)
	}
	message := formatPGPMessage(language, "maintenance.pgp.private_exported", "{path}", target)
	_, err = fmt.Fprintln(output, message)
	return err
}

func importSecurityPGPPrivateKey(ctx context.Context, source string, store *database.Store, configDirectory string, settings config.Values, output io.Writer, input *bufio.Reader, auditLogger *audit.Logger, authorization pgpMaintenanceAuthorization) error {
	language := settings.String("i18n.default_language", "en")
	if err := confirmSensitivePGPOperation(input, output, language, "IMPORT PGP KEY", settings, authorization); err != nil {
		return err
	}
	securityDirectory := filepath.Join(configDirectory, "security")
	if err := preparePGPSecurityDirectory(configDirectory, securityDirectory); err != nil {
		return err
	}
	release, err := acquirePGPSecurityLock(ctx, securityDirectory)
	if err != nil {
		return err
	}
	defer func() { _ = release() }()
	status, err := store.PGPKeyStatus(ctx)
	if err != nil {
		return err
	}
	if status.Exists && !status.Revoked {
		return errors.New(i18n.Text(language, "maintenance.pgp.import_requires_empty"))
	}
	path, err := filepath.Abs(source)
	if err != nil {
		return err
	}
	importedBytes, err := readBoundedPrivatePGPFile(path, 1<<20)
	if err != nil {
		return fmt.Errorf("read imported security PGP private key: %w", err)
	}
	entity, err := parsePrivateSecurityPGPKey(importedBytes)
	if err != nil {
		return fmt.Errorf("parse imported security PGP private key: %w", err)
	}
	appName := strings.TrimSpace(settings.String("branding.title", ""))
	if appName == "" {
		appName = projectNameFromExecutable(os.Args[0])
	}
	contact := strings.TrimSpace(settings.String("contact.security.email", ""))
	expectedIdentity := appName + " Security <" + contact + ">"
	if contact == "" || !securityPGPIdentityMatches(entity, expectedIdentity) {
		message := formatPGPMessage(language, "maintenance.pgp.import_mismatch", "{identity}", expectedIdentity)
		if _, err := fmt.Fprintln(output, message); err != nil {
			return err
		}
		if err := requirePGPText(input, output, language, "IMPORT ANYWAY"); err != nil {
			return err
		}
	}
	installationSecret, err := readInstallationSecretForPGP(ctx, store)
	if err != nil {
		return err
	}
	publicBytes, err := marshalSecurityPGPPublicKey(entity)
	if err != nil {
		return err
	}
	encryptedBytes, err := encryptPGPPrivateKey(installationSecret, importedBytes)
	if err != nil {
		return err
	}
	publicPath := filepath.Join(securityDirectory, "pgp.pub.asc")
	privatePath := filepath.Join(securityDirectory, "pgp.priv.asc.enc")
	stagedPublic := publicPath + ".new"
	stagedPrivate := privatePath + ".new"
	if err := ensurePGPFileAbsent(stagedPublic); err != nil {
		return err
	}
	if err := ensurePGPFileAbsent(stagedPrivate); err != nil {
		return err
	}
	if err := createPGPPrivateFile(stagedPrivate, encryptedBytes); err != nil {
		return fmt.Errorf("stage imported security PGP private key: %w", err)
	}
	if err := createPGPPrivateFile(stagedPublic, publicBytes); err != nil {
		_ = os.Remove(stagedPrivate)
		return fmt.Errorf("stage imported security PGP public key: %w", err)
	}
	createdAt := entity.PrimaryKey.CreationTime.UTC()
	expiresAt := securityPGPExpiry(entity)
	metadata := database.PGPKeyMetadata{Fingerprint: fmt.Sprintf("%X", entity.PrimaryKey.Fingerprint), CreatedAt: createdAt, ExpiresAt: expiresAt, KeyserversPublished: "[]"}
	if err := store.SetPGPKeyMetadata(ctx, metadata); err != nil {
		return errors.Join(fmt.Errorf("store imported security PGP metadata: %w", err), removePGPRotationStages(stagedPublic, stagedPrivate))
	}
	if err := finishSecurityPGPRotation(securityDirectory, metadata.Fingerprint, installationSecret); err != nil {
		return fmt.Errorf("import committed; startup will finish key promotion: %w", err)
	}
	if auditLogger != nil {
		if _, err := auditLogger.Append(audit.Event{
			Name: "security.pgp_key_imported", Category: "security", Severity: "notice",
			Actor: audit.Actor{Type: "operator", ID: pgpOperatorID(authorization)}, Source: "maintenance", Result: "success",
			Target: map[string]any{"type": "pgp_key", "id": metadata.Fingerprint},
		}); err != nil {
			return fmt.Errorf("append security PGP import audit event: %w", err)
		}
	}
	message := formatPGPMessage(language, "maintenance.pgp.imported", "{fingerprint}", metadata.Fingerprint)
	_, err = fmt.Fprintln(output, message)
	return err
}

func deleteSecurityPGPKey(ctx context.Context, store *database.Store, configDirectory string, settings config.Values, output io.Writer, input *bufio.Reader, auditLogger *audit.Logger, authorization pgpMaintenanceAuthorization) error {
	language := settings.String("i18n.default_language", "en")
	if err := confirmSensitivePGPOperation(input, output, language, "DELETE PGP KEY", settings, authorization); err != nil {
		return err
	}
	securityDirectory := filepath.Join(configDirectory, "security")
	release, err := acquirePGPSecurityLock(ctx, securityDirectory)
	if err != nil {
		return err
	}
	defer func() { _ = release() }()
	status, err := store.PGPKeyStatus(ctx)
	if err != nil {
		return err
	}
	if !status.Exists || status.Revoked {
		return errors.New(i18n.Text(language, "maintenance.pgp.private_missing"))
	}
	if _, err := fmt.Fprintln(output, i18n.Text(language, "maintenance.pgp.delete_warning")); err != nil {
		return err
	}
	if err := requirePGPText(input, output, language, "DELETE PGP KEY"); err != nil {
		return err
	}
	paths := []string{
		filepath.Join(securityDirectory, "pgp.pub.asc"), filepath.Join(securityDirectory, "pgp.priv.asc.enc"),
		filepath.Join(securityDirectory, "pgp.priv.old.asc.enc"), filepath.Join(securityDirectory, "pgp.pub.asc.new"),
		filepath.Join(securityDirectory, "pgp.priv.asc.enc.new"),
	}
	staged, err := stagePGPKeyDeletion(paths)
	if err != nil {
		return err
	}
	if err := store.RevokePGPKey(ctx); err != nil {
		return errors.Join(fmt.Errorf("mark security PGP key revoked: %w", err), restorePGPKeyDeletion(staged))
	}
	if err := removeStagedPGPKeyDeletion(staged); err != nil {
		return err
	}
	if auditLogger != nil {
		if _, err := auditLogger.Append(audit.Event{
			Name: "security.pgp_key_deleted", Category: "security", Severity: "notice",
			Actor: audit.Actor{Type: "operator", ID: pgpOperatorID(authorization)}, Source: "maintenance", Result: "success",
			Target: map[string]any{"type": "pgp_key", "id": status.Fingerprint},
		}); err != nil {
			return fmt.Errorf("append security PGP deletion audit event: %w", err)
		}
	}
	_, err = fmt.Fprintln(output, i18n.Text(language, "maintenance.pgp.deleted"))
	return err
}

func confirmSensitivePGPOperation(input *bufio.Reader, output io.Writer, language, phrase string, settings config.Values, authorization pgpMaintenanceAuthorization) error {
	if err := requirePGPText(input, output, language, phrase); err != nil {
		return err
	}
	if !authorization.IsRoot && authorization.TokenAuthorized {
		prompt := i18n.Text(language, "maintenance.pgp.token_prompt")
		if _, err := io.WriteString(output, prompt); err != nil {
			return err
		}
		value, err := input.ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		if !maintenanceTokenMatches(strings.TrimSpace(value), settings.String("server.operator_token", "")) {
			return errors.New(i18n.Text(language, "maintenance.pgp.invalid_confirmation"))
		}
	}
	return nil
}

func requirePGPText(input *bufio.Reader, output io.Writer, language, phrase string) error {
	prompt := formatPGPMessage(language, "maintenance.pgp.confirm_prompt", "{phrase}", phrase)
	if _, err := io.WriteString(output, prompt); err != nil {
		return err
	}
	value, err := input.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	if strings.TrimSpace(value) != phrase {
		return errors.New(i18n.Text(language, "maintenance.pgp.invalid_confirmation"))
	}
	return nil
}

func readPGPReason(input *bufio.Reader, output io.Writer, language string) (string, error) {
	if _, err := io.WriteString(output, i18n.Text(language, "maintenance.pgp.reason_prompt")); err != nil {
		return "", err
	}
	reason, err := input.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	reason = strings.TrimSpace(reason)
	if reason == "" || len(reason) > 1024 {
		return "", errors.New(i18n.Text(language, "maintenance.pgp.reason_required"))
	}
	return reason, nil
}

func currentPGPOperatorUsername() (string, error) {
	current, err := user.Current()
	if err != nil || strings.TrimSpace(current.Username) == "" {
		return "", errors.New("cannot identify the operating-system user for the PGP audit event")
	}
	return current.Username, nil
}

func pgpOperatorID(authorization pgpMaintenanceAuthorization) string {
	current, err := user.Current()
	if err == nil && strings.TrimSpace(current.Username) != "" {
		return current.Username
	}
	if authorization.IsRoot {
		return "root"
	}
	return "operator"
}

func securityPGPIdentityMatches(entity *openpgp.Entity, expected string) bool {
	if entity == nil {
		return false
	}
	for _, identity := range entity.Identities {
		if identity != nil && identity.UserId != nil && strings.TrimSpace(identity.UserId.Id) == expected {
			return true
		}
	}
	return false
}

func securityPGPExpiry(entity *openpgp.Entity) *time.Time {
	if entity == nil || entity.PrimaryKey == nil {
		return nil
	}
	signature, _ := entity.PrimarySelfSignature()
	if signature == nil || signature.KeyLifetimeSecs == nil || *signature.KeyLifetimeSecs == 0 {
		return nil
	}
	expires := entity.PrimaryKey.CreationTime.UTC().Add(time.Duration(*signature.KeyLifetimeSecs) * time.Second)
	return &expires
}

func acquirePGPSecurityLock(ctx context.Context, securityDirectory string) (func() error, error) {
	path, err := filepath.Abs(filepath.Join(securityDirectory, "pgp.lock"))
	if err != nil {
		return nil, err
	}
	return securitypgp.Acquire(ctx, path)
}

func preparePGPExportTarget(target string) (string, error) {
	if strings.TrimSpace(target) == "" {
		return "", errors.New("PGP export path is required")
	}
	path, err := filepath.Abs(target)
	if err != nil {
		return "", err
	}
	parentInfo, err := os.Lstat(filepath.Dir(path))
	if err != nil {
		return "", fmt.Errorf("inspect PGP export directory: %w", err)
	}
	if !parentInfo.IsDir() || parentInfo.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("PGP export directory must be a real directory")
	}
	resolvedParent, err := filepath.EvalSymlinks(filepath.Dir(path))
	if err != nil {
		return "", fmt.Errorf("resolve PGP export directory: %w", err)
	}
	if filepath.Clean(resolvedParent) != filepath.Clean(filepath.Dir(path)) {
		return "", errors.New("PGP export directory must not resolve through a symlink")
	}
	if _, err := os.Lstat(path); err == nil {
		return "", errors.New("PGP export path already exists")
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("inspect PGP export path: %w", err)
	}
	return path, nil
}

func createPGPExportFile(path string, data []byte, mode os.FileMode) error {
	return createPGPFileWithMode(path, data, mode)
}

func createPGPFileWithMode(path string, data []byte, mode os.FileMode) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if err := file.Chmod(mode); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return err
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return err
	}
	return file.Close()
}

func enforcePGPPrivateExportLimit(directory, username string, now time.Time) error {
	path := filepath.Join(directory, pgpPrivateExportStateFile)
	info, err := os.Lstat(path)
	if err == nil {
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() > pgpPrivateExportMaxBytes {
			return errors.New("PGP private export state is not a bounded regular file")
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, line := range strings.Split(string(data), "\n") {
			if strings.TrimSpace(line) == "" {
				continue
			}
			var record pgpPrivateExportRecord
			if err := json.Unmarshal([]byte(line), &record); err != nil {
				return errors.New("PGP private export state contains an invalid record")
			}
			if record.Username == username && !record.Exported.IsZero() && now.Sub(record.Exported) < time.Hour {
				return errors.New("PGP private key was exported less than one hour ago")
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func appendPGPPrivateExportRecord(directory string, record pgpPrivateExportRecord) error {
	path := filepath.Join(directory, pgpPrivateExportStateFile)
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() > pgpPrivateExportMaxBytes {
			return errors.New("PGP private export state is not a bounded regular file")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	encoded, err := json.Marshal(record)
	if err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0600)
	if err != nil {
		return err
	}
	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		return err
	}
	if _, err := file.Write(append(encoded, '\n')); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	return file.Close()
}

func stagePGPKeyDeletion(paths []string) (map[string]string, error) {
	staged := make(map[string]string, len(paths))
	for _, path := range paths {
		if _, err := os.Lstat(path + ".delete"); err == nil {
			return nil, errors.New("a staged PGP deletion already exists")
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	for _, path := range paths {
		info, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, errors.Join(err, restorePGPKeyDeletion(staged))
		}
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return nil, errors.Join(errors.New("security PGP key path is not a regular file"), restorePGPKeyDeletion(staged))
		}
		stagedPath := path + ".delete"
		if err := os.Rename(path, stagedPath); err != nil {
			return nil, errors.Join(err, restorePGPKeyDeletion(staged))
		}
		staged[path] = stagedPath
	}
	return staged, nil
}

func restorePGPKeyDeletion(staged map[string]string) error {
	var result error
	for original, path := range staged {
		if err := os.Rename(path, original); err != nil {
			result = errors.Join(result, err)
		}
	}
	return result
}

func removeStagedPGPKeyDeletion(staged map[string]string) error {
	var result error
	for _, path := range staged {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			result = errors.Join(result, err)
		}
	}
	return result
}

func recoverSecurityPGPDeletion(ctx context.Context, configDirectory string, store *database.Store) error {
	securityDirectory := filepath.Join(configDirectory, "security")
	paths := []string{
		filepath.Join(securityDirectory, "pgp.pub.asc"), filepath.Join(securityDirectory, "pgp.priv.asc.enc"),
		filepath.Join(securityDirectory, "pgp.priv.old.asc.enc"), filepath.Join(securityDirectory, "pgp.pub.asc.new"),
		filepath.Join(securityDirectory, "pgp.priv.asc.enc.new"),
	}
	staged := make(map[string]string)
	for _, original := range paths {
		path := original + ".delete"
		if info, err := os.Lstat(path); err == nil {
			if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
				return errors.New("staged PGP deletion is not a regular file")
			}
			staged[original] = path
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if len(staged) == 0 {
		return nil
	}
	status, err := store.PGPKeyStatus(ctx)
	if err != nil {
		return err
	}
	if status.Revoked {
		return removeStagedPGPKeyDeletion(staged)
	}
	return restorePGPKeyDeletion(staged)
}
