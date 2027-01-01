package app

import (
	"bufio"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/user"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	auditlog "github.com/apimgr/dict/src/audit"
	"github.com/apimgr/dict/src/backup"
	"github.com/apimgr/dict/src/config"
	"github.com/apimgr/dict/src/database"
	"github.com/apimgr/dict/src/svcmgr"
	"golang.org/x/term"
)

func runRestoreMaintenance(parts []string, options database.DatabaseOptions, settings config.Values, manager *config.Manager, configDirectory, dataDirectory, databaseDirectory, cacheDirectory, backupDirectory, logDirectory string, root bool, operatorToken string, output io.Writer, logger *auditlog.Logger) (restoreErr error) {
	if len(parts) > 2 || len(parts) > 0 && parts[0] != "restore" {
		return errors.New("usage: --maintenance restore [backup-file]")
	}
	projectName := projectNameFromExecutable(os.Args[0])
	filename := ""
	if len(parts) == 2 {
		filename = parts[1]
	}
	if filename == "" {
		var err error
		filename, err = newestFullBackupAcrossDirectories([]string{backupDirectory, filepath.Join(dataDirectory, "backup")}, projectName)
		if err != nil {
			return err
		}
	} else if !filepath.IsAbs(filename) {
		if filepath.Base(filename) != filename || filename == "." || filename == ".." {
			return errors.New("relative restore file must be a name inside the backup directory")
		}
		filename = filepath.Join(backupDirectory, filename)
		if _, err := os.Lstat(filename); errors.Is(err, os.ErrNotExist) {
			fallback := filepath.Join(dataDirectory, "backup", parts[1])
			if _, fallbackErr := os.Lstat(fallback); fallbackErr == nil {
				filename = fallback
			}
		}
	}
	info, err := os.Lstat(filename)
	if err != nil {
		return fmt.Errorf("restore backup file: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("restore backup path is not a regular file")
	}
	empty, err := database.IsDatabaseEmptyForRestore(context.Background(), options)
	if err != nil {
		return fmt.Errorf("inspect database for restore authorization: %w", err)
	}
	if !empty && !root {
		current, userErr := user.Current()
		if userErr != nil || !strings.EqualFold(current.Username, projectName) {
			return errors.New("restore requires administrator authorization; run as root or the service user")
		}
		if operatorToken == "" && term.IsTerminal(int(os.Stdin.Fd())) {
			operatorToken, err = promptRestoreOperatorToken(output)
			if err != nil {
				return err
			}
		}
		if !maintenanceTokenMatches(operatorToken, settings.String("server.operator_token", "")) {
			return errors.New("restore requires a valid operator token")
		}
	}
	if logger == nil {
		logger, err = openRestoreAuditLogger(settings, logDirectory)
		if err != nil {
			return fmt.Errorf("open audit log for restore: %w", err)
		}
	}
	limits, err := restoreArchiveLimits(settings)
	if err != nil {
		return err
	}
	password := ""
	if strings.HasSuffix(filename, ".enc") {
		environmentName := strings.ToUpper(strings.ReplaceAll(projectName, "-", "_")) + "_BACKUP_PASSWORD"
		password = os.Getenv(environmentName)
		if password == "" {
			password, err = promptBackupPassword(output, environmentName)
			if err != nil {
				return err
			}
		}
	}
	stageDirectory, err := createBackupStageDirectory(cacheDirectory)
	if err != nil {
		return err
	}
	defer func() {
		if removeErr := os.RemoveAll(stageDirectory); removeErr != nil {
			log.Printf("ERROR: remove temporary restore stage: %v", removeErr)
		}
	}()
	restoreRoot := filepath.Join(stageDirectory, "restore")
	manifest, err := backup.ExtractRestoreSetWithLimits(context.Background(), filename, password, restoreRoot, limits)
	if err != nil {
		return err
	}
	archiveSourceDriver := normalizedBackupDriver(manifest.SourceDriver)
	archivedDatabasePath := filepath.Join(restoreRoot, "server.db")
	if archiveSourceDriver == "" {
		if _, statErr := os.Lstat(archivedDatabasePath); statErr == nil {
			archiveSourceDriver = "sqlite"
		}
	}
	if archiveSourceDriver == "sqlite" {
		if err := database.VerifySQLiteIntegrity(context.Background(), archivedDatabasePath); err != nil {
			return fmt.Errorf("verify archived SQLite database: %w", err)
		}
	}
	if manifest.Encrypted != strings.HasSuffix(filename, ".enc") {
		return errors.New("restore backup encryption state does not match its file extension")
	}
	newBackupPassword := ""
	stagedManager, err := config.NewManager(restoreRoot, config.Defaults())
	if err != nil {
		return fmt.Errorf("load restored configuration: %w", err)
	}
	stagedSettings, err := stagedManager.Load()
	if err != nil {
		return fmt.Errorf("load restored configuration: %w", err)
	}
	restoredDriver := normalizedBackupDriver(stagedSettings.String("db.driver", "sqlite"))
	seedRemote := false
	preserveRemoteSecrets := false
	var restoredDatabaseOptions database.DatabaseOptions
	if restoredDriver != "sqlite" {
		restoredDatabaseOptions, err = databaseOptionsFromSettings(stagedSettings, databaseDirectory, projectName, databaseCallbacks{})
		if err != nil {
			return fmt.Errorf("prepare restored remote database: %w", err)
		}
		mismatch, checkErr := remoteRestoreKeyMaterialMismatch(context.Background(), restoredDatabaseOptions, restoreRoot, configDirectory)
		if checkErr != nil {
			return checkErr
		}
		if mismatch {
			preserveRemoteSecrets = true
			if err := os.Remove(filepath.Join(restoreRoot, "app_secrets.json")); err != nil && !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("preserve remote application secrets: %w", err)
			}
			for _, name := range []string{"pgp.pub.asc", "pgp.priv.asc.enc"} {
				path := filepath.Join(restoreRoot, "security", name)
				if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
					return fmt.Errorf("preserve remote PGP key material: %w", err)
				}
			}
			log.Printf("WARN: restore.key_material_kept installation secret or PGP fingerprint differs from the live remote database")
			recordAuditEvent(nil, logger, backupAuditEvent("restore.key_material_kept", "warning", "success", map[string]any{"reason": "remote_key_material_mismatch"}))
		}
		if archiveSourceDriver == "sqlite" {
			seedRemote, err = database.IsDatabaseEmptyForRestore(context.Background(), restoredDatabaseOptions)
			if err != nil {
				return fmt.Errorf("inspect restored remote database: %w", err)
			}
		}
	}
	if _, exists := stagedSettings["ssl.cert"]; exists {
		if _, statErr := os.Lstat(filepath.Join(restoreRoot, "ssl-external", "cert")); statErr == nil {
			if err := copyStagedTLSFile(restoreRoot, "cert"); err != nil {
				return err
			}
			if err := stagedManager.Set("ssl.cert", filepath.Join(configDirectory, "ssl", "cert")); err != nil {
				return err
			}
		}
		if _, statErr := os.Lstat(filepath.Join(restoreRoot, "ssl-external", "key")); statErr == nil {
			if err := copyStagedTLSFile(restoreRoot, "key"); err != nil {
				return err
			}
			if err := stagedManager.Set("ssl.key", filepath.Join(configDirectory, "ssl", "key")); err != nil {
				return err
			}
		}
	}
	if manifest.Encrypted {
		newBackupPassword, err = promptNewBackupPassword(output, projectName)
		if err != nil {
			return err
		}
		if err := stagedManager.Set("backup.encryption.password", newBackupPassword); err != nil {
			return fmt.Errorf("prepare restored scheduled-backup password: %w", err)
		}
		stagedSettings, err = stagedManager.Load()
		if err != nil {
			return fmt.Errorf("encrypt restored scheduled-backup password: %w", err)
		}
	}
	_ = stagedSettings
	confirmation := "RESTORE " + filepath.Base(filename)
	if _, err := fmt.Fprintf(output, "This will overwrite application data. Type %q to confirm: ", confirmation); err != nil {
		return err
	}
	if err := readRestoreConfirmation(confirmation); err != nil {
		return err
	}
	rollbackDirectory := filepath.Join(stageDirectory, "rollback")
	rollbackFiles, err := snapshotRestoreTargets(rollbackDirectory, configDirectory, dataDirectory, databaseDirectory, restoredDriver, manifest)
	if err != nil {
		return fmt.Errorf("snapshot files before restore: %w", err)
	}
	restoreSucceeded := false
	defer func() {
		if !restoreSucceeded && restoreErr != nil {
			if rollbackErr := rollbackRestoreTargets(rollbackFiles); rollbackErr != nil {
				restoreErr = errors.Join(restoreErr, fmt.Errorf("restore rollback failed: %w", rollbackErr))
			}
		}
	}()
	if err := installRestoreFiles(restoreRoot, configDirectory, dataDirectory, databaseDirectory, restoredDriver, manifest); err != nil {
		return err
	}
	if manifest.Encrypted {
		if _, err := manager.Load(); err != nil {
			return fmt.Errorf("reload restored configuration: %w", err)
		}
		if err := manager.Set("backup.encryption.password", newBackupPassword); err != nil {
			return fmt.Errorf("save new scheduled-backup password: %w", err)
		}
		if _, err := manager.Load(); err != nil {
			return fmt.Errorf("encrypt new scheduled-backup password: %w", err)
		}
	}
	if seedRemote {
		store, err := database.OpenDatabase(context.Background(), restoredDatabaseOptions)
		if err != nil {
			return fmt.Errorf("open remote database for restore seed: %w", err)
		}
		seedErr := store.SeedFromSQLite(context.Background(), archivedDatabasePath, preserveRemoteSecrets)
		closeErr := store.Close()
		if seedErr != nil || closeErr != nil {
			return fmt.Errorf("seed empty remote database: %w", errors.Join(seedErr, closeErr))
		}
	}
	if err := restoreApplicationSecretRows(context.Background(), restoreRoot, manager, databaseDirectory, projectName); err != nil {
		return err
	}
	restoreSucceeded = true
	recordAuditEvent(nil, logger, backupAuditEvent("backup.restored", "info", "success", map[string]any{"filename": filepath.Base(filename)}))
	if _, err := fmt.Fprintf(output, "Restored and verified backup: %s\n", filepath.Base(filename)); err != nil {
		return err
	}
	return reportServiceStartCommand(output)
}

func newestFullBackupAcrossDirectories(directories []string, projectName string) (string, error) {
	var newestPath string
	var newestDate string
	var newestModified time.Time
	for _, directory := range directories {
		if directory == "" {
			continue
		}
		filename, err := newestFullBackup(directory, projectName)
		if err != nil {
			if strings.Contains(err.Error(), "no full backup was found") || errors.Is(err, os.ErrNotExist) {
				continue
			}
			return "", err
		}
		info, err := os.Stat(filename)
		if err != nil {
			return "", err
		}
		date := fullBackupDateKey(filepath.Base(filename), projectName)
		if newestPath == "" || date > newestDate || date == newestDate && info.ModTime().After(newestModified) {
			newestPath, newestDate, newestModified = filename, date, info.ModTime()
		}
	}
	if newestPath == "" {
		return "", errors.New("no full backup was found in either backup directory")
	}
	return newestPath, nil
}

func openRestoreAuditLogger(settings config.Values, logDirectory string) (*auditlog.Logger, error) {
	filename := strings.TrimSpace(settings.String("logging.audit_log.file", "audit.log"))
	if !auditlog.ValidFilename(filename) || filepath.Base(filename) != filename {
		filename = "audit.log"
	}
	keep, _ := effectiveAuditRetention(settings)
	compress := settings.Bool("logging.compress", true)
	options := auditlog.Options{Rotate: settings.String("logging.audit_log.rotate", "daily"), Keep: keep, Compress: compress, IncludeUserAgent: settings.Bool("logging.audit_log.include_user_agent", true)}
	if err := auditlog.ValidateOptions(options); err != nil {
		return nil, err
	}
	return auditlog.OpenWithOptions(filepath.Join(logDirectory, filename), options)
}

func restoreArchiveLimits(settings config.Values) (backup.Limits, error) {
	archiveSize, err := backup.SizeTarget(settings.String("restore.max_archive_size", "20GB"), 0)
	if err != nil {
		return backup.Limits{}, fmt.Errorf("restore.max_archive_size: %w", err)
	}
	expandedSize, err := backup.SizeTarget(settings.String("restore.max_expanded_size", "50GB"), 0)
	if err != nil {
		return backup.Limits{}, fmt.Errorf("restore.max_expanded_size: %w", err)
	}
	limits := backup.Limits{MaxArchiveSize: archiveSize, MaxExpandedSize: expandedSize, MaxFiles: settings.Int("restore.max_files", 1_000_000), MaxPathLength: settings.Int("restore.max_path_length", 4096)}
	if limits.MaxArchiveSize < 1 || limits.MaxExpandedSize < 1 || limits.MaxFiles < 1 || limits.MaxPathLength < 1 {
		return backup.Limits{}, errors.New("restore limits must be positive")
	}
	return limits, nil
}

func promptNewBackupPassword(output io.Writer, projectName string) (string, error) {
	environmentName := strings.ToUpper(strings.ReplaceAll(projectName, "-", "_")) + "_BACKUP_PASSWORD_NEW"
	if password, exists := os.LookupEnv(environmentName); exists {
		if password == "" {
			return "", errors.New("new scheduled-backup password cannot be empty")
		}
		return password, nil
	}
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return "", fmt.Errorf("encrypted restore needs %s or an interactive password prompt", environmentName)
	}
	password, err := readHiddenRestorePassword(output, "Enter new scheduled-backup password: ")
	if err != nil {
		return "", err
	}
	confirmation, err := readHiddenRestorePassword(output, "Confirm new scheduled-backup password: ")
	if err != nil {
		return "", err
	}
	if password == "" || password != confirmation {
		return "", errors.New("new scheduled-backup password is empty or does not match")
	}
	return password, nil
}

func readHiddenRestorePassword(output io.Writer, prompt string) (string, error) {
	if _, err := fmt.Fprint(output, prompt); err != nil {
		return "", err
	}
	value, err := term.ReadPassword(int(os.Stdin.Fd()))
	_, _ = fmt.Fprintln(output)
	if err != nil {
		return "", fmt.Errorf("read password: %w", err)
	}
	return string(value), nil
}

func promptRestoreOperatorToken(output io.Writer) (string, error) {
	return readHiddenRestorePassword(output, "This will OVERWRITE all data. Enter operator token to confirm: ")
}

func readRestoreConfirmation(expected string) error {
	reader := bufio.NewReader(os.Stdin)
	value, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("read restore confirmation: %w", err)
	}
	if strings.TrimSpace(value) != expected {
		return errors.New("restore confirmation did not match; no data was changed")
	}
	return nil
}

func installRestoreFiles(root, configDirectory, dataDirectory, databaseDirectory, databaseDriver string, manifest backup.Manifest) error {
	paths := make([]string, 0, len(manifest.Files))
	for _, record := range manifest.Files {
		paths = append(paths, record.Path)
	}
	sort.Strings(paths)
	for _, name := range paths {
		if name == "app_secrets.json" || strings.HasPrefix(name, "ssl-external/") {
			continue
		}
		source := filepath.Join(root, filepath.FromSlash(name))
		var target string
		switch {
		case name == "server.yml" || name == "secrets.yml", strings.HasPrefix(name, "server.d/"), strings.HasPrefix(name, "template/"), strings.HasPrefix(name, "ssl/"), strings.HasPrefix(name, "security/"):
			target = filepath.Join(configDirectory, filepath.FromSlash(name))
		case name == "server.db":
			if databaseDriver != "sqlite" {
				continue
			}
			path, err := database.SQLitePath("", databaseDirectory)
			if err != nil {
				return err
			}
			target = path
		case strings.HasPrefix(name, "data/"):
			relative := strings.TrimPrefix(name, "data/")
			target = filepath.Join(dataDirectory, filepath.FromSlash(relative))
		default:
			return fmt.Errorf("restore archive contains unsupported path %s", name)
		}
		mode := os.FileMode(0600)
		if strings.HasPrefix(name, "ssl/") && strings.Contains(strings.ToLower(filepath.Base(name)), "key") || strings.Contains(name, "tls_client_key") {
			mode = 0600
		}
		if err := writeRestoredFile(source, target, mode); err != nil {
			return err
		}
		if name == "server.db" {
			for _, suffix := range []string{"-wal", "-shm"} {
				if err := removeRestoredFile(target + suffix); err != nil {
					return err
				}
			}
		}
	}
	for _, name := range []string{"cert", "key"} {
		source := filepath.Join(root, "ssl-external", name)
		if _, err := os.Lstat(source); errors.Is(err, os.ErrNotExist) {
			continue
		} else if err != nil {
			return fmt.Errorf("inspect external TLS restore file: %w", err)
		}
		if err := writeRestoredFile(source, filepath.Join(configDirectory, "ssl", name), 0600); err != nil {
			return err
		}
	}
	for _, name := range manifest.Deleted {
		if name == "server.db" && databaseDriver != "sqlite" {
			continue
		}
		target, err := restoreTargetPath(name, configDirectory, dataDirectory, databaseDirectory)
		if err != nil {
			return err
		}
		if err := removeRestoredFile(target); err != nil {
			return err
		}
	}
	return nil
}

type restoreFileSnapshot struct {
	target  string
	backup  string
	existed bool
	mode    os.FileMode
}

func snapshotRestoreTargets(rollbackDirectory, configDirectory, dataDirectory, databaseDirectory, databaseDriver string, manifest backup.Manifest) ([]restoreFileSnapshot, error) {
	if err := os.MkdirAll(rollbackDirectory, 0700); err != nil {
		return nil, fmt.Errorf("create restore rollback directory: %w", err)
	}
	targetSet := make(map[string]struct{})
	for _, record := range manifest.Files {
		if record.Path == "app_secrets.json" || databaseDriver != "sqlite" && record.Path == "server.db" {
			continue
		}
		target, err := restoreTargetPath(record.Path, configDirectory, dataDirectory, databaseDirectory)
		if err != nil {
			return nil, err
		}
		targetSet[target] = struct{}{}
		if record.Path == "server.db" {
			targetSet[target+"-wal"] = struct{}{}
			targetSet[target+"-shm"] = struct{}{}
		}
	}
	for _, name := range manifest.Deleted {
		if name == "app_secrets.json" || databaseDriver != "sqlite" && name == "server.db" {
			continue
		}
		target, err := restoreTargetPath(name, configDirectory, dataDirectory, databaseDirectory)
		if err != nil {
			return nil, err
		}
		targetSet[target] = struct{}{}
		if name == "server.db" {
			targetSet[target+"-wal"] = struct{}{}
			targetSet[target+"-shm"] = struct{}{}
		}
	}
	targets := make([]string, 0, len(targetSet))
	for target := range targetSet {
		targets = append(targets, target)
	}
	sort.Strings(targets)
	snapshots := make([]restoreFileSnapshot, 0, len(targets))
	for index, target := range targets {
		snapshot := restoreFileSnapshot{target: target, backup: filepath.Join(rollbackDirectory, fmt.Sprintf("%06d", index))}
		info, err := os.Lstat(target)
		if errors.Is(err, os.ErrNotExist) {
			snapshots = append(snapshots, snapshot)
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("inspect restore destination %s: %w", target, err)
		}
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("restore destination %s is not a regular file", target)
		}
		if err := copyRestoreSnapshot(target, snapshot.backup); err != nil {
			return nil, err
		}
		snapshot.existed = true
		snapshot.mode = info.Mode().Perm()
		snapshots = append(snapshots, snapshot)
	}
	return snapshots, nil
}

func copyRestoreSnapshot(source, destination string) error {
	input, err := os.Open(source)
	if err != nil {
		return fmt.Errorf("open restore rollback source: %w", err)
	}
	defer func() { _ = input.Close() }()
	output, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return fmt.Errorf("create restore rollback copy: %w", err)
	}
	if _, err := io.Copy(output, input); err != nil {
		_ = output.Close()
		return fmt.Errorf("copy restore rollback source: %w", err)
	}
	if err := output.Sync(); err != nil {
		_ = output.Close()
		return fmt.Errorf("sync restore rollback copy: %w", err)
	}
	if err := output.Close(); err != nil {
		return fmt.Errorf("close restore rollback copy: %w", err)
	}
	return nil
}

func rollbackRestoreTargets(snapshots []restoreFileSnapshot) error {
	var rollbackErrors []error
	ordered := append([]restoreFileSnapshot(nil), snapshots...)
	sort.SliceStable(ordered, func(i, j int) bool {
		leftDatabase := strings.HasSuffix(ordered[i].target, "server.db")
		rightDatabase := strings.HasSuffix(ordered[j].target, "server.db")
		return leftDatabase && !rightDatabase
	})
	for _, snapshot := range ordered {
		var err error
		if snapshot.existed {
			err = writeRestoredFile(snapshot.backup, snapshot.target, snapshot.mode)
		} else {
			err = removeRestoredFile(snapshot.target)
		}
		if err != nil {
			rollbackErrors = append(rollbackErrors, err)
		}
	}
	return errors.Join(rollbackErrors...)
}

func restoreTargetPath(name, configDirectory, dataDirectory, databaseDirectory string) (string, error) {
	switch {
	case name == "server.yml" || name == "secrets.yml", strings.HasPrefix(name, "server.d/"), strings.HasPrefix(name, "template/"), strings.HasPrefix(name, "ssl/"), strings.HasPrefix(name, "security/"):
		return filepath.Join(configDirectory, filepath.FromSlash(name)), nil
	case name == "ssl-external/cert" || name == "ssl-external/key":
		return filepath.Join(configDirectory, "ssl", filepath.Base(name)), nil
	case name == "server.db":
		return database.SQLitePath("", databaseDirectory)
	case strings.HasPrefix(name, "data/"):
		return filepath.Join(dataDirectory, filepath.FromSlash(strings.TrimPrefix(name, "data/"))), nil
	default:
		return "", fmt.Errorf("restore archive contains unsupported deleted path %s", name)
	}
}

func removeRestoredFile(target string) error {
	info, err := os.Lstat(target)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect deleted restore destination: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("deleted restore destination %s is not a regular file", target)
	}
	if err := os.Remove(target); err != nil {
		return fmt.Errorf("remove deleted restore file %s: %w", target, err)
	}
	return nil
}

func writeRestoredFile(source, target string, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(target), 0700); err != nil {
		return fmt.Errorf("create restore destination directory: %w", err)
	}
	if info, err := os.Lstat(target); err == nil {
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("restore destination %s is not a regular file", target)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect restore destination %s: %w", target, err)
	}
	input, err := os.Open(source)
	if err != nil {
		return fmt.Errorf("open staged restore file %s: %w", source, err)
	}
	defer func() { _ = input.Close() }()
	temporary, err := os.CreateTemp(filepath.Dir(target), ".dict-restore-*.tmp")
	if err != nil {
		return fmt.Errorf("stage restore destination %s: %w", target, err)
	}
	temporaryPath := temporary.Name()
	defer func() {
		if err := os.Remove(temporaryPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			log.Printf("ERROR: remove temporary restore file: %v", err)
		}
	}()
	if err := temporary.Chmod(mode); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("secure restored file: %w", err)
	}
	if _, err := io.Copy(temporary, input); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("copy staged restore file: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("sync staged restore file: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close staged restore file: %w", err)
	}
	if err := replaceRollingBackup(temporaryPath, target); err != nil {
		return fmt.Errorf("install restored file %s: %w", target, err)
	}
	return nil
}

func copyStagedTLSFile(root, name string) error {
	source := filepath.Join(root, "ssl-external", name)
	destination := filepath.Join(root, "ssl", name)
	if err := os.MkdirAll(filepath.Dir(destination), 0700); err != nil {
		return fmt.Errorf("create restored TLS directory: %w", err)
	}
	if err := writeRestoredFile(source, destination, 0600); err != nil {
		return fmt.Errorf("restore external TLS %s: %w", name, err)
	}
	return nil
}

func reportServiceStartCommand(output io.Writer) error {
	manager, err := svcmgr.Detect()
	if errors.Is(err, svcmgr.ErrUnavailable) || manager == "" {
		_, writeErr := fmt.Fprintln(output, "No supported service manager was detected; start the server manually.")
		return writeErr
	}
	command := serviceStartCommand(manager)
	if command == "" {
		_, writeErr := fmt.Fprintln(output, "No supported service start command was detected; start the server manually.")
		return writeErr
	}
	_, writeErr := fmt.Fprintf(output, "Start the server with: %s\n", command)
	return writeErr
}

func restoreSecretRows(ctx context.Context, store *database.Store, filename string, onlyIfEmpty bool) error {
	data, err := os.ReadFile(filename)
	if err != nil {
		return fmt.Errorf("read application secret backup: %w", err)
	}
	var secrets map[string]database.ApplicationSecret
	if err := json.Unmarshal(data, &secrets); err != nil {
		return fmt.Errorf("decode application secret backup: %w", err)
	}
	return store.RestoreApplicationSecrets(ctx, secrets, onlyIfEmpty)
}

func restoreApplicationSecretRows(ctx context.Context, root string, manager *config.Manager, databaseDirectory, projectName string) error {
	filename := filepath.Join(root, "app_secrets.json")
	if _, err := os.Lstat(filename); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return fmt.Errorf("inspect application secret backup: %w", err)
	}
	settings, err := manager.Load()
	if err != nil {
		return fmt.Errorf("load restored configuration: %w", err)
	}
	options, err := databaseOptionsFromSettings(settings, databaseDirectory, projectName, databaseCallbacks{})
	if err != nil {
		return fmt.Errorf("prepare restored database: %w", err)
	}
	store, err := database.OpenDatabase(ctx, options)
	if err != nil {
		return fmt.Errorf("open restored database: %w", err)
	}
	defer func() { _ = store.Close() }()
	onlyIfEmpty := normalizedBackupDriver(settings.String("db.driver", "sqlite")) != "sqlite"
	if err := restoreSecretRows(ctx, store, filename, onlyIfEmpty); err != nil {
		return err
	}
	return nil
}

func remoteRestoreKeyMaterialMismatch(ctx context.Context, options database.DatabaseOptions, root, configDirectory string) (bool, error) {
	liveSecrets, livePGP, err := database.ReadRemoteRestoreKeyMaterial(ctx, options)
	if err != nil {
		return false, fmt.Errorf("inspect live remote key material: %w", err)
	}
	archivePath := filepath.Join(root, "app_secrets.json")
	data, err := os.ReadFile(archivePath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, fmt.Errorf("read restored application secrets: %w", err)
	}
	archivedSecrets := map[string]database.ApplicationSecret{}
	if len(data) > 0 {
		if err := json.Unmarshal(data, &archivedSecrets); err != nil {
			return false, fmt.Errorf("decode restored application secrets: %w", err)
		}
	}
	archivedInstall := archivedSecrets["installation_secret"].Value
	liveInstall := liveSecrets["installation_secret"].Value
	if archivedInstall != "" && liveInstall != "" && (len(archivedInstall) != len(liveInstall) || subtle.ConstantTimeCompare([]byte(archivedInstall), []byte(liveInstall)) != 1) {
		return true, nil
	}
	archivedPGP, archivedErr := database.SQLitePGPKeyFingerprint(ctx, filepath.Join(root, "server.db"))
	if errors.Is(archivedErr, os.ErrNotExist) {
		archivedPGP = ""
	} else if archivedErr != nil {
		return true, nil
	}
	if archivedPGP == "" {
		archivedPGP, archivedErr = publicKeyFingerprint(filepath.Join(root, "security", "pgp.pub.asc"))
	}
	if errors.Is(archivedErr, os.ErrNotExist) {
		archivedPGP = ""
	} else if archivedErr != nil {
		return true, nil
	}
	liveErr := error(nil)
	if livePGP == "" {
		livePGP, liveErr = publicKeyFingerprint(filepath.Join(configDirectory, "security", "pgp.pub.asc"))
	}
	if errors.Is(liveErr, os.ErrNotExist) {
		livePGP = ""
	} else if liveErr != nil {
		return true, nil
	}
	if !strings.EqualFold(archivedPGP, livePGP) {
		return true, nil
	}
	return false, nil
}

func publicKeyFingerprint(filename string) (string, error) {
	data, err := os.ReadFile(filename)
	if err != nil {
		return "", err
	}
	entities, err := openpgp.ReadArmoredKeyRing(strings.NewReader(string(data)))
	if err != nil || len(entities) != 1 || entities[0] == nil || entities[0].PrimaryKey == nil {
		return "", errors.New("OpenPGP public key is invalid")
	}
	return fmt.Sprintf("%x", entities[0].PrimaryKey.Fingerprint), nil
}

func serviceStartCommand(manager svcmgr.Manager) string {
	identity, err := currentServiceIdentity()
	if err != nil {
		return ""
	}
	switch manager {
	case svcmgr.Systemd:
		return "systemctl start " + identity.name + ".service"
	case svcmgr.OpenRC:
		return "rc-service " + identity.name + " start"
	case svcmgr.Runit:
		return "sv start " + identity.name
	case svcmgr.S6:
		return "s6-svc -u /run/service/" + identity.name
	case svcmgr.SysV:
		return "service " + identity.name + " start"
	case svcmgr.Launchd:
		return "launchctl kickstart system/io.github." + identity.organization + "." + identity.name
	case svcmgr.RCD:
		return "service " + identity.name + " start"
	case svcmgr.Windows:
		return "sc start " + identity.name
	default:
		return ""
	}
}
