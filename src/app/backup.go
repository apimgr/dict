package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	auditlog "github.com/apimgr/dict/src/audit"
	"github.com/apimgr/dict/src/backup"
	"github.com/apimgr/dict/src/config"
	"github.com/apimgr/dict/src/database"
	"golang.org/x/term"
)

var fullBackupNamePattern = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2})(?:_(\d{6}))?\.tar\.gz(?:\.enc)?$`)

var backupVolumeSpace = func(path string) (int64, int64, error) {
	total, err := backup.VolumeTotalSize(path)
	if err != nil {
		return 0, 0, err
	}
	free, err := backup.VolumeFreeSize(path)
	return total, free, err
}

func runBackupMaintenance(parts []string, store *database.Store, settings config.Values, configDirectory, dataDirectory, cacheDirectory, backupDirectory string, output io.Writer, logger *auditlog.Logger) (runErr error) {
	if len(parts) < 1 || parts[0] != "backup" {
		return errors.New("usage: --maintenance backup [filename] [--include-ssl] [--include-data] | backup test [file]")
	}
	if len(parts) > 1 && parts[1] == "test" {
		return runBackupTest(parts[2:], backupDirectory, cacheDirectory, projectNameFromExecutable(os.Args[0]), output, logger, filepath.Join(dataDirectory, "backup"))
	}
	includeSSL, includeData := false, false
	filename := ""
	for _, part := range parts[1:] {
		switch part {
		case "--include-ssl":
			includeSSL = true
		case "--include-data":
			includeData = true
		default:
			if filename != "" || strings.HasPrefix(part, "-") {
				return errors.New("usage: --maintenance backup [filename] [--include-ssl] [--include-data]")
			}
			filename = part
		}
	}
	if store == nil {
		return errors.New("backup creation requires an available database")
	}
	if backupDirectory == "" || !filepath.IsAbs(backupDirectory) {
		return errors.New("backup directory is not configured as an absolute path")
	}
	primaryDirectory := backupDirectory
	projectName := projectNameFromExecutable(os.Args[0])
	backupDirectory, _, err := chooseBackupDirectory(primaryDirectory, dataDirectory, projectName)
	if err != nil {
		recordAuditEvent(store, logger, backupAuditEvent("backup.failed", "error", "failure", map[string]any{"reason": err.Error()}))
		return err
	}
	if err := sweepStaleBackupStaging(backupDirectory, projectName, time.Now()); err != nil {
		return fmt.Errorf("sweep stale backup staging files: %w", err)
	}
	defer func() {
		if runErr != nil {
			recordAuditEvent(store, logger, backupAuditEvent("backup.failed", "error", "failure", map[string]any{"error": sanitizeAuditError(runErr.Error())}))
		}
	}()
	password := settings.String("backup.encryption.password", "")
	if complianceModeEnabled(settings) && password == "" {
		return errors.New("backup is blocked by compliance mode; set backup.encryption.password in secrets.yml")
	}
	if password == "" {
		log.Print("WARN: backup encryption is not configured; the backup will not be encrypted")
		if _, err := fmt.Fprintln(output, "WARNING: backup encryption is not configured."); err != nil {
			return err
		}
	}
	createdAt := time.Now().UTC()
	if filename == "" {
		filename = fmt.Sprintf("%s_backup_%s_%s.tar.gz", projectNameFromExecutable(os.Args[0]), createdAt.Format("2006-01-02"), createdAt.Format("150405"))
		if password != "" {
			filename += ".enc"
		}
	} else if !filepath.IsAbs(filename) && (filepath.Base(filename) != filename || filename == "." || filename == "..") {
		return errors.New("relative backup filename must be a name inside the backup directory")
	}
	if password == "" && strings.HasSuffix(filename, ".enc") || password != "" && !strings.HasSuffix(filename, ".enc") {
		return errors.New("backup filename extension must match the configured encryption password")
	}
	if !strings.HasSuffix(filename, ".tar.gz") && !strings.HasSuffix(filename, ".tar.gz.enc") {
		return errors.New("backup filename must end in .tar.gz or .tar.gz.enc")
	}
	stageDirectory, err := createBackupStageDirectory(cacheDirectory)
	if err != nil {
		return err
	}
	defer func() {
		if err := os.RemoveAll(stageDirectory); err != nil {
			log.Printf("ERROR: remove temporary backup stage: %v", err)
		}
	}()
	files, err := backup.CollectFiles(configDirectory, dataDirectory, includeData, includeSSL)
	if err != nil {
		return err
	}
	files, err = appendReferencedBackupTLSFiles(files, settings, configDirectory)
	if err != nil {
		return err
	}
	secrets, err := store.ExportApplicationSecrets(context.Background())
	if err != nil {
		return fmt.Errorf("export application secrets: %w", err)
	}
	secretPath := filepath.Join(stageDirectory, "app_secrets.json")
	secretData, err := json.Marshal(secrets)
	if err != nil {
		return fmt.Errorf("encode application secrets: %w", err)
	}
	if err := os.WriteFile(secretPath, secretData, 0600); err != nil {
		return fmt.Errorf("stage application secrets: %w", err)
	}
	files = append(files, backup.File{Source: secretPath, Path: "app_secrets.json"})
	driver := normalizedBackupDriver(settings.String("db.driver", "sqlite"))
	if driver == "sqlite" {
		databaseSnapshot := filepath.Join(stageDirectory, "server.db")
		if err := store.SnapshotSQLite(context.Background(), databaseSnapshot); err != nil {
			return err
		}
		files = append(files, backup.File{Source: databaseSnapshot, Path: "server.db"})
	} else {
		log.Printf("INFO: remote database driver %s is excluded from the backup", driver)
	}
	archivePath := filename
	if !filepath.IsAbs(archivePath) {
		archivePath = filepath.Join(backupDirectory, filename)
	}
	manifest, err := backup.Create(context.Background(), backup.Options{
		Destination: archivePath, AppVersion: Version, SourceDriver: driver,
		EncryptionPassword: password, Files: files, CreatedAt: createdAt,
	})
	if err != nil {
		return err
	}
	if _, err := verifyBackupContents(context.Background(), archivePath, password); err != nil {
		_ = os.Remove(archivePath)
		recordAuditEvent(store, logger, backupAuditEvent("backup.verification_failed", "error", "failure", map[string]any{"filename": filename, "reason": err.Error()}))
		return fmt.Errorf("verify backup contents: %w", err)
	}
	info, err := os.Stat(archivePath)
	if err != nil {
		return fmt.Errorf("inspect created backup: %w", err)
	}
	if err := store.RecordBackup(context.Background(), filepath.Base(archivePath), archivePath, info.Size(), "manual", manifest.SHA256); err != nil {
		return fmt.Errorf("record verified backup metadata: %w", err)
	}
	if err := recordBackupDirectory(dataDirectory, primaryDirectory, filepath.Dir(archivePath), projectName); err != nil {
		return fmt.Errorf("record backup directory: %w", err)
	}
	retentionDirectory := filepath.Dir(archivePath)
	volumeSize, volumeErr := backup.VolumeTotalSize(retentionDirectory)
	if volumeErr != nil {
		log.Printf("WARN: backup volume size is unavailable: %v", volumeErr)
	}
	deleted, retentionErr := backup.ApplyRetention(retentionDirectory, projectName, configuredBackupRetention(settings, volumeSize))
	if errors.Is(retentionErr, backup.ErrProtectedRestoreSetExceedsSize) {
		log.Printf("WARN: backup.cap_exceeded_protected_restore_set")
	} else if retentionErr != nil {
		log.Printf("WARN: backup retention cleanup failed: %v", retentionErr)
	} else if len(deleted) > 0 {
		recordAuditEvent(store, logger, backupAuditEvent("backup.retention_cleanup", "info", "success", map[string]any{
			"deleted_files": deleted, "remaining_count": backupArchiveCount(retentionDirectory, projectNameFromExecutable(os.Args[0])),
		}))
	}
	recordAuditEvent(store, logger, backupAuditEvent("backup.created", "info", "success", map[string]any{
		"filename": filename, "size_bytes": info.Size(), "encrypted": manifest.Encrypted, "verified": true,
	}))
	_, err = fmt.Fprintf(output, "Backup created and verified: %s\n", archivePath)
	return err
}

func appendReferencedBackupTLSFiles(files []backup.File, settings config.Values, configDirectory string) ([]backup.File, error) {
	sslDirectory := filepath.Join(configDirectory, "ssl")
	selected := make(map[string]backup.File, len(files))
	for _, file := range files {
		selected[file.Path] = file
	}
	appendFile := func(source, archivePath string) error {
		info, err := os.Lstat(source)
		if err != nil {
			return fmt.Errorf("inspect referenced backup TLS file %s: %w", source, err)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("referenced backup TLS path %s is not a regular file", source)
		}
		archivePath = filepath.ToSlash(filepath.Clean(archivePath))
		if existing, ok := selected[archivePath]; ok {
			if filepath.Clean(existing.Source) != filepath.Clean(source) {
				return fmt.Errorf("referenced backup TLS path collides at %s", archivePath)
			}
			return nil
		}
		selected[archivePath] = backup.File{Source: source, Path: archivePath}
		return nil
	}
	for _, key := range []string{
		"cache.tls_ca", "cache.tls_cert", "cache.tls_key",
		"logging.syslog.tls.ca", "logging.syslog.tls.cert", "logging.syslog.tls.key",
	} {
		name := strings.TrimSpace(settings.String(key, ""))
		if name == "" {
			continue
		}
		path, err := config.SafeFilePath(sslDirectory, name)
		if err != nil {
			return nil, fmt.Errorf("resolve referenced backup TLS file for %s: %w", key, err)
		}
		archivePath := filepath.ToSlash(filepath.Join("ssl", filepath.Clean(name)))
		if err := appendFile(path, archivePath); err != nil {
			return nil, err
		}
	}
	for _, item := range []struct{ key, name string }{{"ssl.cert", "cert"}, {"ssl.key", "key"}} {
		name := strings.TrimSpace(settings.String(item.key, ""))
		if name == "" {
			continue
		}
		path, err := serverTLSPath(configDirectory, name)
		if err != nil {
			return nil, fmt.Errorf("resolve referenced backup TLS file for %s: %w", item.key, err)
		}
		resolved, err := filepath.EvalSymlinks(path)
		if err != nil {
			return nil, fmt.Errorf("resolve referenced backup TLS file for %s: %w", item.key, err)
		}
		root, err := filepath.EvalSymlinks(sslDirectory)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("resolve SSL directory: %w", err)
		}
		if err == nil {
			relative, relErr := filepath.Rel(root, resolved)
			if relErr == nil && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
				continue
			}
		}
		if err := appendFile(resolved, filepath.Join("ssl-external", item.name)); err != nil {
			return nil, err
		}
	}
	result := make([]backup.File, 0, len(selected))
	for _, file := range selected {
		result = append(result, file)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Path < result[j].Path })
	return result, nil
}

func backupArchiveCount(directory, projectName string) int {
	entries, err := os.ReadDir(directory)
	if err != nil {
		return 0
	}
	count := 0
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".tar.gz") && !strings.HasSuffix(name, ".tar.gz.enc") {
			continue
		}
		if strings.HasPrefix(name, projectName+"_backup_") || strings.HasPrefix(name, projectName+"-") {
			count++
		}
	}
	return count
}

func runScheduledBackup(ctx context.Context, store *database.Store, settings config.Values, configDirectory, dataDirectory, cacheDirectory, backupDirectory, projectName string, hourly bool, logger *auditlog.Logger) (runErr error) {
	defer func() {
		if runErr != nil && !strings.Contains(runErr.Error(), "backup.skipped_disk_full") {
			recordAuditEvent(store, logger, backupAuditEvent("backup.failed", "error", "failure", map[string]any{"error": sanitizeAuditError(runErr.Error())}))
		}
	}()
	if store == nil {
		return errors.New("scheduled backup database is unavailable")
	}
	if !filepath.IsAbs(backupDirectory) {
		return errors.New("scheduled backup directory must be absolute")
	}
	primaryDirectory := backupDirectory
	backupDirectory, _, err := chooseBackupDirectory(primaryDirectory, dataDirectory, projectName)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	if err := sweepStaleBackupStaging(backupDirectory, projectName, now); err != nil {
		return fmt.Errorf("sweep stale backup staging files: %w", err)
	}
	password := settings.String("backup.encryption.password", "")
	if complianceModeEnabled(settings) && password == "" {
		return errors.New("scheduled backup is blocked by compliance mode; set backup.encryption.password in secrets.yml")
	}
	if err := checkBackupDiskSpace(store, settings, backupDirectory, projectName, logger); err != nil {
		return err
	}
	stageDirectory, err := createBackupStageDirectory(cacheDirectory)
	if err != nil {
		return err
	}
	defer func() {
		if removeErr := os.RemoveAll(stageDirectory); removeErr != nil {
			log.Printf("ERROR: remove temporary scheduled backup stage: %v", removeErr)
		}
	}()
	files, err := backup.CollectFiles(configDirectory, dataDirectory, false, false)
	if err != nil {
		return fmt.Errorf("select scheduled backup files: %w", err)
	}
	files, err = appendReferencedBackupTLSFiles(files, settings, configDirectory)
	if err != nil {
		return err
	}
	secrets, err := store.ExportApplicationSecrets(ctx)
	if err != nil {
		return fmt.Errorf("export application secrets: %w", err)
	}
	secretPath := filepath.Join(stageDirectory, "app_secrets.json")
	secretData, err := json.Marshal(secrets)
	if err != nil {
		return fmt.Errorf("encode application secrets: %w", err)
	}
	if err := os.WriteFile(secretPath, secretData, 0600); err != nil {
		return fmt.Errorf("stage application secrets: %w", err)
	}
	files = append(files, backup.File{Source: secretPath, Path: "app_secrets.json"})
	driver := normalizedBackupDriver(settings.String("db.driver", "sqlite"))
	if driver == "sqlite" {
		databaseSnapshot := filepath.Join(stageDirectory, "server.db")
		if err := store.SnapshotSQLite(ctx, databaseSnapshot); err != nil {
			return err
		}
		files = append(files, backup.File{Source: databaseSnapshot, Path: "server.db"})
	}
	basePath, baseErr := newestFullBackup(backupDirectory, projectName)
	if hourly {
		if baseErr != nil {
			if errors.Is(baseErr, os.ErrNotExist) || strings.Contains(baseErr.Error(), "no full backup") {
				return nil
			}
			return baseErr
		}
		if err := createRollingIncremental(ctx, files, backupDirectory, projectName+"-hourly", basePath, password, driver, now); err != nil {
			return err
		}
		hourlyPath := rollingIncrementalPath(backupDirectory, projectName+"-hourly", password)
		if info, statErr := os.Stat(hourlyPath); statErr == nil {
			manifest, verifyErr := backup.Verify(ctx, hourlyPath, password)
			if verifyErr != nil {
				return fmt.Errorf("verify hourly incremental backup: %w", verifyErr)
			}
			if err := store.RecordBackup(ctx, filepath.Base(hourlyPath), hourlyPath, info.Size(), "auto", manifest.SHA256); err != nil {
				return fmt.Errorf("record hourly backup metadata: %w", err)
			}
			recordAuditEvent(store, logger, backupAuditEvent("backup.created", "info", "success", map[string]any{"filename": filepath.Base(hourlyPath), "size_bytes": info.Size(), "encrypted": password != "", "verified": true}))
		} else {
			return fmt.Errorf("inspect hourly incremental backup: %w", statErr)
		}
		if err := recordBackupDirectory(dataDirectory, primaryDirectory, backupDirectory, projectName); err != nil {
			return fmt.Errorf("record backup directory: %w", err)
		}
		return applyScheduledBackupRetention(store, settings, backupDirectory, projectName, logger)
	}
	if baseErr != nil && !errors.Is(baseErr, os.ErrNotExist) && !strings.Contains(baseErr.Error(), "no full backup was found") {
		return fmt.Errorf("find previous full backup: %w", baseErr)
	}
	var dailyTemporary string
	if baseErr == nil {
		var incrementalErr error
		dailyTemporary, incrementalErr = prepareRollingIncremental(ctx, files, backupDirectory, projectName+"-daily", basePath, password, driver, now)
		if incrementalErr != nil {
			if strings.Contains(strings.ToLower(incrementalErr.Error()), "invalid backup password") {
				log.Printf("INFO: backup.password_changed; daily incremental was skipped")
			} else {
				return fmt.Errorf("create daily incremental backup: %w", incrementalErr)
			}
		}
	}
	if dailyTemporary != "" {
		defer func() {
			if removeErr := os.Remove(dailyTemporary); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
				log.Printf("ERROR: remove temporary daily incremental: %v", removeErr)
			}
		}()
	}
	filename := fmt.Sprintf("%s_backup_%s.tar.gz", projectName, now.Format("2006-01-02"))
	if password != "" {
		filename += ".enc"
	}
	destination := filepath.Join(backupDirectory, filename)
	if _, err := os.Lstat(destination); err == nil {
		filename = fmt.Sprintf("%s_backup_%s_%s.tar.gz", projectName, now.Format("2006-01-02"), now.Format("150405"))
		if password != "" {
			filename += ".enc"
		}
		destination = filepath.Join(backupDirectory, filename)
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect scheduled backup destination: %w", err)
	}
	manifest, err := backup.Create(ctx, backup.Options{Destination: destination, AppVersion: Version, SourceDriver: driver, EncryptionPassword: password, Files: files, CreatedAt: now})
	if err != nil {
		return fmt.Errorf("create scheduled full backup: %w", err)
	}
	if _, err := verifyBackupContents(ctx, destination, password); err != nil {
		_ = os.Remove(destination)
		recordAuditEvent(store, logger, backupAuditEvent("backup.verification_failed", "error", "failure", map[string]any{"filename": filename, "check": sanitizeAuditError(err.Error())}))
		return fmt.Errorf("verify scheduled full backup contents: %w", err)
	}
	if dailyTemporary != "" {
		dailyPath := rollingIncrementalPath(backupDirectory, projectName+"-daily", password)
		if err := replaceRollingBackup(dailyTemporary, dailyPath); err != nil {
			_ = os.Remove(destination)
			return fmt.Errorf("install verified daily incremental: %w", err)
		}
		dailyManifest, err := backup.Verify(ctx, dailyPath, password)
		if err != nil {
			_ = os.Remove(destination)
			return fmt.Errorf("verify installed daily incremental: %w", err)
		}
		dailyInfo, err := os.Stat(dailyPath)
		if err != nil {
			return fmt.Errorf("inspect installed daily incremental: %w", err)
		}
		if err := store.RecordBackup(ctx, filepath.Base(dailyPath), dailyPath, dailyInfo.Size(), "auto", dailyManifest.SHA256); err != nil {
			return fmt.Errorf("record daily backup metadata: %w", err)
		}
		recordAuditEvent(store, logger, backupAuditEvent("backup.daily_updated", "info", "success", map[string]any{"filename": filepath.Base(dailyPath), "changes": len(dailyManifest.Files), "deleted": len(dailyManifest.Deleted)}))
	}
	info, err := os.Stat(destination)
	if err != nil {
		return fmt.Errorf("inspect scheduled full backup: %w", err)
	}
	if err := store.RecordBackup(ctx, filepath.Base(destination), destination, info.Size(), "auto", manifest.SHA256); err != nil {
		return fmt.Errorf("record scheduled backup metadata: %w", err)
	}
	recordAuditEvent(store, logger, backupAuditEvent("backup.created", "info", "success", map[string]any{"filename": filename, "size_bytes": info.Size(), "encrypted": manifest.Encrypted, "verified": true}))
	if err := recordBackupDirectory(dataDirectory, primaryDirectory, backupDirectory, projectName); err != nil {
		return fmt.Errorf("record backup directory: %w", err)
	}
	return applyScheduledBackupRetention(store, settings, filepath.Dir(destination), projectName, logger)
}

func checkBackupDiskSpace(store *database.Store, settings config.Values, directory, projectName string, logger *auditlog.Logger) error {
	total, free, err := backupVolumeSpace(directory)
	if err != nil {
		return fmt.Errorf("inspect backup volume space: %w", err)
	}
	threshold := 90
	if threshold < 1 || threshold > 100 {
		threshold = 90
	}
	usedPercent := 0
	if total > 0 {
		usedPercent = int(float64(total-free) * 100 / float64(total))
	}
	minimumFree := int64(0)
	latest, latestErr := newestFullBackup(directory, projectName)
	if latestErr == nil {
		if info, statErr := os.Stat(latest); statErr == nil && info.Size() <= math.MaxInt64/2 {
			minimumFree = info.Size() * 2
		} else if statErr != nil {
			return fmt.Errorf("inspect latest backup size: %w", statErr)
		} else {
			minimumFree = math.MaxInt64
		}
	}
	if free >= minimumFree && usedPercent <= threshold {
		return nil
	}
	reason := "disk_usage_above_threshold"
	if free < minimumFree {
		reason = "insufficient_free_space"
	}
	fields := map[string]any{"reason": reason, "directory": directory, "free_bytes": free, "used_percent": usedPercent, "disk_threshold": threshold, "minimum_free_bytes": minimumFree}
	recordAuditEvent(store, logger, backupAuditEvent("backup.skipped_disk_full", "error", "failure", fields))
	return fmt.Errorf("backup.skipped_disk_full: backup volume has %d bytes free and is %d%% used (threshold %d%%)", free, usedPercent, threshold)
}

func createRollingIncremental(ctx context.Context, files []backup.File, backupDirectory, prefix, basePath, password, driver string, createdAt time.Time) error {
	temporaryPath, err := prepareRollingIncremental(ctx, files, backupDirectory, prefix, basePath, password, driver, createdAt)
	if err != nil {
		return err
	}
	defer func() {
		if err := os.Remove(temporaryPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			log.Printf("ERROR: remove temporary incremental file: %v", err)
		}
	}()
	if err := replaceRollingBackup(temporaryPath, rollingIncrementalPath(backupDirectory, prefix, password)); err != nil {
		return fmt.Errorf("replace rolling incremental: %w", err)
	}
	return nil
}

func rollingIncrementalPath(backupDirectory, prefix, password string) string {
	extension := ".tar.gz"
	if password != "" {
		extension += ".enc"
	}
	return filepath.Join(backupDirectory, prefix+extension)
}

func prepareRollingIncremental(ctx context.Context, files []backup.File, backupDirectory, prefix, basePath, password, driver string, createdAt time.Time) (string, error) {
	temporary, err := os.CreateTemp(backupDirectory, "."+prefix+"-*.tmp")
	if err != nil {
		return "", fmt.Errorf("create incremental staging file: %w", err)
	}
	temporaryPath := temporary.Name()
	if err := temporary.Close(); err != nil {
		_ = os.Remove(temporaryPath)
		return "", fmt.Errorf("close incremental staging file: %w", err)
	}
	if err := os.Remove(temporaryPath); err != nil {
		return "", fmt.Errorf("prepare incremental staging file: %w", err)
	}
	if _, err := backup.CreateIncremental(ctx, backup.Options{Destination: temporaryPath, AppVersion: Version, SourceDriver: driver, EncryptionPassword: password, Files: files, CreatedAt: createdAt}, basePath, password); err != nil {
		_ = os.Remove(temporaryPath)
		return "", err
	}
	if _, err := verifyBackupContents(ctx, temporaryPath, password); err != nil {
		_ = os.Remove(temporaryPath)
		return "", fmt.Errorf("verify incremental backup contents: %w", err)
	}
	return temporaryPath, nil
}

func verifyBackupContents(ctx context.Context, archivePath, password string) (backup.Manifest, error) {
	stage, err := os.MkdirTemp(filepath.Dir(archivePath), ".backup-verify-*")
	if err != nil {
		return backup.Manifest{}, fmt.Errorf("create backup verification directory: %w", err)
	}
	defer func() {
		if err := os.RemoveAll(stage); err != nil {
			log.Printf("ERROR: remove backup verification directory: %v", err)
		}
	}()
	manifest, err := backup.ExtractRestoreSet(ctx, archivePath, password, filepath.Join(stage, "contents"))
	if err != nil {
		return backup.Manifest{}, fmt.Errorf("extract backup for verification: %w", err)
	}
	info, err := os.Stat(archivePath)
	if err != nil {
		return backup.Manifest{}, fmt.Errorf("inspect verified backup file: %w", err)
	}
	if info.Size() <= 0 || manifest.SHA256 == "" {
		return backup.Manifest{}, errors.New("verified backup is empty or has no checksum")
	}
	if normalizedBackupDriver(manifest.SourceDriver) == "sqlite" {
		databasePath := filepath.Join(stage, "contents", "server.db")
		if err := database.VerifySQLiteIntegrity(ctx, databasePath); err != nil {
			return backup.Manifest{}, fmt.Errorf("verify SQLite database integrity: %w", err)
		}
	}
	return manifest, nil
}

func applyScheduledBackupRetention(store *database.Store, settings config.Values, directory, projectName string, logger *auditlog.Logger) error {
	volumeSize, volumeErr := backup.VolumeTotalSize(directory)
	if volumeErr != nil {
		log.Printf("WARN: inspect backup volume size for retention: %v", volumeErr)
	}
	deleted, err := backup.ApplyRetention(directory, projectName, configuredBackupRetention(settings, volumeSize))
	if errors.Is(err, backup.ErrProtectedRestoreSetExceedsSize) {
		log.Printf("WARN: backup.cap_exceeded_protected_restore_set")
		return nil
	}
	if err != nil {
		return err
	}
	if len(deleted) > 0 {
		recordAuditEvent(store, logger, backupAuditEvent("backup.retention_cleanup", "info", "success", map[string]any{"deleted_files": deleted, "remaining_count": backupArchiveCount(directory, projectName)}))
	}
	return nil
}

func configuredBackupRetention(settings config.Values, volumeSize int64) backup.RetentionPolicy {
	maxBackups := settings.Int("backup.retention.daily", 1)
	if maxBackups < 1 || maxBackups > 365 {
		log.Printf("WARN: backup.retention.daily is outside 1-365; using default 1")
		maxBackups = 1
	}
	weekly := retentionCount(settings.Int("backup.retention.weekly", 0), "weekly", 52, 8)
	monthly := retentionCount(settings.Int("backup.retention.monthly", 0), "monthly", 12, 12)
	yearly := retentionCount(settings.Int("backup.retention.yearly", 0), "yearly", 10, 2)
	sizeSetting := settings.String("backup.retention.max_size", "10%")
	maxSize, err := backup.SizeTarget(sizeSetting, volumeSize)
	if err != nil {
		log.Printf("WARN: max_total_size: %q invalid, using default 10%%", sizeSetting)
		maxSize, err = backup.SizeTarget("10%", volumeSize)
		if err != nil {
			maxSize = 0
		}
	}
	return backup.RetentionPolicy{MaxBackups: maxBackups, KeepWeekly: weekly, KeepMonthly: monthly, KeepYearly: yearly, MaxTotalSize: maxSize}
}

func retentionCount(value int, name string, maximum, warningThreshold int) int {
	if value < 0 || value > maximum {
		log.Printf("WARN: %s: %d invalid, using default 0", name, value)
		return 0
	}
	if value > warningThreshold {
		log.Printf("WARN: %s: %d exceeds recommended %d", name, value, warningThreshold)
	}
	return value
}

func runBackupTest(args []string, backupDirectory, cacheDirectory, projectName string, output io.Writer, logger *auditlog.Logger, fallbackDirectories ...string) error {
	if len(args) > 1 {
		return errors.New("usage: --maintenance backup test [file]")
	}
	var filenames []string
	directories := []string{backupDirectory}
	for _, fallback := range fallbackDirectories {
		if fallback != "" && fallback != backupDirectory {
			directories = append(directories, fallback)
		}
	}
	if len(args) == 1 {
		filename := args[0]
		if !filepath.IsAbs(filename) {
			if filepath.Base(filename) != filename || filename == "." || filename == ".." {
				return errors.New("relative backup test file must be a name inside the backup directory")
			}
			filename = filepath.Join(backupDirectory, filename)
			if _, err := os.Stat(filename); errors.Is(err, os.ErrNotExist) {
				for _, directory := range directories[1:] {
					candidate := filepath.Join(directory, args[0])
					if _, candidateErr := os.Stat(candidate); candidateErr == nil {
						filename = candidate
						break
					}
				}
			}
		}
		filenames = []string{filename}
	} else {
		var newest time.Time
		latestDateKey := ""
		for _, directory := range directories {
			filename, err := newestFullBackup(directory, projectName)
			if err != nil {
				if errors.Is(err, os.ErrNotExist) || strings.Contains(err.Error(), "no full backup") {
					continue
				}
				return err
			}
			info, err := os.Stat(filename)
			if err != nil {
				return err
			}
			dateKey := fullBackupDateKey(filepath.Base(filename), projectName)
			if newest.IsZero() || dateKey > latestDateKey {
				latestDateKey = dateKey
				newest = info.ModTime()
				filenames = []string{filename}
			} else if dateKey == latestDateKey && info.ModTime().After(newest) {
				newest = info.ModTime()
				filenames = []string{filename}
			}
		}
		if len(filenames) == 0 {
			return errors.New("no full backup was found in either backup directory")
		}
		for _, directory := range directories {
			for _, name := range []string{projectName + "-daily.tar.gz", projectName + "-daily.tar.gz.enc", projectName + "-hourly.tar.gz", projectName + "-hourly.tar.gz.enc"} {
				candidate := filepath.Join(directory, name)
				if info, statErr := os.Lstat(candidate); statErr == nil && info.Mode().IsRegular() {
					filenames = append(filenames, candidate)
				} else if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
					return fmt.Errorf("inspect rolling backup %s: %w", name, statErr)
				}
			}
		}
	}
	environmentName := strings.ToUpper(strings.ReplaceAll(projectName, "-", "_")) + "_BACKUP_PASSWORD"
	password := os.Getenv(environmentName)
	needsPassword := false
	for _, filename := range filenames {
		needsPassword = needsPassword || strings.HasSuffix(filename, ".enc")
	}
	if needsPassword && password == "" {
		prompted, promptErr := promptBackupPassword(output, environmentName)
		if promptErr != nil {
			return promptErr
		}
		password = prompted
	}
	stageDirectory, err := createBackupStageDirectory(cacheDirectory)
	if err != nil {
		return err
	}
	defer func() {
		if err := os.RemoveAll(stageDirectory); err != nil {
			log.Printf("ERROR: remove temporary backup verification stage: %v", err)
		}
	}()
	var failures []error
	for index, filename := range filenames {
		manifest, verifyErr := backup.ExtractRestoreSet(context.Background(), filename, password, filepath.Join(stageDirectory, fmt.Sprintf("verify-%d", index)))
		if verifyErr == nil && manifest.Encrypted != strings.HasSuffix(filename, ".enc") {
			verifyErr = errors.New("backup encryption state does not match its file extension")
		}
		if verifyErr != nil {
			reason := "verification_failed"
			if strings.Contains(strings.ToLower(verifyErr.Error()), "invalid backup password") {
				reason = "password_mismatch"
			}
			if _, err := fmt.Fprintf(output, "Backup %s failed: %s\n", filepath.Base(filename), reason); err != nil {
				return errors.Join(verifyErr, err)
			}
			recordAuditEvent(nil, logger, backupAuditEvent("backup.verification_failed", "error", "failure", map[string]any{
				"filename": filepath.Base(filename), "reason": reason,
			}))
			failures = append(failures, fmt.Errorf("verify %s (%s): %w", filepath.Base(filename), reason, verifyErr))
			continue
		}
		if _, err := fmt.Fprintf(output, "Backup %s verified: %d files, checksum %s\n", filepath.Base(filename), len(manifest.Files), manifest.SHA256); err != nil {
			return err
		}
	}
	return errors.Join(failures...)
}

func fullBackupDateKey(filename, projectName string) string {
	name := strings.TrimPrefix(filename, projectName+"_backup_")
	name = strings.TrimSuffix(name, ".enc")
	name = strings.TrimSuffix(name, ".tar.gz")
	match := fullBackupNamePattern.FindStringSubmatch(name + ".tar.gz")
	if match == nil {
		return ""
	}
	return match[1]
}

func newestFullBackup(directory, projectName string) (string, error) {
	entries, err := os.ReadDir(directory)
	if err != nil {
		return "", fmt.Errorf("read backup directory: %w", err)
	}
	prefix := projectName + "_backup_"
	type candidate struct {
		path string
		date string
		mod  time.Time
	}
	var candidates []candidate
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasPrefix(entry.Name(), prefix) {
			continue
		}
		remainder := strings.TrimPrefix(entry.Name(), prefix)
		remainder = strings.TrimSuffix(remainder, ".enc")
		remainder = strings.TrimSuffix(remainder, ".tar.gz")
		match := fullBackupNamePattern.FindStringSubmatch(remainder + ".tar.gz")
		if match == nil {
			continue
		}
		modified, err := entry.Info()
		if err != nil {
			return "", fmt.Errorf("inspect backup file %s: %w", entry.Name(), err)
		}
		candidates = append(candidates, candidate{path: filepath.Join(directory, entry.Name()), date: match[1], mod: modified.ModTime()})
	}
	if len(candidates) == 0 {
		return "", errors.New("no full backup was found")
	}
	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].date != candidates[j].date {
			return candidates[i].date > candidates[j].date
		}
		return candidates[i].mod.After(candidates[j].mod)
	})
	return candidates[0].path, nil
}

func promptBackupPassword(output io.Writer, environmentName string) (string, error) {
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return "", fmt.Errorf("encrypted backup needs %s or an interactive password prompt", environmentName)
	}
	if _, err := fmt.Fprint(output, "Enter backup password: "); err != nil {
		return "", err
	}
	value, err := term.ReadPassword(int(os.Stdin.Fd()))
	_, _ = fmt.Fprintln(output)
	if err != nil {
		return "", fmt.Errorf("read backup password: %w", err)
	}
	if len(value) == 0 {
		return "", errors.New("backup password cannot be empty")
	}
	return string(value), nil
}

func createBackupStageDirectory(cacheDirectory string) (string, error) {
	if cacheDirectory == "" || !filepath.IsAbs(cacheDirectory) {
		return "", errors.New("cache directory is not configured as an absolute path")
	}
	parent := filepath.Join(cacheDirectory, "tmp")
	if info, err := os.Lstat(parent); err == nil {
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return "", errors.New("application temporary directory is not a real directory")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("inspect application temporary directory: %w", err)
	} else if err := os.MkdirAll(parent, 0700); err != nil {
		return "", fmt.Errorf("create application temporary directory: %w", err)
	}
	if err := os.Chmod(parent, 0700); err != nil {
		return "", fmt.Errorf("secure application temporary directory: %w", err)
	}
	stage, err := os.MkdirTemp(parent, "backup-")
	if err != nil {
		return "", fmt.Errorf("create backup stage: %w", err)
	}
	return stage, nil
}

func normalizedBackupDriver(driver string) string {
	switch strings.ToLower(strings.TrimSpace(driver)) {
	case "sqlite", "sqlite2", "sqlite3":
		return "sqlite"
	case "mysql", "mariadb":
		return "mysql"
	case "postgres", "postgresql":
		return "postgres"
	case "libsql", "turso":
		return "libsql"
	case "mssql", "sqlserver", "sql_server":
		return "mssql"
	default:
		return strings.ToLower(strings.TrimSpace(driver))
	}
}

func complianceModeEnabled(settings config.Values) bool {
	for _, standard := range []string{
		"gdpr", "ccpa", "hipaa", "soc2", "pci_dss", "iso27001", "fedramp", "lgpd", "pipeda", "appi", "pdpa",
	} {
		if settings.Bool("compliance."+standard, false) {
			return true
		}
	}
	return false
}

func backupAuditEvent(name, severity, result string, details map[string]any) auditlog.Event {
	return auditlog.Event{
		Name: name, Category: "backup", Severity: severity,
		Actor: auditlog.Actor{Type: "system"}, Source: "maintenance", Result: result,
		Target: map[string]any{"type": "backup", "id": "archive"}, Details: details,
	}
}
