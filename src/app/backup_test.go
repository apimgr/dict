package app

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/dict/src/backup"
	"github.com/apimgr/dict/src/config"
	"github.com/apimgr/dict/src/database"
)

func TestRunBackupMaintenanceCreatesAndTestsFullBackup(t *testing.T) {
	root := t.TempDir()
	configDirectory := filepath.Join(root, "config")
	dataDirectory := filepath.Join(root, "data")
	cacheDirectory := filepath.Join(root, "cache")
	backupDirectory := filepath.Join(root, "backup")
	for _, directory := range []string{configDirectory, dataDirectory, cacheDirectory, backupDirectory} {
		if err := os.MkdirAll(directory, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(configDirectory, "server.yml"), []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDirectory, "secrets.yml"), []byte("backup:\n  encryption:\n    password: scheduled-secret\n"), 0600); err != nil {
		t.Fatal(err)
	}
	store, err := database.OpenSQLite(filepath.Join(dataDirectory, "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	if err := store.SetSecret(context.Background(), "backup_test", "app-secret-value"); err != nil {
		t.Fatal(err)
	}
	settings := config.Defaults()
	var output strings.Builder
	if err := runBackupMaintenance([]string{"backup"}, store, settings, configDirectory, dataDirectory, cacheDirectory, backupDirectory, &output, nil); err != nil {
		t.Fatalf("backup command error = %v", err)
	}
	if !strings.Contains(output.String(), "Backup created and verified:") {
		t.Fatalf("backup output = %q", output.String())
	}
	output.Reset()
	if err := runBackupTest(nil, backupDirectory, cacheDirectory, projectNameFromExecutable(os.Args[0]), &output, nil); err != nil {
		t.Fatalf("backup test command error = %v", err)
	}
	if !strings.Contains(output.String(), "verified:") {
		t.Fatalf("backup test output = %q", output.String())
	}
	entries, err := os.ReadDir(filepath.Join(cacheDirectory, "tmp"))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("temporary backup staging was not cleaned: %v", entries)
	}
}

func TestBackupTestChecksDefaultFullAndRollingIncremental(t *testing.T) {
	root := t.TempDir()
	backupDirectory := filepath.Join(root, "backup")
	cacheDirectory := filepath.Join(root, "cache")
	if err := os.MkdirAll(backupDirectory, 0700); err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(root, "source")
	if err := os.WriteFile(source, []byte("before"), 0600); err != nil {
		t.Fatal(err)
	}
	basePath := filepath.Join(backupDirectory, "dict_backup_2026-12-28.tar.gz")
	if _, err := backup.Create(context.Background(), backup.Options{Destination: basePath, Files: []backup.File{{Source: source, Path: "data/value"}}}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(source, []byte("after"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := backup.CreateIncremental(context.Background(), backup.Options{
		Destination: filepath.Join(backupDirectory, "dict-daily.tar.gz"),
		Files:       []backup.File{{Source: source, Path: "data/value"}},
	}, basePath, ""); err != nil {
		t.Fatal(err)
	}
	var output strings.Builder
	if err := runBackupTest(nil, backupDirectory, cacheDirectory, "dict", &output, nil); err != nil {
		t.Fatalf("backup test failed: %v; output: %s", err, output.String())
	}
	for _, name := range []string{"dict_backup_2026-12-28.tar.gz", "dict-daily.tar.gz"} {
		if !strings.Contains(output.String(), name+" verified:") {
			t.Fatalf("default backup test omitted %s: %s", name, output.String())
		}
	}
}

func TestScheduledDailyBackupCreatesIncrementalBeforeNewFull(t *testing.T) {
	previousVolumeSpace := backupVolumeSpace
	backupVolumeSpace = func(string) (int64, int64, error) {
		return 1 << 40, 1 << 39, nil
	}
	t.Cleanup(func() { backupVolumeSpace = previousVolumeSpace })

	root := t.TempDir()
	configDirectory := filepath.Join(root, "config")
	dataDirectory := filepath.Join(root, "data")
	cacheDirectory := filepath.Join(root, "cache")
	backupDirectory := filepath.Join(root, "backup")
	for _, directory := range []string{configDirectory, dataDirectory, cacheDirectory, backupDirectory} {
		if err := os.MkdirAll(directory, 0700); err != nil {
			t.Fatal(err)
		}
	}
	configPath := filepath.Join(configDirectory, "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  port: 8080\n"), 0600); err != nil {
		t.Fatal(err)
	}
	store, err := database.OpenSQLite(filepath.Join(dataDirectory, "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	settings := config.Defaults()
	if err := runScheduledBackup(context.Background(), store, settings, configDirectory, dataDirectory, cacheDirectory, backupDirectory, "dict", false, nil); err != nil {
		t.Fatalf("first scheduled backup: %v", err)
	}
	entries, err := os.ReadDir(backupDirectory)
	if err != nil || backupArchiveCount(backupDirectory, "dict") != 1 {
		t.Fatalf("first run entries = %v, error = %v", entries, err)
	}
	basePath, err := newestFullBackup(backupDirectory, "dict")
	if err != nil {
		t.Fatalf("find first full backup: %v", err)
	}
	if err := os.WriteFile(configPath, []byte("server:\n  port: 9090\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := runScheduledBackup(context.Background(), store, settings, configDirectory, dataDirectory, cacheDirectory, backupDirectory, "dict", false, nil); err != nil {
		t.Fatalf("second scheduled backup: %v", err)
	}
	incrementalPath := filepath.Join(backupDirectory, "dict-daily.tar.gz")
	incremental, err := backup.Verify(context.Background(), incrementalPath, "")
	if err != nil {
		t.Fatal(err)
	}
	if incremental.Type != "incremental" || incremental.BaseBackup != filepath.Base(basePath) {
		t.Fatalf("daily incremental manifest = %#v", incremental)
	}
	entries, err = os.ReadDir(backupDirectory)
	if err != nil {
		t.Fatal(err)
	}
	fullCount := 0
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), "dict_backup_") {
			fullCount++
		}
	}
	if fullCount != 2 {
		t.Fatalf("scheduled full count = %d, entries: %v", fullCount, entries)
	}
}

func TestCheckBackupDiskSpaceRejectsFullVolume(t *testing.T) {
	previousVolumeSpace := backupVolumeSpace
	backupVolumeSpace = func(string) (int64, int64, error) {
		return 100, 5, nil
	}
	t.Cleanup(func() { backupVolumeSpace = previousVolumeSpace })

	err := checkBackupDiskSpace(nil, config.Defaults(), t.TempDir(), "dict", nil)
	if err == nil || !strings.Contains(err.Error(), "backup.skipped_disk_full") {
		t.Fatalf("full volume error = %v, want backup.skipped_disk_full", err)
	}
}

func TestRunBackupMaintenanceBlocksUnencryptedComplianceBackup(t *testing.T) {
	settings := config.Defaults()
	settings["compliance"] = map[string]any{"hipaa": true}
	settings["backup"] = map[string]any{
		"encryption": map[string]any{"password": ""},
	}
	root := t.TempDir()
	store, err := database.OpenSQLite(filepath.Join(root, "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	err = runBackupMaintenance([]string{"backup"}, store, settings, root, root, filepath.Join(root, "cache"), filepath.Join(root, "backup"), &strings.Builder{}, nil)
	if err == nil || !strings.Contains(err.Error(), "backup.encryption.password") {
		t.Fatalf("compliance backup error = %v", err)
	}
}

func TestRunBackupMaintenanceEncryptsAndAcceptsEnvironmentPassword(t *testing.T) {
	root := t.TempDir()
	configDirectory := filepath.Join(root, "config")
	dataDirectory := filepath.Join(root, "data")
	cacheDirectory := filepath.Join(root, "cache")
	backupDirectory := filepath.Join(root, "backup")
	for _, directory := range []string{configDirectory, dataDirectory, cacheDirectory, backupDirectory} {
		if err := os.MkdirAll(directory, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(configDirectory, "server.yml"), []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	store, err := database.OpenSQLite(filepath.Join(dataDirectory, "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	settings := config.Defaults()
	settings["backup"] = map[string]any{
		"dir": "", "encryption": map[string]any{"enabled": true, "password": "archive password"},
		"retention": map[string]any{"max_backups": 1, "keep_weekly": 0, "keep_monthly": 0, "keep_yearly": 0, "max_total_size": "10%"},
	}
	var output strings.Builder
	if err := runBackupMaintenance([]string{"backup"}, store, settings, configDirectory, dataDirectory, cacheDirectory, backupDirectory, &output, nil); err != nil {
		t.Fatalf("encrypted backup command error = %v", err)
	}
	entries, err := os.ReadDir(backupDirectory)
	if err != nil {
		t.Fatal(err)
	}
	var archiveName string
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".tar.gz.enc") {
			archiveName = entry.Name()
			break
		}
	}
	if archiveName == "" {
		t.Fatalf("encrypted backup entries = %v", entries)
	}
	t.Setenv("DICT_BACKUP_PASSWORD", "archive password")
	output.Reset()
	if err := runBackupTest([]string{archiveName}, backupDirectory, cacheDirectory, "dict", &output, nil); err != nil {
		t.Fatalf("encrypted backup test error = %v", err)
	}
}

func TestReferencedBackupTLSFilesAreSelectedByConfiguration(t *testing.T) {
	root := t.TempDir()
	configDirectory := filepath.Join(root, "config")
	sslDirectory := filepath.Join(configDirectory, "ssl")
	if err := os.MkdirAll(sslDirectory, 0700); err != nil {
		t.Fatal(err)
	}
	caPath := filepath.Join(sslDirectory, "cache-ca.pem")
	if err := os.WriteFile(caPath, []byte("ca"), 0600); err != nil {
		t.Fatal(err)
	}
	externalCert := filepath.Join(root, "external.pem")
	if err := os.WriteFile(externalCert, []byte("certificate"), 0600); err != nil {
		t.Fatal(err)
	}
	settings := config.Defaults()
	cacheSettings, _ := settings["cache"].(map[string]any)
	cacheSettings["tls_ca"] = "cache-ca.pem"
	sslSettings, _ := settings["ssl"].(map[string]any)
	sslSettings["cert"] = externalCert
	files, err := appendReferencedBackupTLSFiles(nil, settings, configDirectory)
	if err != nil {
		t.Fatalf("appendReferencedBackupTLSFiles() error = %v", err)
	}
	got := make(map[string]string, len(files))
	for _, file := range files {
		got[file.Path] = file.Source
	}
	if got["ssl/cache-ca.pem"] != caPath || got["ssl-external/cert"] != externalCert || len(got) != 2 {
		t.Fatalf("selected TLS files = %#v", got)
	}
}

func TestChooseBackupDirectoryUsesFallbackAndSyncsVerifiedFiles(t *testing.T) {
	root := t.TempDir()
	dataDirectory := filepath.Join(root, "data")
	if err := os.MkdirAll(dataDirectory, 0700); err != nil {
		t.Fatal(err)
	}
	primary := filepath.Join(root, "primary")
	if err := os.WriteFile(primary, []byte("not a directory"), 0600); err != nil {
		t.Fatal(err)
	}
	selected, fallback, err := chooseBackupDirectory(primary, dataDirectory, "dict")
	if err != nil {
		t.Fatalf("chooseBackupDirectory() error = %v", err)
	}
	if selected != fallback {
		t.Fatalf("selected directory = %q, fallback = %q", selected, fallback)
	}
	archive := filepath.Join(fallback, "dict_backup_2026-12-29.tar.gz")
	if err := os.WriteFile(archive, []byte("verified archive bytes"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := recordBackupDirectory(dataDirectory, primary, fallback, "dict"); err != nil {
		t.Fatalf("recordBackupDirectory() error = %v", err)
	}
	restoredPrimary := filepath.Join(root, "restored-primary")
	if err := os.MkdirAll(restoredPrimary, 0700); err != nil {
		t.Fatal(err)
	}
	if err := syncFallbackBackups(fallback, restoredPrimary, "dict"); err != nil {
		t.Fatalf("syncFallbackBackups() error = %v", err)
	}
	if _, err := os.Stat(archive); !os.IsNotExist(err) {
		t.Fatalf("fallback archive remains after successful sync: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(restoredPrimary, filepath.Base(archive)))
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "verified archive bytes" {
		t.Fatalf("synced archive = %q", data)
	}
}

func TestBackupTestFindsFullBackupInFallbackDirectory(t *testing.T) {
	root := t.TempDir()
	primary := filepath.Join(root, "primary")
	fallback := filepath.Join(root, "data", "backup")
	cacheDirectory := filepath.Join(root, "cache")
	for _, directory := range []string{primary, fallback, cacheDirectory} {
		if err := os.MkdirAll(directory, 0700); err != nil {
			t.Fatal(err)
		}
	}
	source := filepath.Join(root, "source")
	if err := os.WriteFile(source, []byte("fallback backup contents"), 0600); err != nil {
		t.Fatal(err)
	}
	archivePath := filepath.Join(fallback, "dict_backup_2026-12-29.tar.gz")
	if _, err := backup.Create(context.Background(), backup.Options{Destination: archivePath, Files: []backup.File{{Source: source, Path: "data/value"}}}); err != nil {
		t.Fatal(err)
	}
	var output strings.Builder
	if err := runBackupTest(nil, primary, cacheDirectory, "dict", &output, nil, fallback); err != nil {
		t.Fatalf("runBackupTest() error = %v", err)
	}
	if !strings.Contains(output.String(), "dict_backup_2026-12-29.tar.gz verified:") {
		t.Fatalf("backup test output = %q", output.String())
	}
}

func TestConfiguredBackupRetentionUsesDefaultsForInvalidValues(t *testing.T) {
	settings := config.Values{
		"backup": map[string]any{"retention": map[string]any{
			"daily": 0, "weekly": -1, "monthly": 2, "yearly": 1, "max_size": "not-a-size",
		}},
	}
	policy := configuredBackupRetention(settings, 1<<30)
	if policy.MaxBackups != 1 || policy.KeepWeekly != 0 || policy.KeepMonthly != 2 || policy.KeepYearly != 1 || policy.MaxTotalSize != 1<<30/10 {
		t.Fatalf("configured retention = %#v", policy)
	}
}

func TestSweepStaleBackupStagingLeavesValidAndRecentFiles(t *testing.T) {
	directory := t.TempDir()
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	staleStage := filepath.Join(directory, ".dict-daily-abcd.tmp")
	recentStage := filepath.Join(directory, ".dict-hourly-efgh.tmp")
	validArchive := filepath.Join(directory, "dict_backup_2026-12-28.tar.gz")
	staleVerification := filepath.Join(directory, ".backup-verify-stale")
	for _, path := range []string{staleStage, recentStage, validArchive} {
		if err := os.WriteFile(path, []byte("data"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(staleVerification, 0700); err != nil {
		t.Fatal(err)
	}
	staleTime := now.Add(-staleBackupStageAge - time.Minute)
	if err := os.Chtimes(staleStage, staleTime, staleTime); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(staleVerification, staleTime, staleTime); err != nil {
		t.Fatal(err)
	}
	if err := sweepStaleBackupStaging(directory, "dict", now); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{staleStage, staleVerification} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatalf("stale staging path %s remains: %v", path, err)
		}
	}
	for _, path := range []string{recentStage, validArchive} {
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("recent staging or valid archive %s was removed: %v", path, err)
		}
	}
}
