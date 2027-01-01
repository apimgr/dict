package app

import (
	"context"
	"encoding/base64"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/apimgr/dict/src/backup"
	"github.com/apimgr/dict/src/config"
	"github.com/apimgr/dict/src/database"
)

func TestRunRestoreMaintenanceAppliesVerifiedIncremental(t *testing.T) {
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
	currentConfig := filepath.Join(configDirectory, "server.yml")
	if err := os.WriteFile(currentConfig, []byte("server:\n  port: 1111\n"), 0600); err != nil {
		t.Fatal(err)
	}
	dataSource := filepath.Join(root, "source")
	if err := os.WriteFile(dataSource, []byte("base data"), 0600); err != nil {
		t.Fatal(err)
	}
	basePath := filepath.Join(backupDirectory, "dict_backup_2026-12-28.tar.gz")
	if _, err := backup.Create(context.Background(), backup.Options{Destination: basePath, Files: []backup.File{{Source: currentConfig, Path: "server.yml"}, {Source: dataSource, Path: "data/value"}}}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(currentConfig, []byte("server:\n  port: 9090\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dataSource, []byte("restored data"), 0600); err != nil {
		t.Fatal(err)
	}
	incrementalPath := filepath.Join(backupDirectory, "dict-daily.tar.gz")
	if _, err := backup.CreateIncremental(context.Background(), backup.Options{Destination: incrementalPath, Files: []backup.File{{Source: currentConfig, Path: "server.yml"}, {Source: dataSource, Path: "data/value"}}}, basePath, ""); err != nil {
		t.Fatal(err)
	}
	manager, err := config.NewManager(configDirectory, config.Defaults())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Load(); err != nil {
		t.Fatal(err)
	}
	stdin, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	oldStdin := os.Stdin
	os.Stdin = stdin
	t.Cleanup(func() {
		os.Stdin = oldStdin
		_ = stdin.Close()
		_ = writer.Close()
	})
	if _, err := io.WriteString(writer, "RESTORE "+filepath.Base(incrementalPath)+"\n"); err != nil {
		t.Fatal(err)
	}
	_ = writer.Close()
	settings := config.Defaults()
	var output strings.Builder
	err = runRestoreMaintenance([]string{"restore", incrementalPath}, database.DatabaseOptions{Driver: "sqlite"}, settings, manager, configDirectory, dataDirectory, filepath.Join(dataDirectory, "db"), cacheDirectory, backupDirectory, filepath.Join(root, "log"), true, "", &output, nil)
	if err != nil {
		t.Fatalf("restore failed: %v; output: %s", err, output.String())
	}
	configBytes, err := os.ReadFile(currentConfig)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(configBytes), "9090") {
		t.Fatalf("restored config = %s", configBytes)
	}
	dataBytes, err := os.ReadFile(filepath.Join(dataDirectory, "value"))
	if err != nil || string(dataBytes) != "restored data" {
		t.Fatalf("restored data = %q, error = %v", dataBytes, err)
	}
	if !strings.Contains(output.String(), "Restored and verified backup") {
		t.Fatalf("restore output = %q", output.String())
	}
}

func TestRunRestoreMaintenanceSetsNewEncryptedBackupPassword(t *testing.T) {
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
	key := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	serverConfig := filepath.Join(root, "server.yml")
	secretConfig := filepath.Join(root, "secrets.yml")
	if err := os.WriteFile(serverConfig, []byte("backup:\n  encryption:\n    enabled: true\n    password: ''\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secretConfig, []byte("security:\n  encryption_key: "+key+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	archivePath := filepath.Join(backupDirectory, "dict_backup_2026-12-28.tar.gz.enc")
	if _, err := backup.Create(context.Background(), backup.Options{
		Destination: archivePath, EncryptionPassword: "archive-password",
		Files: []backup.File{{Source: serverConfig, Path: "server.yml"}, {Source: secretConfig, Path: "secrets.yml"}},
	}); err != nil {
		t.Fatal(err)
	}
	manager, err := config.NewManager(configDirectory, config.Defaults())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Load(); err != nil {
		t.Fatal(err)
	}
	stdin, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	oldStdin := os.Stdin
	os.Stdin = stdin
	t.Cleanup(func() {
		os.Stdin = oldStdin
		_ = stdin.Close()
		_ = writer.Close()
	})
	if _, err := io.WriteString(writer, "RESTORE "+filepath.Base(archivePath)+"\n"); err != nil {
		t.Fatal(err)
	}
	_ = writer.Close()
	environmentName := strings.ToUpper(strings.ReplaceAll(projectNameFromExecutable(os.Args[0]), "-", "_")) + "_BACKUP_PASSWORD"
	t.Setenv(environmentName, "archive-password")
	t.Setenv(environmentName+"_NEW", "new-scheduled-password")
	var output strings.Builder
	if err := runRestoreMaintenance([]string{"restore", archivePath}, database.DatabaseOptions{Driver: "sqlite"}, config.Defaults(), manager, configDirectory, dataDirectory, filepath.Join(dataDirectory, "db"), cacheDirectory, backupDirectory, filepath.Join(root, "log"), true, "", &output, nil); err != nil {
		t.Fatalf("restore failed: %v; output: %s", err, output.String())
	}
	restoredSettings, err := manager.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got := config.Values(restoredSettings).String("backup.encryption.password", ""); got != "new-scheduled-password" {
		t.Fatalf("restored backup password = %q", got)
	}
	secretBytes, err := os.ReadFile(filepath.Join(configDirectory, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(secretBytes), "new-scheduled-password") || !strings.Contains(string(secretBytes), "enc:v1:") {
		t.Fatalf("new backup password is not encrypted at rest: %s", secretBytes)
	}
}

func TestSnapshotRestoreTargetsRollsBackExistingAndNewFiles(t *testing.T) {
	root := t.TempDir()
	configDirectory := filepath.Join(root, "config")
	dataDirectory := filepath.Join(root, "data")
	databaseDirectory := filepath.Join(root, "db")
	rollbackDirectory := filepath.Join(root, "rollback")
	if err := os.MkdirAll(configDirectory, 0700); err != nil {
		t.Fatal(err)
	}
	originalConfig := filepath.Join(configDirectory, "server.yml")
	if err := os.WriteFile(originalConfig, []byte("original config"), 0640); err != nil {
		t.Fatal(err)
	}
	manifest := backup.Manifest{Files: []backup.FileRecord{{Path: "server.yml"}, {Path: "data/new-file"}}}
	snapshots, err := snapshotRestoreTargets(rollbackDirectory, configDirectory, dataDirectory, databaseDirectory, "sqlite", manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(originalConfig, []byte("changed config"), 0600); err != nil {
		t.Fatal(err)
	}
	newFile := filepath.Join(dataDirectory, "new-file")
	if err := os.MkdirAll(filepath.Dir(newFile), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(newFile, []byte("new data"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := rollbackRestoreTargets(snapshots); err != nil {
		t.Fatal(err)
	}
	content, err := os.ReadFile(originalConfig)
	if err != nil || string(content) != "original config" {
		t.Fatalf("restored config = %q, error = %v", content, err)
	}
	info, err := os.Stat(originalConfig)
	if err != nil || info.Mode().Perm() != 0640 {
		t.Fatalf("restored config mode = %v, error = %v", info, err)
	}
	if _, err := os.Lstat(newFile); !os.IsNotExist(err) {
		t.Fatalf("new restore file remains, error = %v", err)
	}
}
