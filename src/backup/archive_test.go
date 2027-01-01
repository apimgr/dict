package backup

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCreateAndVerifyArchive(t *testing.T) {
	root := t.TempDir()
	source := filepath.Join(root, "server.yml")
	if err := os.WriteFile(source, []byte("server:\n  port: 8080\n"), 0600); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(root, "backup.tar.gz")
	manifest, err := Create(context.Background(), Options{
		Destination:  archive,
		AppVersion:   "1.2.3",
		SourceDriver: "sqlite",
		Files:        []File{{Source: source, Path: "server.yml"}},
	})
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if manifest.SHA256 == "" || len(manifest.Files) != 1 {
		t.Fatalf("manifest = %#v", manifest)
	}
	verified, err := Verify(context.Background(), archive, "")
	if err != nil {
		t.Fatalf("Verify() error = %v", err)
	}
	if verified.SHA256 != manifest.SHA256 {
		t.Fatalf("verified checksum = %q, want %q", verified.SHA256, manifest.SHA256)
	}
}

func TestVerifyRejectsCorruptArchive(t *testing.T) {
	archive := filepath.Join(t.TempDir(), "backup.tar.gz")
	if err := os.WriteFile(archive, []byte("not a gzip archive"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(context.Background(), archive, ""); err == nil {
		t.Fatal("Verify() accepted a corrupt archive")
	}
}

func TestEncryptedBackupRequiresCorrectPassword(t *testing.T) {
	root := t.TempDir()
	source := filepath.Join(root, "secrets.yml")
	if err := os.WriteFile(source, []byte("token: secret\n"), 0600); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(root, "backup.tar.gz.enc")
	_, err := Create(context.Background(), Options{
		Destination:        archive,
		AppVersion:         "1.2.3",
		SourceDriver:       "sqlite",
		EncryptionPassword: "correct horse battery staple",
		Files:              []File{{Source: source, Path: "secrets.yml"}},
	})
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if _, err := Verify(context.Background(), archive, "wrong password"); err == nil {
		t.Fatal("Verify() accepted a wrong password")
	}
	manifest, err := Verify(context.Background(), archive, "correct horse battery staple")
	if err != nil {
		t.Fatalf("Verify() with correct password error = %v", err)
	}
	if !manifest.Encrypted {
		t.Fatal("encrypted archive manifest is not marked encrypted")
	}
}

func TestCreateRejectsUnsafeAndDuplicateArchivePaths(t *testing.T) {
	root := t.TempDir()
	source := filepath.Join(root, "server.yml")
	if err := os.WriteFile(source, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, paths := range [][]string{{"../escape"}, {"server.yml", "server.yml"}} {
		files := make([]File, 0, len(paths))
		for _, name := range paths {
			files = append(files, File{Source: source, Path: name})
		}
		_, err := Create(context.Background(), Options{Destination: filepath.Join(root, "backup.tar.gz"), Files: files})
		if err == nil {
			t.Fatalf("Create() accepted archive paths %v", paths)
		}
	}
}

func TestCreateRedactsBackupAndServerPasswordsFromSecretsCopy(t *testing.T) {
	root := t.TempDir()
	source := filepath.Join(root, "secrets.yml")
	content := "server:\n  token: operator-token\nbackup:\n  encryption:\n    password: scheduled-password\nemail:\n  username: operator\n"
	if err := os.WriteFile(source, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(root, "backup.tar.gz")
	if _, err := Create(context.Background(), Options{
		Destination: archive,
		Files:       []File{{Source: source, Path: "secrets.yml"}},
	}); err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	archived, err := readEntry(archive, "secrets.yml")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(archived), "operator-token") || strings.Contains(string(archived), "scheduled-password") {
		t.Fatalf("secrets copy retained a protected value: %s", archived)
	}
	if !strings.Contains(string(archived), "username: operator") {
		t.Fatalf("secrets copy dropped unrelated settings: %s", archived)
	}
}

func TestExtractVerifiesAndWritesRegularFiles(t *testing.T) {
	root := t.TempDir()
	source := filepath.Join(root, "source.txt")
	if err := os.WriteFile(source, []byte("restore me"), 0600); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(root, "backup.tar.gz")
	if _, err := Create(context.Background(), Options{
		Destination: archive,
		Files:       []File{{Source: source, Path: "nested/restore.txt"}},
	}); err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	destination := filepath.Join(root, "extract")
	if _, err := Extract(context.Background(), archive, "", destination); err != nil {
		t.Fatalf("Extract() error = %v", err)
	}
	content, err := os.ReadFile(filepath.Join(destination, "nested", "restore.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if string(content) != "restore me" {
		t.Fatalf("extracted content = %q", content)
	}
}

func TestExtractRejectsSymlinkParents(t *testing.T) {
	root := t.TempDir()
	source := filepath.Join(root, "source.txt")
	if err := os.WriteFile(source, []byte("restore me"), 0600); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(root, "backup.tar.gz")
	if _, err := Create(context.Background(), Options{
		Destination: archive,
		Files:       []File{{Source: source, Path: "nested/restore.txt"}},
	}); err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	destination := filepath.Join(root, "extract")
	outside := filepath.Join(root, "outside")
	if err := os.Mkdir(destination, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(outside, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(destination, "nested")); err != nil {
		t.Skipf("symlink setup is unavailable: %v", err)
	}
	if _, err := Extract(context.Background(), archive, "", destination); err == nil {
		t.Fatal("Extract() accepted a symlink parent")
	}
	if _, err := os.Lstat(filepath.Join(outside, "restore.txt")); !os.IsNotExist(err) {
		t.Fatalf("extraction wrote through symlink, lstat error = %v", err)
	}
}

func TestCreateIncrementalAndExtractRestoreSet(t *testing.T) {
	root := t.TempDir()
	baseFile := filepath.Join(root, "base-data")
	removedFile := filepath.Join(root, "removed-data")
	if err := os.WriteFile(baseFile, []byte("before"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(removedFile, []byte("remove"), 0600); err != nil {
		t.Fatal(err)
	}
	baseArchive := filepath.Join(root, "app_backup_2026-12-28.tar.gz")
	base, err := Create(context.Background(), Options{
		Destination: baseArchive,
		CreatedAt:   time.Date(2026, 12, 28, 2, 0, 0, 0, time.UTC),
		Files: []File{
			{Source: baseFile, Path: "data/value"},
			{Source: removedFile, Path: "data/removed"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(baseFile, []byte("after"), 0600); err != nil {
		t.Fatal(err)
	}
	incrementalPath := filepath.Join(root, "app-daily.tar.gz")
	incremental, err := CreateIncremental(context.Background(), Options{
		Destination: incrementalPath,
		CreatedAt:   time.Date(2026, 12, 29, 2, 0, 0, 0, time.UTC),
		Files:       []File{{Source: baseFile, Path: "data/value"}},
	}, baseArchive, "")
	if err != nil {
		t.Fatal(err)
	}
	if incremental.Type != "incremental" || incremental.BaseBackup != filepath.Base(baseArchive) || incremental.BaseSHA256 != base.SHA256 {
		t.Fatalf("incremental metadata = %#v", incremental)
	}
	if len(incremental.Files) != 1 || len(incremental.Deleted) != 1 || incremental.Deleted[0] != "data/removed" {
		t.Fatalf("incremental changes = files %#v, deleted %#v", incremental.Files, incremental.Deleted)
	}
	restored := filepath.Join(root, "restored")
	if _, err := ExtractRestoreSet(context.Background(), incrementalPath, "", restored); err != nil {
		t.Fatal(err)
	}
	value, err := os.ReadFile(filepath.Join(restored, "data", "value"))
	if err != nil || string(value) != "after" {
		t.Fatalf("restored value %q, err %v", value, err)
	}
	if _, err := os.Lstat(filepath.Join(restored, "data", "removed")); !os.IsNotExist(err) {
		t.Fatalf("deleted file remains or cannot be inspected: %v", err)
	}
}

func TestCreateIncrementalEmptyChangeSet(t *testing.T) {
	root := t.TempDir()
	source := filepath.Join(root, "data")
	if err := os.WriteFile(source, []byte("same"), 0600); err != nil {
		t.Fatal(err)
	}
	basePath := filepath.Join(root, "app_backup_2026-12-28.tar.gz")
	if _, err := Create(context.Background(), Options{Destination: basePath, Files: []File{{Source: source, Path: "data"}}}); err != nil {
		t.Fatal(err)
	}
	incrementalPath := filepath.Join(root, "app-daily.tar.gz")
	manifest, err := CreateIncremental(context.Background(), Options{Destination: incrementalPath, Files: []File{{Source: source, Path: "data"}}}, basePath, "")
	if err != nil {
		t.Fatal(err)
	}
	if manifest.Type != "incremental" || len(manifest.Files) != 0 {
		t.Fatalf("empty incremental manifest = %#v", manifest)
	}
}

func TestExtractRestoreSetEnforcesLimitsBeforeWriting(t *testing.T) {
	root := t.TempDir()
	source := filepath.Join(root, "source")
	if err := os.WriteFile(source, []byte("oversized"), 0600); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(root, "backup.tar.gz")
	if _, err := Create(context.Background(), Options{Destination: archive, Files: []File{{Source: source, Path: "large"}}}); err != nil {
		t.Fatal(err)
	}
	destination := filepath.Join(root, "restore")
	_, err := ExtractRestoreSetWithLimits(context.Background(), archive, "", destination, Limits{
		MaxArchiveSize: 1 << 20, MaxExpandedSize: 4, MaxFiles: 10, MaxPathLength: 100,
	})
	if err == nil || !strings.Contains(err.Error(), "ERR_RESTORE_LIMIT") {
		t.Fatalf("restore limit error = %v", err)
	}
	if _, statErr := os.Lstat(destination); !os.IsNotExist(statErr) {
		t.Fatalf("restore destination was created before limit check: %v", statErr)
	}
}

func readEntry(filename, wanted string) ([]byte, error) {
	file, err := os.Open(filename)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	gz, err := gzip.NewReader(file)
	if err != nil {
		return nil, err
	}
	defer func() { _ = gz.Close() }()
	reader := tar.NewReader(gz)
	for {
		header, err := reader.Next()
		if err != nil {
			return nil, err
		}
		if header.Name == wanted {
			return io.ReadAll(reader)
		}
	}
}
