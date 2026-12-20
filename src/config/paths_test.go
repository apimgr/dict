package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestResolvePathsUsesFlagThenEnvironment(t *testing.T) {
	root := t.TempDir()
	flagConfig := filepath.Join(root, "flag-config")
	for name, value := range map[string]string{
		"CONFIG_DIR": filepath.Join(root, "env-config"),
		"DATA_DIR":   filepath.Join(root, "env-data"),
		"CACHE_DIR":  filepath.Join(root, "env-cache"),
		"LOG_DIR":    filepath.Join(root, "env-log"),
		"BACKUP_DIR": filepath.Join(root, "env-backup"),
		"PID_FILE":   filepath.Join(root, "env-pid", "dict.pid"),
	} {
		t.Setenv(name, value)
	}
	paths, err := ResolvePaths(PathOptions{Config: flagConfig})
	if err != nil {
		t.Fatal(err)
	}
	if paths.Config != flagConfig {
		t.Fatalf("flag config path = %q, want %q", paths.Config, flagConfig)
	}
	if paths.Data != filepath.Join(root, "env-data") {
		t.Fatalf("data path = %q", paths.Data)
	}
	if paths.PID != filepath.Join(root, "env-pid", "dict.pid") {
		t.Fatalf("PID path = %q", paths.PID)
	}
}

func TestEnsurePathsCreatesPrivateConfigurationAndRuntimeDirectories(t *testing.T) {
	root := t.TempDir()
	paths := Paths{
		Config: filepath.Join(root, "config"), Data: filepath.Join(root, "data"),
		Cache: filepath.Join(root, "cache"), Log: filepath.Join(root, "log"),
		Backup: filepath.Join(root, "backup"), PID: filepath.Join(root, "run", "dict.pid"),
	}
	if err := paths.Ensure(); err != nil {
		t.Fatal(err)
	}
	for path, expected := range map[string]os.FileMode{
		paths.Config: 0700, paths.Data: 0700, paths.Cache: 0700,
		paths.Log: 0700, paths.Backup: 0700, filepath.Dir(paths.PID): 0700,
	} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != expected {
			t.Errorf("mode on %s = %04o, want %04o", path, got, expected)
		}
	}
}

func TestWindowsPathsSeparateRoamingConfigFromLocalRuntimeData(t *testing.T) {
	paths := windowsPaths(false, `C:\ProgramData`, `C:\Users\reader\AppData\Roaming`, `C:\Users\reader\AppData\Local`, `C:\Users\reader`)
	if got, want := paths.Config, filepath.Join(`C:\Users\reader\AppData\Roaming`, "apimgr", "dict"); got != want {
		t.Errorf("config path = %q, want %q", got, want)
	}
	data := filepath.Join(`C:\Users\reader\AppData\Local`, "apimgr", "dict")
	for label, pair := range map[string][2]string{
		"data":   {paths.Data, data},
		"cache":  {paths.Cache, filepath.Join(data, "cache")},
		"log":    {paths.Log, filepath.Join(data, "logs")},
		"backup": {paths.Backup, filepath.Join(`C:\Users\reader\AppData\Local`, "Backups", "apimgr", "dict")},
	} {
		if pair[0] != pair[1] {
			t.Errorf("%s path = %q, want %q", label, pair[0], pair[1])
		}
	}

	system := windowsPaths(true, `C:\ProgramData`, `C:\Users\reader\AppData\Roaming`, `C:\Users\reader\AppData\Local`, `C:\Users\reader`)
	if got, want := system.Config, filepath.Join(`C:\ProgramData`, "apimgr", "dict", "config"); got != want {
		t.Errorf("system config path = %q, want %q", got, want)
	}
	if got, want := system.Backup, filepath.Join(`C:\ProgramData`, "Backups", "apimgr", "dict"); got != want {
		t.Errorf("system backup path = %q, want %q", got, want)
	}
}

func TestSafePathRejectsTraversalAndNormalizesIdentifiers(t *testing.T) {
	for _, input := range []string{"../admin", "server/../secret", "a..b", "."} {
		if _, err := SafePath(input); err == nil {
			t.Errorf("SafePath(%q) accepted traversal", input)
		}
	}
	if _, err := SafePath("a..b"); err != ErrPathTraversal {
		t.Fatalf("SafePath embedded traversal error = %v", err)
	}
	for input, want := range map[string]string{"/my//admin/": "my/admin", "///": ""} {
		got, err := SafePath(input)
		if err != nil || got != want {
			t.Errorf("SafePath(%q) = %q, %v; want %q, nil", input, got, err, want)
		}
	}
	if _, err := SafePath("/Admin"); err == nil {
		t.Fatal("SafePath accepted uppercase identifier")
	}
}

func TestSafeResourcePathPreservesFileNamesAndRejectsTraversal(t *testing.T) {
	for input, want := range map[string]string{"/css/Main_2024.css": "css/Main_2024.css", "report..pdf": "report..pdf"} {
		got, err := SafeResourcePath(input)
		if err != nil || got != want {
			t.Errorf("SafeResourcePath(%q) = %q, %v; want %q, nil", input, got, err, want)
		}
	}
	for _, input := range []string{"../secret", ".hidden", `dir\\file`, ""} {
		if _, err := SafeResourcePath(input); err == nil {
			t.Errorf("SafeResourcePath(%q) accepted invalid path", input)
		}
	}
}

func TestSafeFilePathStaysUnderBaseDirectory(t *testing.T) {
	base := t.TempDir()
	got, err := SafeFilePath(base, "css/main.css")
	if err != nil || got != filepath.Join(base, "css", "main.css") {
		t.Fatalf("SafeFilePath = %q, %v", got, err)
	}
	if _, err := SafeFilePath(base, "../outside"); err == nil {
		t.Fatal("SafeFilePath accepted traversal")
	}
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(base, "linked")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if _, err := SafeFilePath(base, "linked/outside.txt"); err == nil {
		t.Fatal("SafeFilePath accepted a symlink escape")
	}
	if err := os.Symlink(filepath.Join(outside, "not-created"), filepath.Join(base, "dangling")); err != nil {
		t.Skipf("dangling symlink unavailable: %v", err)
	}
	if _, err := SafeFilePath(base, "dangling/later-created.txt"); err == nil {
		t.Fatal("SafeFilePath accepted a dangling symlink escape")
	}
}
