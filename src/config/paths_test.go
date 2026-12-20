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
