package config

import (
	"bytes"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strings"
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

func TestEnsurePathsCreatesTraversableSystemConfigParent(t *testing.T) {
	parent := filepath.Join(t.TempDir(), "etc-apimgr")
	paths := Paths{
		Config: filepath.Join(parent, "dict"), Data: filepath.Join(parent, "data"),
		Cache: filepath.Join(parent, "cache"), Log: filepath.Join(parent, "log"),
		Backup: filepath.Join(parent, "backup"), System: true,
	}
	if err := paths.Ensure(); err != nil {
		t.Fatal(err)
	}
	parentInfo, err := os.Stat(parent)
	if err != nil {
		t.Fatal(err)
	}
	if got := parentInfo.Mode().Perm(); got != 0755 {
		t.Fatalf("system config parent mode = %04o, want 0755", got)
	}
	configInfo, err := os.Stat(paths.Config)
	if err != nil {
		t.Fatal(err)
	}
	if got := configInfo.Mode().Perm(); got != 0700 {
		t.Fatalf("private config mode = %04o, want 0700", got)
	}
}

func TestEnsureSystemConfigParentIsTraversableBeforePrivilegeDrop(t *testing.T) {
	root := filepath.Join(t.TempDir(), "system-config")
	paths := Paths{
		Config: filepath.Join(root, "dict"), Data: filepath.Join(root, "data"),
		Cache: filepath.Join(root, "cache"), Log: filepath.Join(root, "log"),
		Backup: filepath.Join(root, "backup"), System: true,
	}
	if err := paths.Ensure(); err != nil {
		t.Fatal(err)
	}
	parentInfo, err := os.Stat(root)
	if err != nil {
		t.Fatal(err)
	}
	if got := parentInfo.Mode().Perm(); got != 0755 {
		t.Fatalf("system config parent mode = %04o, want 0755", got)
	}
	configInfo, err := os.Stat(paths.Config)
	if err != nil {
		t.Fatal(err)
	}
	if got := configInfo.Mode().Perm(); got != 0700 {
		t.Fatalf("private config mode = %04o, want 0700", got)
	}
}

func TestEnsureSystemOrganizationParentRepairsServiceTraversalMode(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("repairing a root-owned system parent requires root")
	}
	parent := filepath.Join(t.TempDir(), "apimgr")
	if err := os.Mkdir(parent, 0750); err != nil {
		t.Fatal(err)
	}
	if err := ensureSystemOrganizationDirectory(parent); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(parent)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0755 {
		t.Fatalf("system organization parent mode = %04o, want 0755", got)
	}
}

func TestEnsureSystemPathParentsRepairsOnlyDefaultOrganizationDirectories(t *testing.T) {
	root := t.TempDir()
	defaults := PathOptions{
		Config: filepath.Join(root, "etc", "apimgr", "dict"),
		Data:   filepath.Join(root, "var", "lib", "apimgr", "dict"),
		Cache:  filepath.Join(root, "var", "cache", "apimgr", "dict"),
		Log:    filepath.Join(root, "var", "log", "apimgr", "dict"),
		Backup: filepath.Join(root, "mnt", "Backups", "apimgr", "dict"),
		PID:    filepath.Join(root, "var", "run", "apimgr", "dict", "dict.pid"),
	}
	organizationParents := []string{
		filepath.Dir(defaults.Config), filepath.Dir(defaults.Data),
		filepath.Dir(defaults.Cache), filepath.Dir(defaults.Log),
		filepath.Dir(filepath.Dir(defaults.PID)),
	}
	for _, parent := range organizationParents {
		if err := os.MkdirAll(parent, 0750); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(parent, 0750); err != nil {
			t.Fatal(err)
		}
	}
	backupParent := filepath.Dir(defaults.Backup)
	if err := os.MkdirAll(backupParent, 0750); err != nil {
		t.Fatal(err)
	}
	paths := Paths{
		Config: defaults.Config, Data: defaults.Data, Cache: defaults.Cache,
		Log: defaults.Log, Backup: defaults.Backup, PID: defaults.PID, System: true,
	}
	if err := ensureSystemPathParentsForDefaults(paths, defaults); err != nil {
		t.Fatal(err)
	}
	for _, parent := range organizationParents {
		info, err := os.Stat(parent)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != 0755 {
			t.Errorf("system organization parent mode on %s = %04o, want 0755", parent, got)
		}
	}
	backupInfo, err := os.Stat(backupParent)
	if err != nil {
		t.Fatal(err)
	}
	if got := backupInfo.Mode().Perm(); got != 0750 {
		t.Fatalf("system backup parent mode = %04o, want unchanged 0750", got)
	}
}

func TestEnsurePathsCreatesDanglingRuntimeDirectorySymlinkTarget(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating a directory symlink may require Windows developer mode")
	}
	root := t.TempDir()
	paths := Paths{
		Config: filepath.Join(root, "config"), Data: filepath.Join(root, "data"),
		Cache: filepath.Join(root, "cache"), Log: filepath.Join(root, "log-link"),
		Backup: filepath.Join(root, "backup"),
	}
	target := filepath.Join(root, "external", "log")
	if err := os.Symlink(target, paths.Log); err != nil {
		t.Fatal(err)
	}
	if err := paths.Ensure(); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if !info.IsDir() || info.Mode().Perm() != 0700 {
		t.Fatalf("resolved log target = mode %04o, directory %t; want mode 0700 directory", info.Mode().Perm(), info.IsDir())
	}
}

func TestEnsureDirectoryLogsCreationAndModeRepair(t *testing.T) {
	var output bytes.Buffer
	original := log.Writer()
	log.SetOutput(&output)
	t.Cleanup(func() { log.SetOutput(original) })

	path := filepath.Join(t.TempDir(), "runtime")
	if err := ensureDirectory(path, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0777); err != nil {
		t.Fatal(err)
	}
	if err := ensureDirectory(path, 0700); err != nil {
		t.Fatal(err)
	}
	logged := output.String()
	for _, expected := range []string{"INFO: created directory", "INFO: repaired directory mode", "0777 to 0700"} {
		if !strings.Contains(logged, expected) {
			t.Errorf("directory setup log does not contain %q: %s", expected, logged)
		}
	}
}

func TestEnsurePrivateTreesRepairModesAndDoNotFollowNestedSymlinks(t *testing.T) {
	root := t.TempDir()
	paths := Paths{
		Config: filepath.Join(root, "config"), Data: filepath.Join(root, "data"),
		Cache: filepath.Join(root, "cache"), Log: filepath.Join(root, "log"),
		Backup: filepath.Join(root, "backup"),
	}
	assets := filepath.Join(paths.Data, "assets")
	if err := os.MkdirAll(filepath.Join(paths.Data, "tor", "site"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(assets, "nested"), 0755); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(assets, "nested", "image.bin")
	if err := os.WriteFile(file, []byte("asset"), 0644); err != nil {
		t.Fatal(err)
	}
	external := filepath.Join(root, "external")
	if err := os.Mkdir(external, 0755); err != nil {
		t.Fatal(err)
	}
	linked := filepath.Join(assets, "linked")
	if err := os.Symlink(external, linked); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("symlink creation unavailable: %v", err)
		}
		t.Fatal(err)
	}
	if err := paths.Ensure(); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{assets, filepath.Join(assets, "nested"), file, filepath.Join(paths.Data, "tor", "site")} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		want := os.FileMode(0600)
		if info.IsDir() {
			want = 0700
		}
		if got := info.Mode().Perm(); got != want {
			t.Errorf("mode on %s = %04o, want %04o", path, got, want)
		}
	}
	if info, err := os.Stat(external); err != nil || info.Mode().Perm() != 0755 {
		t.Errorf("nested symlink target changed: info=%v err=%v", info, err)
	}
}

func TestEnforceConfigPrivateRepairsFilesBeforeLoadWithoutFollowingDropinSymlinks(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	dropins := filepath.Join(configDir, "server.d")
	if err := os.MkdirAll(dropins, 0755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"server.yml", "secrets.yml", "10-site.yaml"} {
		parent := configDir
		if name == "10-site.yaml" {
			parent = dropins
		}
		if err := os.WriteFile(filepath.Join(parent, name), []byte("key: value\n"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	external := filepath.Join(root, "external.yml")
	if err := os.WriteFile(external, []byte("key: value\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(external, filepath.Join(dropins, "20-linked.yml")); err != nil {
		t.Fatal(err)
	}
	if err := EnforceConfigPrivate(configDir); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{configDir, dropins, filepath.Join(configDir, "server.yml"), filepath.Join(configDir, "secrets.yml"), filepath.Join(dropins, "10-site.yaml")} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		want := os.FileMode(0600)
		if info.IsDir() {
			want = 0700
		}
		if got := info.Mode().Perm(); got != want {
			t.Errorf("mode on %s = %04o, want %04o", path, got, want)
		}
	}
	if info, err := os.Stat(external); err != nil || info.Mode().Perm() != 0644 {
		t.Errorf("external drop-in target changed: info=%v err=%v", info, err)
	}
}

func TestEnforceConfigPrivateRejectsWrongTypeConfigFile(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "config")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(path, "server.yml"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := EnforceConfigPrivate(path); err == nil {
		t.Fatal("expected directory at server.yml to be rejected")
	}
}

func TestEnforceConfigPrivateCreatesDanglingDirectoryTarget(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	if err := os.Mkdir(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	linkedDropins := filepath.Join(configDir, "server.d")
	targetDropins := filepath.Join(root, "external", "dropins")
	if err := os.Symlink(targetDropins, linkedDropins); err != nil {
		t.Fatal(err)
	}
	linkedConfig := filepath.Join(configDir, "server.yml")
	if err := os.Symlink(filepath.Join(root, "external", "server.yml"), linkedConfig); err != nil {
		t.Fatal(err)
	}
	if err := EnforceConfigPrivate(configDir); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(targetDropins)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0700 {
		t.Errorf("dangling directory target mode = %04o, want 0700", got)
	}
	if _, err := os.Lstat(linkedConfig); err != nil {
		t.Errorf("dangling configuration file link was removed: %v", err)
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

func TestBSDSystemPathDefaultsUseBSDLocations(t *testing.T) {
	paths := bsdPaths(true, "/home/operator")
	want := PathOptions{
		Config: "/usr/local/etc/apimgr/dict", Data: "/var/db/apimgr/dict",
		Cache: "/var/cache/apimgr/dict", Log: "/var/log/apimgr/dict",
		Backup: "/var/backups/apimgr/dict", PID: "/var/run/apimgr/dict/dict.pid",
	}
	if paths != want {
		t.Fatalf("BSD system paths = %#v, want %#v", paths, want)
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
