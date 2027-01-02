package app

import (
	"database/sql"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/dict/src/config"
)

func TestAppResetMatchesSpec(t *testing.T) {
	contents, err := os.ReadFile(filepath.Join("..", "..", "SPEC.md"))
	if err != nil {
		t.Fatal(err)
	}
	if enabled := appResetEnabledInSpec(string(contents)); enabled != AppReset {
		t.Fatalf("AppReset = %t but SPEC.md app_reset override = %t", AppReset, enabled)
	}
}

func TestAppResetCutoffMatchesSpec(t *testing.T) {
	ai, err := os.ReadFile(filepath.Join("..", "..", "AI.md"))
	if err != nil {
		t.Fatal(err)
	}
	spec, err := os.ReadFile(filepath.Join("..", "..", "SPEC.md"))
	if err != nil {
		t.Fatal(err)
	}
	if baseline := resetCutoffFromAI(string(ai)); AppResetBaselineCutoff != baseline {
		t.Fatalf("AppResetBaselineCutoff = %q, want AI.md cutoff %q", AppResetBaselineCutoff, baseline)
	}
	if configured := resetCutoffFromSpec(string(spec)); AppResetCutoff != configured {
		t.Fatalf("AppResetCutoff = %q, want SPEC.md reset_cutoff %q", AppResetCutoff, configured)
	}
	if floor := resetFloorFromSpec(string(spec)); AppResetFloor != floor {
		t.Fatalf("AppResetFloor = %q, want SPEC.md reset_floor %q", AppResetFloor, floor)
	}
}

func resetCutoffFromAI(contents string) string {
	const marker = "The **reset cutoff** is `"
	start := strings.Index(contents, marker)
	if start < 0 {
		return ""
	}
	value := contents[start+len(marker):]
	end := strings.IndexByte(value, '`')
	if end < 0 {
		return ""
	}
	return value[:end]
}

func resetCutoffFromSpec(contents string) string {
	return resetPolicyValueFromSpec(contents, "reset_cutoff:")
}

func resetFloorFromSpec(contents string) string {
	return resetPolicyValueFromSpec(contents, "reset_floor:")
}

func resetPolicyValueFromSpec(contents, key string) string {
	inSection := false
	for _, rawLine := range strings.Split(contents, "\n") {
		line := strings.TrimSpace(rawLine)
		if strings.HasPrefix(line, "## ") {
			inSection = line == "## App reset"
			continue
		}
		if inSection && strings.HasPrefix(line, key) {
			return strings.TrimSpace(strings.TrimPrefix(line, key))
		}
	}
	return ""
}

func TestAppSpecVersionMatchesSpecTitle(t *testing.T) {
	contents, err := os.ReadFile(filepath.Join("..", "..", "AI.md"))
	if err != nil {
		t.Fatal(err)
	}
	title := strings.SplitN(string(contents), "\n", 2)[0]
	if !strings.HasSuffix(title, SpecVersion) {
		t.Fatalf("server spec version %q does not match AI.md title %q", SpecVersion, title)
	}
}

func TestVersionIsBeforeCutoff(t *testing.T) {
	for _, test := range []struct {
		version string
		want    bool
	}{{"", true}, {"0", true}, {"202701020132", true}, {AppResetCutoff, false}, {"202701020134", false}} {
		if got := versionIsBeforeCutoff(test.version); got != test.want {
			t.Errorf("versionIsBeforeCutoff(%q) = %t, want %t", test.version, got, test.want)
		}
	}
}

func TestCurrentSpecVersionUsesReachedResetCutoff(t *testing.T) {
	before := time.Date(2027, time.January, 2, 1, 32, 59, 0, time.UTC)
	if got := resetCutoffAt(before); got != AppResetBaselineCutoff {
		t.Fatalf("active cutoff before reset cutoff = %q, want baseline %q", got, AppResetBaselineCutoff)
	}
	if got := currentSpecVersionAt(before); got != SpecVersion {
		t.Fatalf("spec version before reset cutoff = %q, want title version %q", got, SpecVersion)
	}
	cutoffTime := time.Date(2027, time.January, 2, 1, 33, 0, 0, time.UTC)
	if got := resetCutoffAt(cutoffTime); got != AppResetCutoff {
		t.Fatalf("active cutoff at reset time = %q, want %q", got, AppResetCutoff)
	}
	if got := currentSpecVersionAt(cutoffTime); got != SpecVersion {
		t.Fatalf("spec version at reset cutoff = %q, want title version %q", got, SpecVersion)
	}
}

func TestHasStoredDataRequiresAFile(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "data")
	found, err := hasStoredData(directory)
	if err != nil || found {
		t.Fatalf("missing data directory = %t, %v", found, err)
	}
	if err := os.MkdirAll(filepath.Join(directory, "db"), 0700); err != nil {
		t.Fatal(err)
	}
	found, err = hasStoredData(directory)
	if err != nil || found {
		t.Fatalf("empty data directories = %t, %v", found, err)
	}
	if err := os.WriteFile(filepath.Join(directory, "db", "server.db"), []byte("state"), 0600); err != nil {
		t.Fatal(err)
	}
	found, err = hasStoredData(directory)
	if err != nil || !found {
		t.Fatalf("data file = %t, %v", found, err)
	}
}

func TestStartupResetTreatsOperatorOnlySQLiteFileAsFirstRun(t *testing.T) {
	root := t.TempDir()
	dataDirectory := filepath.Join(root, "data")
	databaseDirectory := filepath.Join(dataDirectory, "db")
	if err := os.MkdirAll(databaseDirectory, 0700); err != nil {
		t.Fatal(err)
	}
	databasePath := filepath.Join(databaseDirectory, "server.db")
	operatorDB, err := sql.Open("sqlite", databasePath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := operatorDB.ExecContext(t.Context(), `CREATE TABLE operator_table (id INTEGER PRIMARY KEY)`); err != nil {
		_ = operatorDB.Close()
		t.Fatal(err)
	}
	if err := operatorDB.Close(); err != nil {
		t.Fatal(err)
	}
	inspection, err := inspectStartupReset(config.Paths{
		Config: filepath.Join(root, "config"), Data: dataDirectory,
		Cache: filepath.Join(root, "cache"), Log: filepath.Join(root, "log"), Backup: filepath.Join(root, "backup"),
	}, databaseDirectory, config.Defaults())
	if err != nil {
		t.Fatal(err)
	}
	if inspection.state.databaseExists || inspection.state.dataExists || inspection.state.needsReset || !inspection.state.firstRun || !inspection.state.recordSpecVersion {
		t.Fatalf("operator-only SQLite file reset state = %#v", inspection.state)
	}
}

func appResetEnabledInSpec(contents string) bool {
	inSection := false
	inFence := false
	inHTMLComment := false
	var values []bool
	for _, rawLine := range strings.Split(contents, "\n") {
		line := strings.TrimSpace(rawLine)
		if strings.HasPrefix(line, "```") {
			inFence = !inFence
			continue
		}
		if inFence {
			continue
		}
		if inHTMLComment {
			if strings.Contains(line, "-->") {
				inHTMLComment = false
			}
			continue
		}
		if strings.HasPrefix(line, "<!--") {
			if !strings.Contains(line, "-->") {
				inHTMLComment = true
			}
			continue
		}
		if strings.HasPrefix(line, "## ") {
			inSection = line == "## App reset"
			continue
		}
		if !inSection || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, found := strings.Cut(line, ":")
		if !found || strings.TrimSpace(key) != "app_reset" {
			continue
		}
		value = strings.TrimSpace(strings.Trim(strings.TrimSpace(value), "\"'"))
		parsed, err := config.ParseBool(value, false)
		if err != nil {
			return false
		}
		values = append(values, parsed)
	}
	if len(values) == 0 {
		return false
	}
	for _, value := range values[1:] {
		if value != values[0] {
			return false
		}
	}
	return values[0]
}

func TestResetInstallDirectoriesKeepsOnlySpecifiedPathsAndRemovesNestedLinks(t *testing.T) {
	root := t.TempDir()
	configDirectory := filepath.Join(root, "config")
	dataDirectory := filepath.Join(root, "data")
	logDirectory := filepath.Join(dataDirectory, "logs")
	backupDirectory := filepath.Join(dataDirectory, "backups")
	keptDirectory := filepath.Join(configDirectory, "ssl")
	for _, directory := range []string{configDirectory, dataDirectory, logDirectory, filepath.Join(logDirectory, "audit"), backupDirectory, keptDirectory} {
		if err := os.MkdirAll(directory, 0700); err != nil {
			t.Fatal(err)
		}
	}
	write := func(path, value string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(configDirectory, "server.yml"), "old settings")
	write(filepath.Join(configDirectory, "secrets.yml"), "connection settings")
	write(filepath.Join(dataDirectory, "runtime.db"), "old database")
	write(filepath.Join(logDirectory, "server.log"), "old log")
	write(filepath.Join(logDirectory, "audit.log"), "audit")
	write(filepath.Join(logDirectory, "audit.log.anchor"), "anchor")
	write(filepath.Join(logDirectory, "audit", "rotated.log"), "rotated audit")
	write(filepath.Join(backupDirectory, "backup.tar"), "backup")
	write(filepath.Join(keptDirectory, "cert.pem"), "certificate")
	target := filepath.Join(root, "outside.txt")
	write(target, "outside")
	link := filepath.Join(configDirectory, "external.yml")
	if runtime.GOOS == "windows" {
		t.Skip("symlink removal is covered on Unix")
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := resetInstallDirectories([]string{configDirectory, dataDirectory, filepath.Join(dataDirectory, "db"), filepath.Join(dataDirectory, "cache"), logDirectory, backupDirectory}, []string{
		keptDirectory,
		filepath.Join(logDirectory, "audit"),
		filepath.Join(logDirectory, "audit.log"),
		filepath.Join(logDirectory, "audit.log.anchor"),
	}, []string{filepath.Join(configDirectory, "server.yml")}); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{
		filepath.Join(configDirectory, "secrets.yml"),
		filepath.Join(dataDirectory, "runtime.db"),
		filepath.Join(logDirectory, "server.log"),
		filepath.Join(backupDirectory, "backup.tar"),
		link,
	} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Errorf("reset path %s still exists: %v", path, err)
		}
	}
	for _, path := range []string{
		filepath.Join(keptDirectory, "cert.pem"),
		filepath.Join(logDirectory, "audit.log"),
		filepath.Join(logDirectory, "audit.log.anchor"),
		filepath.Join(logDirectory, "audit", "rotated.log"),
		target,
	} {
		if _, err := os.Stat(path); err != nil {
			t.Errorf("preserved path %s is unavailable: %v", path, err)
		}
	}
}

func TestResetInstallDirectoriesPreservesLinkedAppDirectory(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "target")
	linked := filepath.Join(root, "config")
	if err := os.MkdirAll(target, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(target, "server.d"), []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, linked); err != nil {
		t.Skipf("cannot create symlink: %v", err)
	}
	serverFile := filepath.Join(linked, "server.yml")
	if err := os.WriteFile(serverFile, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := resetInstallDirectories([]string{linked}, nil, []string{serverFile}); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(linked)
	if err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("linked app path was not preserved: %v", err)
	}
	if _, err := os.Stat(filepath.Join(target, "server.d")); !os.IsNotExist(err) {
		t.Fatalf("app-owned contents were not reset: %v", err)
	}
	if _, err := os.Stat(serverFile); err != nil {
		t.Fatalf("deferred server configuration was removed: %v", err)
	}
}
