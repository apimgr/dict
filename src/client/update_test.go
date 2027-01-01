package main

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestCLIVersionComparisonFollowsDeclaredFormats(t *testing.T) {
	for _, test := range []struct {
		current   string
		published string
		want      bool
	}{
		{current: "1.2.3", published: "1.2.4", want: true},
		{current: "2.0.0", published: "1.9.9", want: false},
		{current: "20261223093000-beta", published: "20261224093000-beta", want: true},
		{current: "1.2.2-beta", published: "1.2.3-beta", want: true},
		{current: "20261224093000-beta", published: "1.2.3-beta", want: true},
		{current: "abcdef1", published: "ABCDEF1", want: false},
		{current: "abcdef1", published: "abcdef2", want: true},
		{current: "invalid", published: "1.2.3", want: true},
	} {
		if got := cliVersionNeedsUpdate(test.current, test.published); got != test.want {
			t.Errorf("cliVersionNeedsUpdate(%q, %q) = %t, want %t", test.current, test.published, got, test.want)
		}
	}
}

func TestCLIVersionFormatRejectsInvalidSemverAndTimestamp(t *testing.T) {
	for _, value := range []string{"01.2.3", "1.02.3-beta", "20261324093000-beta", "20261232250000-beta", "abcdef"} {
		if format := clientVersionFormat(value); format != "" {
			t.Errorf("clientVersionFormat(%q) = %q, want invalid", value, format)
		}
	}
	for _, check := range []struct{ value, format string }{{"0.2.3", "stable"}, {"1.2.3-beta", "semver-beta"}, {"20261224093000-beta", "timestamp-beta"}} {
		if format := clientVersionFormat(check.value); format != check.format {
			t.Errorf("clientVersionFormat(%q) = %q, want %q", check.value, format, check.format)
		}
	}
}

func TestCLIVersionMinimumUsesComparableVersionOrder(t *testing.T) {
	for _, test := range []struct {
		current string
		minimum string
		want    bool
	}{
		{current: "1.2.3", minimum: "1.2.2", want: true},
		{current: "1.2.3", minimum: "1.2.4", want: false},
		{current: "20261224093000-beta", minimum: "20261223093000-beta", want: true},
		{current: "1.2.3-beta", minimum: "1.2.2-beta", want: true},
		{current: "20261224093000-beta", minimum: "1.2.2-beta", want: false},
		{current: "abcdef1", minimum: "abcdef1", want: true},
		{current: "abcdef1", minimum: "abcdef2", want: false},
		{current: "devel", minimum: "1.2.3", want: false},
		{current: "1.2.3", minimum: "invalid", want: true},
	} {
		if got := cliVersionMeetsMinimum(test.current, test.minimum); got != test.want {
			t.Errorf("cliVersionMeetsMinimum(%q, %q) = %t, want %t", test.current, test.minimum, got, test.want)
		}
	}
}

func TestFetchCLIDiscoveryValidatesAndFiltersReleaseMetadata(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Accept-Language"); got != "fr" {
			t.Errorf("Accept-Language = %q; want fr", got)
		}
		if r.URL.Path != "/base/api/autodiscover" {
			t.Errorf("request path = %q", r.URL.Path)
		}
		_, _ = fmt.Fprint(w, `{"ok":true,"data":{"name":"dict","cli_versions":{"linux-amd64":{"version":"1.2.3","sha256":"`+strings.Repeat("a", 64)+`"},"bad":{"version":"1.2.3","sha256":"`+strings.Repeat("a", 64)+`"},"windows-amd64":{"version":"invalid","sha256":"bad"}},"cli_min_version":"1.0.0"}}`)
	}))
	defer server.Close()
	parsed, err := url.Parse(server.URL + "/base")
	if err != nil {
		t.Fatal(err)
	}
	discovery, err := fetchCLIDiscovery(parsed, time.Second, "fr")
	if err != nil {
		t.Fatal(err)
	}
	if discovery.CLIMinVersion != "1.0.0" || len(discovery.CLIVersions) != 1 || discovery.CLIVersions["linux-amd64"].Version != "1.2.3" {
		t.Fatalf("filtered CLI discovery = %+v", discovery)
	}
}

func TestReadConfigLoadsClientAutoUpdateDefaultAndSetting(t *testing.T) {
	path := t.TempDir() + "/cli.yml"
	if err := os.WriteFile(path, []byte("update:\n  auto_install: true\n"), 0600); err != nil {
		t.Fatal(err)
	}
	config, err := readConfig(path)
	if err != nil || !config.updateAuto {
		t.Fatalf("update.auto_install = %t, err = %v", config.updateAuto, err)
	}
	if err := os.WriteFile(path, []byte("update:\n  auto_install: false\n"), 0600); err != nil {
		t.Fatal(err)
	}
	config, err = readConfig(path)
	if err != nil || config.updateAuto {
		t.Fatalf("default update.auto_install = %t, err = %v", config.updateAuto, err)
	}
}

func TestReadConfigLoadsCLIUpdateAuditLogPath(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cli.yml")
	logPath := filepath.Join(t.TempDir(), "custom-cli.log")
	if err := os.WriteFile(path, []byte("logging:\n  file: "+logPath+"\n  level: debug\n  rotate: monthly,1MB\n  retention: 3d\n"), 0600); err != nil {
		t.Fatal(err)
	}
	config, err := readConfig(path)
	if err != nil || config.logFile != logPath || config.logLevel != "debug" || config.logRotate != "monthly,1MB" || config.logKeep != "3d" {
		t.Fatalf("log settings = file:%q level:%q rotate:%q keep:%q err=%v", config.logFile, config.logLevel, config.logRotate, config.logKeep, err)
	}
}

func TestCLIUpdateLogPoliciesRotateAndFilterDiagnostics(t *testing.T) {
	for _, value := range []string{"never", "daily", "weekly,50MB", "2GB"} {
		if !validCLIRotation(value) {
			t.Errorf("valid rotation %q was rejected", value)
		}
	}
	for _, value := range []string{"", "never,2MB", "weekly,0MB", "daily,1MB,2MB"} {
		if validCLIRotation(value) {
			t.Errorf("invalid rotation %q was accepted", value)
		}
	}
	for _, value := range []string{"none", "4", "3d", "2w", "1m", "forever"} {
		if !validCLIRetention(value) {
			t.Errorf("valid retention %q was rejected", value)
		}
	}
	if cliLogSeverityAllowed("cli.update_completed", "warn") || !cliLogSeverityAllowed("cli.update_forced", "warn") || !cliLogSeverityAllowed("cli.update_checksum_invalid", "error") {
		t.Fatal("CLI log level filtering does not match event severity")
	}
	path := filepath.Join(t.TempDir(), "cli.log")
	if err := os.WriteFile(path, []byte("old log\n"), 0600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-48 * time.Hour)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
	if err := rotateCLIEventLog(path, "daily", "none", time.Now().UTC(), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("rotated active file still exists: %v", err)
	}
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil || len(entries) != 0 {
		t.Fatalf("archives after none retention = %d, err = %v", len(entries), err)
	}
}

func TestCLIUpdateAuditRejectsFieldsOutsideEventContract(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cli.log")
	secret := "raw-token-value"
	fields := map[string]any{
		"old_version": "1.2.3",
		"new_version": "1.2.4",
		"platform":    currentCLIPlatform(),
		"token":       secret,
		"path":        "/private/install/dict-cli",
	}
	var stderr strings.Builder
	if err := writeCLIUpdateAudit(path, "debug", "never", "forever", "cli.update_completed", fields, &stderr, "en"); err == nil {
		t.Fatal("CLI update audit accepted fields outside the event contract")
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("rejected audit event created a log: %v", err)
	}
	if strings.Contains(stderr.String(), secret) {
		t.Fatal("rejected audit event leaked its token value to stderr")
	}
	if err := writeCLIUpdateAudit(path, "debug", "never", "forever", "cli.update_completed", map[string]any{
		"old_version": "1.2.3",
		"new_version": "1.2.4",
	}, &stderr, "en"); err == nil {
		t.Fatal("CLI update audit accepted an incomplete event contract")
	}
}

func TestParseClientUpdateArgs(t *testing.T) {
	for _, test := range []struct {
		enabled bool
		args    []string
		want    string
		left    int
		bad     bool
	}{
		{enabled: false, args: []string{"check"}, left: 1},
		{enabled: true, args: nil, want: "yes"},
		{enabled: true, args: []string{"check"}, want: "check"},
		{enabled: true, args: []string{"yes"}, want: "yes"},
		{enabled: true, args: []string{"branch"}, bad: true},
		{enabled: true, args: []string{"check", "extra"}, bad: true},
	} {
		got, rest, err := parseClientUpdateArgs(test.enabled, test.args, "en")
		if (err != nil) != test.bad || got != test.want || len(rest) != test.left {
			t.Errorf("parseClientUpdateArgs(%t, %v) = %q, %v, %v", test.enabled, test.args, got, rest, err)
		}
	}
}

func TestParseClientUpdateArgsLocalizesInvalidAction(t *testing.T) {
	_, _, err := parseClientUpdateArgs(true, []string{"branch"}, "fr")
	if err == nil || !strings.Contains(err.Error(), "--update accepte uniquement") {
		t.Fatalf("invalid French update action error = %v", err)
	}
}

func TestCLIUpdateRequiresHTTPSBeforeStagingAndLocalizesError(t *testing.T) {
	server, err := url.Parse("http://updates.example.test")
	if err != nil {
		t.Fatal(err)
	}
	_, err = downloadAndReplaceCLI(server, "v1", "", cliRelease{
		Version: "1.2.3", SHA256: strings.Repeat("a", 64),
	}, time.Second, filepath.Join(t.TempDir(), "cli.log"), "debug", "never", "forever", &strings.Builder{}, "fr")
	if err == nil || !strings.Contains(err.Error(), "connexion HTTPS") {
		t.Fatalf("HTTP update error = %v, want localized HTTPS requirement", err)
	}
}

func TestCheckAndUpdateCLIReportsAndEnforcesPublishedMinimum(t *testing.T) {
	previousVersion, previousCommit := Version, CommitID
	Version, CommitID = "1.2.3", "unknown"
	t.Cleanup(func() { Version, CommitID = previousVersion, previousCommit })
	sha := strings.Repeat("a", 64)
	publishedVersion, minimumVersion := "1.2.4", "1.2.3"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, `{"ok":true,"data":{"name":"dict","cli_versions":{"%s":{"version":"%s","sha256":"%s"}},"cli_min_version":"%s"}}`, currentCLIPlatform(), publishedVersion, sha, minimumVersion)
	}))
	defer server.Close()
	parsed, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	var output strings.Builder
	logPath := filepath.Join(t.TempDir(), "cli.log")
	var stderr strings.Builder
	_, handled, err := checkAndUpdateCLI(parsed, "v1", "", false, "check", false, strings.NewReader(""), &output, time.Second, nil, logPath, "debug", "never", "forever", &stderr, "en")
	if err != nil || !handled || !strings.Contains(output.String(), "CLI update available: 1.2.4") {
		t.Fatalf("update check = handled %t, output %q, err %v", handled, output.String(), err)
	}
	publishedVersion, minimumVersion = "1.2.3", "1.2.4"
	_, handled, err = checkAndUpdateCLI(parsed, "v1", "", false, "", false, strings.NewReader(""), &output, time.Second, nil, logPath, "debug", "never", "forever", &stderr, "en")
	if err == nil || handled || !strings.Contains(err.Error(), "this CLI is too old") {
		t.Fatalf("minimum version result = handled %t, err %v", handled, err)
	}
	contents, readErr := os.ReadFile(logPath)
	if readErr != nil || !strings.Contains(string(contents), `"event":"cli.update_forced"`) || !strings.Contains(stderr.String(), `"event":"cli.update_forced"`) {
		t.Fatalf("forced-update audit log = %q, stderr %q, err %v", contents, stderr.String(), readErr)
	}
	info, statErr := os.Stat(logPath)
	if statErr != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("CLI audit log mode = %v, err %v", info.Mode().Perm(), statErr)
	}
}

func TestRunUpdateCheckUsesAutodiscoveryAndExitsBeforeLookup(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/autodiscover" {
			t.Errorf("unexpected request path %q", r.URL.Path)
		}
		_, _ = fmt.Fprint(w, `{"ok":true,"data":{"name":"dict","version":"1.0.0","api":{"current_version":"v1"},"cli_versions":{},"urls":[]}}`)
	}))
	defer server.Close()
	configPath := t.TempDir() + "/cli.yml"
	if err := os.WriteFile(configPath, []byte("update:\n  auto_install: false\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var output strings.Builder
	err := run([]string{"--server", server.URL, "--config", configPath, "--update", "check"}, strings.NewReader(""), &output, &strings.Builder{})
	if err != nil || !strings.Contains(output.String(), "No CLI update is available") {
		t.Fatalf("update command output = %q, err = %v", output.String(), err)
	}
}

func TestReplaceCLIBinaryCopiesBesideTargetAndPreservesMode(t *testing.T) {
	directory := t.TempDir()
	installed := filepath.Join(directory, "dict-cli")
	staged := filepath.Join(t.TempDir(), "cli.update.tmp")
	if err := os.WriteFile(installed, []byte("old binary"), 0750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(staged, []byte("new binary"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := replaceCLIBinary(staged, installed, 0750); err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(installed)
	if err != nil || string(contents) != "new binary" {
		t.Fatalf("installed binary = %q, err %v", contents, err)
	}
	info, err := os.Stat(installed)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0750 {
		t.Fatalf("installed mode = %v, want 0750", info.Mode().Perm())
	}
	if _, err := os.Stat(filepath.Join(directory, ".dict-cli.new")); !os.IsNotExist(err) {
		t.Fatalf("replacement sibling remains: %v", err)
	}
}

func TestReplaceCLIBinaryKeepsExistingTargetWhenSiblingAlreadyExists(t *testing.T) {
	directory := t.TempDir()
	installed := filepath.Join(directory, "dict-cli")
	staged := filepath.Join(t.TempDir(), "cli.update.tmp")
	if err := os.WriteFile(installed, []byte("old binary"), 0750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(staged, []byte("new binary"), 0600); err != nil {
		t.Fatal(err)
	}
	newPath := filepath.Join(directory, ".dict-cli.new")
	if err := os.WriteFile(newPath, []byte("pre-existing"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := replaceCLIBinary(staged, installed, 0750); err == nil {
		t.Fatal("replacement unexpectedly overwrote a pre-existing sibling")
	}
	contents, err := os.ReadFile(installed)
	if err != nil || string(contents) != "old binary" {
		t.Fatalf("installed binary changed on failed update = %q, err %v", contents, err)
	}
	contents, err = os.ReadFile(newPath)
	if err != nil || string(contents) != "pre-existing" {
		t.Fatalf("pre-existing sibling changed = %q, err %v", contents, err)
	}
}
