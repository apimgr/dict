package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	auditlog "github.com/apimgr/dict/src/audit"
	"github.com/apimgr/dict/src/config"
	"github.com/apimgr/dict/src/database"
	"github.com/apimgr/dict/src/notify"
	"github.com/apimgr/dict/src/svcmgr"
)

type updateRoundTripFunc func(*http.Request) (*http.Response, error)

func (roundTrip updateRoundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return roundTrip(request)
}

type updateEmailCapture struct {
	message notify.EmailMessage
}

func TestFinalizeOwnedServerUpdateAfterReadiness(t *testing.T) {
	installDirectory := t.TempDir()
	dataDirectory := t.TempDir()
	if err := os.Chmod(dataDirectory, 0700); err != nil {
		t.Fatal(err)
	}
	updateDirectory := filepath.Join(dataDirectory, "update")
	if err := os.Mkdir(updateDirectory, 0700); err != nil {
		t.Fatal(err)
	}
	currentPath := filepath.Join(installDirectory, "dict")
	if err := os.WriteFile(currentPath, []byte("candidate"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(currentPath+".previous", []byte("previous"), 0700); err != nil {
		t.Fatal(err)
	}
	record := pendingServerUpdate{
		PreviousVersion: "1.2.3", AttemptedVersion: "1.2.4",
		InstallPath: currentPath, Attempt: "1.2.4",
	}
	if err := writePendingServerUpdate(currentPath+".update-pending.json", record); err != nil {
		t.Fatal(err)
	}
	if err := writeServerUpdateReadyMarker(dataDirectory, record.AttemptedVersion); err != nil {
		t.Fatal(err)
	}
	auditLogger, err := auditlog.Open(filepath.Join(t.TempDir(), "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	if err := finalizeOwnedServerUpdate(currentPath, dataDirectory, record.AttemptedVersion, false, auditLogger); err != nil {
		t.Fatalf("finalize owned ready update: %v", err)
	}
	for _, path := range []string{currentPath + ".previous", currentPath + ".update-pending.json", filepath.Join(updateDirectory, "1.2.4.ready")} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("finalized update state remains at %s: %v", path, err)
		}
	}
}

func TestPerUserUpdateRollbackDoesNotRepeatStartupRecovery(t *testing.T) {
	currentPath := filepath.Join(t.TempDir(), "dict")
	cause := errors.New("candidate was not ready")
	err := rollbackPerUserServerUpdate(context.Background(), svcmgr.Systemd, currentPath, currentPath+".previous", t.TempDir(), "1000", pendingServerUpdate{AttemptedVersion: "1.2.4"}, nil, "readiness", cause)
	if err == nil || !strings.Contains(err.Error(), "startup recovery cleared pending state") {
		t.Fatalf("rollback after completed startup recovery = %v", err)
	}
}

func (capture *updateEmailCapture) Send(_ context.Context, message notify.EmailMessage) error {
	capture.message = message
	return nil
}

func TestSelectServerUpdateUsesChannelOrderingAndPerReleaseDeferral(t *testing.T) {
	now := time.Date(2026, time.December, 25, 12, 0, 0, 0, time.UTC)
	releases := []serverRelease{
		{TagName: "v1.2.4", Published: now.Add(-5 * 24 * time.Hour)},
		{TagName: "1.2.3", Published: now.Add(-40 * 24 * time.Hour)},
		{TagName: "1.2.5-beta", Published: now.Add(-24 * time.Hour), Prerelease: true},
	}
	latest, available, err := selectServerUpdate("1.2.2", "1798177736", "stable", 30, true, now, releases)
	if err != nil || !available || latest != "1.2.3" {
		t.Fatalf("deferred scheduled stable selection = %q, %t, %v; want eligible 1.2.3", latest, available, err)
	}
	latest, available, err = selectServerUpdate("1.2.2", "1798177736", "stable", 30, false, now, releases)
	if err != nil || !available || latest != "v1.2.4" {
		t.Fatalf("manual stable selection = %q, %t, %v; want v1.2.4", latest, available, err)
	}
	latest, available, err = selectServerUpdate("1.2.2", fmt.Sprint(now.Add(-100*24*time.Hour).Unix()), "beta", 30, false, now, releases)
	if err != nil || !available || latest != "1.2.5-beta" {
		t.Fatalf("beta selection = %q, %t, %v; want newest published beta", latest, available, err)
	}
}

func TestConfiguredUpdateDeferDaysUsesSharedDurationGrammar(t *testing.T) {
	for _, test := range []struct {
		value any
		want  int
	}{
		{value: 7, want: 7},
		{value: "2mo", want: 60},
		{value: "36h", want: 2},
		{value: "invalid", want: 0},
	} {
		settings := config.Values{"update": map[string]any{"defer": test.value}}
		if got := configuredUpdateDeferDays(settings); got != test.want {
			t.Errorf("configuredUpdateDeferDays(%#v) = %d, want %d", test.value, got, test.want)
		}
	}
}

func TestSelectServerUpdateUsesSemverAndDoesNotMarkCurrentReleaseAvailable(t *testing.T) {
	now := time.Date(2026, time.December, 25, 12, 0, 0, 0, time.UTC)
	releases := []serverRelease{
		{TagName: "v1.2.10", Published: now.Add(-24 * time.Hour)},
		{TagName: "v1.2.9", Published: now.Add(-time.Hour)},
	}
	latest, available, err := selectServerUpdate("1.2.9", "1798177736", "stable", 0, false, now, releases)
	if err != nil || !available || latest != "v1.2.10" {
		t.Fatalf("stable version ordering = %q, %t, %v; want v1.2.10", latest, available, err)
	}
	latest, available, err = selectServerUpdate("1.2.10", "1798177736", "stable", 0, false, now, releases)
	if err != nil || available || latest != "1.2.10" {
		t.Fatalf("current stable selection = %q, %t, %v; want current version", latest, available, err)
	}
}

func TestWaitForServerUpdateReady(t *testing.T) {
	dataDirectory := t.TempDir()
	if err := os.Mkdir(filepath.Join(dataDirectory, "update"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := writeServerUpdateReadyMarker(dataDirectory, "1.2.4"); err != nil {
		t.Fatalf("write ready marker: %v", err)
	}
	if err := waitForServerUpdateReady(context.Background(), dataDirectory, "1.2.4", currentStagedUpdateOwner(), time.Second); err != nil {
		t.Fatalf("wait for matching ready marker: %v", err)
	}
}

func TestWaitForServerUpdateReadyTimesOut(t *testing.T) {
	dataDirectory := t.TempDir()
	if err := os.Mkdir(filepath.Join(dataDirectory, "update"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := waitForServerUpdateReady(context.Background(), dataDirectory, "1.2.4", currentStagedUpdateOwner(), time.Millisecond); err == nil {
		t.Fatal("wait succeeded without a ready marker")
	}
}

func TestSelectServerUpdateBetaTieAndDevelDeferralRules(t *testing.T) {
	now := time.Date(2026, time.December, 25, 12, 0, 0, 0, time.UTC)
	stableTime := now.Add(-48 * time.Hour)
	tied := []serverRelease{
		{TagName: "v2.0.0", Published: stableTime},
		{TagName: "20261224000000-beta", Published: stableTime, Prerelease: true},
	}
	latest, available, err := selectServerUpdate("1.0.0", "1798177736", "beta", 0, false, now, tied)
	if err != nil || !available || latest != "v2.0.0" {
		t.Fatalf("beta publication tie = %q, %t, %v; want stable tie winner", latest, available, err)
	}
	devel := []serverRelease{{TagName: "devel", Published: now.Add(-30 * time.Minute)}}
	latest, available, err = selectServerUpdate("abcdef0", fmt.Sprint(now.Add(-time.Hour).Unix()), "devel", 365, true, now, devel)
	if err != nil || available || latest != "abcdef0" {
		t.Fatalf("recent rolling devel = %q, %t, %v; want current", latest, available, err)
	}
	devel[0].Published = now.Add(2 * time.Hour)
	latest, available, err = selectServerUpdate("abcdef0", fmt.Sprint(now.Add(-2*time.Hour).Unix()), "devel", 365, true, now, devel)
	if err != nil || !available || latest != "devel" {
		t.Fatalf("devel ignores deferral and checks build age = %q, %t, %v", latest, available, err)
	}
	if got := canonicalServerUpdateChannel("development"); got != "devel" {
		t.Fatalf("development update alias = %q, want devel", got)
	}
}

func TestFetchServerReleasesValidatesHTTPAndJSON(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Query().Get("per_page") != "100" || request.URL.Query().Get("page") != "1" {
			t.Errorf("release API query = %q", request.URL.RawQuery)
		}
		if request.Header.Get("Accept") != "application/vnd.github+json" {
			t.Errorf("release API Accept header = %q", request.Header.Get("Accept"))
		}
		_, _ = writer.Write([]byte(`[{"tag_name":"1.2.3","published_at":"2026-12-01T00:00:00Z"}]`))
	}))
	defer server.Close()
	releases, err := fetchServerReleasesFrom(context.Background(), server.Client(), server.URL+"/releases")
	if err != nil || len(releases) != 1 || releases[0].TagName != "1.2.3" {
		t.Fatalf("fetched releases = %#v, %v", releases, err)
	}
	invalid := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.WriteHeader(http.StatusForbidden)
		_, _ = writer.Write([]byte("rate limited"))
	}))
	defer invalid.Close()
	if _, err := fetchServerReleasesFrom(context.Background(), invalid.Client(), invalid.URL); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("non-success release response error = %v", err)
	}
	missing := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.WriteHeader(http.StatusNotFound)
	}))
	defer missing.Close()
	if releases, err := fetchServerReleasesFrom(context.Background(), missing.Client(), missing.URL); err != nil || len(releases) != 0 {
		t.Fatalf("missing release endpoint = %#v, %v; want no release available", releases, err)
	}
}

func TestParseServerReleaseVersionRejectsNonStrictStableTags(t *testing.T) {
	for _, tag := range []string{"1.2", "1.2.3.4", "01.2.3", "1.2.3+meta", "1.2.3-rc1", "20261224000000-beta-extra", " v1.2.3", "vdevel", "v20261224000000-beta"} {
		if _, ok := parseServerReleaseVersion(tag); ok {
			t.Errorf("invalid release tag %q was accepted", tag)
		}
	}
	for _, tag := range []string{"v1.2.3", "V1.2.3", "1.2.3-beta", "20261224000000-beta", "devel"} {
		if _, ok := parseServerReleaseVersion(tag); !ok {
			t.Errorf("valid release tag %q was rejected", tag)
		}
	}
}

func TestScheduledUpdateCheckPersistsOnlySuccessfulReleaseChecks(t *testing.T) {
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	settings := config.Defaults()
	settings["update"].(map[string]any)["branch"] = "stable"
	now := time.Date(2026, time.December, 25, 12, 0, 0, 0, time.UTC)
	releases := []serverRelease{{TagName: "1.2.4", Published: now.Add(-48 * time.Hour)}}
	if err := runUpdateCheckForVersion(context.Background(), store, settings, now, releases, "1.2.3", fmt.Sprint(now.Add(-7*24*time.Hour).Unix()), true); err != nil {
		t.Fatalf("run successful update check: %v", err)
	}
	result, err := store.LoadUpdateCheckResult(context.Background())
	if err != nil || result == nil || result.Channel != "stable" || result.CurrentVersion != "1.2.3" || result.LatestVersion != "1.2.4" || !result.Available || result.CheckedAt != now.Unix() {
		t.Fatalf("persisted update result = %#v, %v", result, err)
	}
	if err := runUpdateCheckForVersion(context.Background(), store, settings, now.Add(time.Hour), []serverRelease{{TagName: "invalid", Published: now}}, "1.2.3", fmt.Sprint(now.Add(-7*24*time.Hour).Unix()), true); err == nil {
		t.Fatal("release parsing failure was accepted")
	}
	unchanged, err := store.LoadUpdateCheckResult(context.Background())
	if err != nil || unchanged == nil || unchanged.LatestVersion != result.LatestVersion || unchanged.CheckedAt != result.CheckedAt {
		t.Fatalf("failed check replaced the prior successful result: %#v, %v", unchanged, err)
	}
}

func TestScheduledUpdateCheckPersistsResultWhenAutoInstallIsSkipped(t *testing.T) {
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	settings := config.Defaults()
	settings["update"].(map[string]any)["auto_install"] = true
	now := time.Date(2026, time.December, 25, 12, 0, 0, 0, time.UTC)
	releases := []serverRelease{{TagName: "1.2.4", Published: now.Add(-48 * time.Hour)}}
	if err := runUpdateCheckForVersion(context.Background(), store, settings, now, releases, "1.2.3", fmt.Sprint(now.Add(-7*24*time.Hour).Unix()), true); err != nil {
		t.Fatalf("successful update check with auto-install enabled: %v", err)
	}
	result, err := store.LoadUpdateCheckResult(context.Background())
	if err != nil || result == nil || !result.Available || result.LatestVersion != "1.2.4" {
		t.Fatalf("successful release check was not persisted before install error: %#v, %v", result, err)
	}
}

func TestCanAutoInstallServerUpdateRequiresNonWindowsElevatedStart(t *testing.T) {
	for _, test := range []struct {
		goos            string
		startedElevated bool
		want            bool
	}{
		{goos: "linux", startedElevated: true, want: true},
		{goos: "linux", startedElevated: false, want: false},
		{goos: "windows", startedElevated: true, want: false},
	} {
		if got := canAutoInstallServerUpdate(test.goos, test.startedElevated); got != test.want {
			t.Errorf("canAutoInstallServerUpdate(%q, %t) = %t, want %t", test.goos, test.startedElevated, got, test.want)
		}
	}
}

func TestServerUpdateManualCommandExplainsElevation(t *testing.T) {
	userCommand := serverUpdateManualCommand("linux", false)
	if !strings.HasPrefix(userCommand, "sudo ") || !strings.Contains(userCommand, "system install") || !strings.Contains(userCommand, "per-user install") {
		t.Errorf("non-elevated Unix manual command = %q", userCommand)
	}
	windowsCommand := serverUpdateManualCommand("windows", false)
	if !strings.Contains(windowsCommand, "--update yes") || !strings.Contains(windowsCommand, "elevated prompt") {
		t.Errorf("Windows manual command = %q", windowsCommand)
	}
}

func TestStageServerReleaseVerifiesAndWritesBinaryBeforeVersionSelector(t *testing.T) {
	binary := []byte("release binary bytes")
	digest := sha256.Sum256(binary)
	assetName := "dict-" + runtime.GOOS + "-" + runtime.GOARCH
	if runtime.GOOS == "windows" {
		assetName += ".exe"
	}
	checksum := hex.EncodeToString(digest[:]) + "  " + assetName + "\n"
	client := &http.Client{Transport: updateRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		body := checksum
		if strings.HasSuffix(request.URL.Path, "/binary") {
			body = string(binary)
		}
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body)), Request: request}, nil
	})}
	dataDirectory := t.TempDir()
	release := serverRelease{TagName: "1.2.4", Assets: []serverReleaseAsset{
		{Name: assetName, BrowserDownloadURL: "https://github.com/apimgr/dict/releases/download/1.2.4/binary"},
		{Name: "sha256.txt", BrowserDownloadURL: "https://github.com/apimgr/dict/releases/download/1.2.4/sha256.txt"},
	}}
	if err := stageServerRelease(context.Background(), client, release, dataDirectory); err != nil {
		t.Fatalf("stage verified release: %v", err)
	}
	updateDirectory := filepath.Join(dataDirectory, "update")
	if got, err := os.ReadFile(filepath.Join(updateDirectory, "dict.new")); err != nil || string(got) != string(binary) {
		t.Fatalf("staged binary = %q, %v", got, err)
	}
	if got, err := os.ReadFile(filepath.Join(updateDirectory, "dict.new.version")); err != nil || string(got) != "1.2.4\n" {
		t.Fatalf("staged version = %q, %v", got, err)
	}
	if err := os.WriteFile(filepath.Join(updateDirectory, "dict.new.sha256"), []byte("stale checksum\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := stageServerRelease(context.Background(), client, release, dataDirectory); err != nil {
		t.Fatalf("replace the prior staged release: %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(updateDirectory, "dict.new.sha256")); err != nil || !strings.Contains(string(got), assetName) {
		t.Fatalf("staged checksum = %q, %v", got, err)
	}
}

func TestStageServerReleaseRefusesNonFileStagingEntry(t *testing.T) {
	updateDirectory := filepath.Join(t.TempDir(), "update")
	if err := os.MkdirAll(updateDirectory, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(updateDirectory, "dict.new"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := removePriorStagedRelease(filepath.Join(updateDirectory, "dict.new")); err == nil {
		t.Fatal("directory at staged binary path was removed")
	}
}

func TestStageServerReleaseRejectsChecksumMismatch(t *testing.T) {
	assetName := "dict-" + runtime.GOOS + "-" + runtime.GOARCH
	if runtime.GOOS == "windows" {
		assetName += ".exe"
	}
	client := &http.Client{Transport: updateRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		body := "0000000000000000000000000000000000000000000000000000000000000000  " + assetName + "\n"
		if strings.HasSuffix(request.URL.Path, "/binary") {
			body = "unexpected"
		}
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body)), Request: request}, nil
	})}
	release := serverRelease{TagName: "1.2.4", Assets: []serverReleaseAsset{
		{Name: assetName, BrowserDownloadURL: "https://github.com/apimgr/dict/releases/download/1.2.4/binary"},
		{Name: "sha256.txt", BrowserDownloadURL: "https://github.com/apimgr/dict/releases/download/1.2.4/sha256.txt"},
	}}
	if err := stageServerRelease(context.Background(), client, release, t.TempDir()); err == nil || !strings.Contains(err.Error(), "checksum") {
		t.Fatalf("checksum mismatch error = %v", err)
	}
}

func TestProtectStagedServerReleaseVerifiesOfficialChecksum(t *testing.T) {
	binaryContents := []byte("official server release bytes")
	digest := sha256.Sum256(binaryContents)
	assetName := "dict-" + runtime.GOOS + "-" + runtime.GOARCH
	if runtime.GOOS == "windows" {
		assetName += ".exe"
	}
	checksum := hex.EncodeToString(digest[:]) + "  " + assetName + "\n"
	releaseBody := fmt.Sprintf(`[{"tag_name":"1.2.4","published_at":"2026-12-25T12:00:00Z","assets":[{"name":%q,"browser_download_url":"https://github.com/apimgr/dict/releases/download/1.2.4/binary"},{"name":"sha256.txt","browser_download_url":"https://github.com/apimgr/dict/releases/download/1.2.4/sha256.txt"}]}]`, assetName)
	client := &http.Client{Transport: updateRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		body := binaryContents
		if request.URL.Host == "api.github.com" {
			body = []byte(releaseBody)
		} else if strings.HasSuffix(request.URL.Path, "/sha256.txt") {
			body = []byte(checksum)
		}
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(body)), Request: request}, nil
	})}
	dataDirectory := t.TempDir()
	updateDirectory := filepath.Join(dataDirectory, "update")
	if err := os.Mkdir(updateDirectory, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(updateDirectory, "dict.new"), binaryContents, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(updateDirectory, "dict.new.version"), []byte("1.2.4\n"), 0600); err != nil {
		t.Fatal(err)
	}
	installDirectory := t.TempDir()
	protectedPath, version, err := protectStagedServerRelease(
		context.Background(), client, "https://api.github.com/repos/apimgr/dict/releases", dataDirectory,
		installDirectory, currentStagedUpdateOwner(), "stable", "1.2.3", "1798177736",
	)
	if err != nil || version != "1.2.4" {
		t.Fatalf("protected release = %q, %q, %v", protectedPath, version, err)
	}
	defer func() { _ = os.Remove(protectedPath) }()
	if got, err := os.ReadFile(protectedPath); err != nil || !bytes.Equal(got, binaryContents) {
		t.Fatalf("protected release bytes = %q, %v", got, err)
	}
	info, err := os.Stat(protectedPath)
	if err != nil || info.Mode().Perm() != 0700 {
		t.Fatalf("protected release mode = %v, %v", info, err)
	}
	if _, err := os.Stat(filepath.Join(updateDirectory, "dict.new")); err != nil {
		t.Fatalf("successful protection removed staged release: %v", err)
	}
}

func TestProtectStagedServerReleaseFailsClosedAndCleansStaging(t *testing.T) {
	binaryContents := []byte("tampered server release bytes")
	assetName := "dict-" + runtime.GOOS + "-" + runtime.GOARCH
	if runtime.GOOS == "windows" {
		assetName += ".exe"
	}
	checksum := strings.Repeat("0", sha256.Size*2) + "  " + assetName + "\n"
	releaseBody := `[{"tag_name":"1.2.4","published_at":"2026-12-25T12:00:00Z","assets":[{"name":"sha256.txt","browser_download_url":"https://github.com/apimgr/dict/releases/download/1.2.4/sha256.txt"}]}]`
	client := &http.Client{Transport: updateRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		body := binaryContents
		if request.URL.Host == "api.github.com" {
			body = []byte(releaseBody)
		} else if strings.HasSuffix(request.URL.Path, "/sha256.txt") {
			body = []byte(checksum)
		}
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(body)), Request: request}, nil
	})}
	dataDirectory := t.TempDir()
	updateDirectory := filepath.Join(dataDirectory, "update")
	if err := os.Mkdir(updateDirectory, 0700); err != nil {
		t.Fatal(err)
	}
	for name, contents := range map[string][]byte{
		"dict.new": binaryContents, "dict.new.sha256": []byte("informational only\n"), "dict.new.version": []byte("1.2.4\n"),
	} {
		if err := os.WriteFile(filepath.Join(updateDirectory, name), contents, 0600); err != nil {
			t.Fatal(err)
		}
	}
	installDirectory := t.TempDir()
	if protectedPath, version, err := protectStagedServerRelease(
		context.Background(), client, "https://api.github.com/repos/apimgr/dict/releases", dataDirectory,
		installDirectory, currentStagedUpdateOwner(), "stable", "1.2.3", "1798177736",
	); err == nil || protectedPath != "" || version != "" {
		t.Fatalf("tampered release protection = %q, %q, %v", protectedPath, version, err)
	}
	for _, name := range []string{"dict.new", "dict.new.sha256", "dict.new.version"} {
		if _, err := os.Lstat(filepath.Join(updateDirectory, name)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("failed protection retained staged %s: %v", name, err)
		}
	}
	entries, err := os.ReadDir(installDirectory)
	if err != nil || len(entries) != 0 {
		t.Fatalf("failed protection retained protected copies: %#v, %v", entries, err)
	}
}

func TestApplyStagedServerReleaseKeepsOldBinaryAndAuditsVerificationFailure(t *testing.T) {
	binaryContents := []byte("tampered staged server")
	assetName := "dict-" + runtime.GOOS + "-" + runtime.GOARCH
	if runtime.GOOS == "windows" {
		assetName += ".exe"
	}
	releaseBody := fmt.Sprintf(`[{"tag_name":"1.2.4","published_at":"2026-12-25T12:00:00Z","assets":[{"name":%q,"browser_download_url":"https://github.com/apimgr/dict/releases/download/1.2.4/binary"},{"name":"sha256.txt","browser_download_url":"https://github.com/apimgr/dict/releases/download/1.2.4/sha256.txt"}]}]`, assetName)
	client := &http.Client{Transport: updateRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		body := binaryContents
		if request.URL.Host == "api.github.com" {
			body = []byte(releaseBody)
		} else if strings.HasSuffix(request.URL.Path, "/sha256.txt") {
			body = []byte(strings.Repeat("0", sha256.Size*2) + "  " + assetName + "\n")
		}
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(body)), Request: request}, nil
	})}
	dataDirectory := t.TempDir()
	updateDirectory := filepath.Join(dataDirectory, "update")
	if err := os.Mkdir(updateDirectory, 0700); err != nil {
		t.Fatal(err)
	}
	for name, contents := range map[string][]byte{
		"dict.new": binaryContents, "dict.new.version": []byte("1.2.4\n"),
	} {
		if err := os.WriteFile(filepath.Join(updateDirectory, name), contents, 0600); err != nil {
			t.Fatal(err)
		}
	}
	currentPath := filepath.Join(t.TempDir(), "dict")
	if err := os.WriteFile(currentPath, []byte("current server"), 0700); err != nil {
		t.Fatal(err)
	}
	auditLogger, err := auditlog.Open(filepath.Join(t.TempDir(), "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	restarted, err := applyStagedServerRelease(context.Background(), client, currentPath, dataDirectory, "stable", currentStagedUpdateOwner(), auditLogger)
	if err != nil || restarted {
		t.Fatalf("failed staged update result = %t, %v", restarted, err)
	}
	if got, err := os.ReadFile(currentPath); err != nil || string(got) != "current server" {
		t.Fatalf("failed verification changed installed binary: %q, %v", got, err)
	}
	for _, name := range []string{"dict.new", "dict.new.version"} {
		if _, err := os.Lstat(filepath.Join(updateDirectory, name)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("failed verification retained staged %s: %v", name, err)
		}
	}
	recorded, err := auditLogger.HasEventDetails("update.failed", map[string]any{"failure_stage": "verify", "reason": "staged release verification failed"})
	if err != nil || !recorded {
		t.Fatalf("verification failure audit event found=%t, err=%v", recorded, err)
	}
}

func TestStagedUpdateFileRejectsOwnerAndSizeMismatches(t *testing.T) {
	updateDirectory := t.TempDir()
	if err := os.Chmod(updateDirectory, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(updateDirectory, "dict.new.version"), []byte("1.2.3\n"), 0600); err != nil {
		t.Fatal(err)
	}
	directory, err := openStagedUpdateDirectory(updateDirectory, currentStagedUpdateOwner())
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := directory.Close(); err != nil {
			t.Errorf("close staged update directory: %v", err)
		}
	}()
	if file, err := openStagedUpdateFile(directory, "dict.new.version", "invalid-owner", 64); err == nil {
		_ = file.Close()
		t.Fatal("opened a staged file for a mismatched owner")
	}
	if file, err := openStagedUpdateFile(directory, "dict.new.version", currentStagedUpdateOwner(), 4); err == nil {
		_ = file.Close()
		t.Fatal("opened an oversized staged file")
	}
}

func TestScheduledUpdateCheckSkipsInstallForNonElevatedProcess(t *testing.T) {
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	settings := config.Defaults()
	settings["update"].(map[string]any)["auto_install"] = true
	auditLogger, err := auditlog.Open(filepath.Join(t.TempDir(), "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, time.December, 25, 12, 0, 0, 0, time.UTC)
	releases := []serverRelease{{TagName: "1.2.4", Published: now.Add(-48 * time.Hour)}}
	runtime := schedulerACMERuntime{auditLogger: auditLogger, startedElevated: false}
	if err := runScheduledUpdateCheckWithReleases(context.Background(), store, settings, runtime, now, releases, "1.2.3", fmt.Sprint(now.Add(-7*24*time.Hour).Unix())); err != nil {
		t.Fatalf("non-elevated auto-install check: %v", err)
	}
	result, err := store.LoadUpdateCheckResult(context.Background())
	if err != nil || result == nil || !result.Available || result.LatestVersion != "1.2.4" {
		t.Fatalf("non-elevated check result = %#v, %v", result, err)
	}
	recorded, err := auditLogger.HasEventDetails("update.install_skipped", map[string]any{"reason": "not_elevated", "version": "1.2.4"})
	if err != nil || !recorded {
		t.Fatalf("non-elevated skip audit event found=%t, err=%v", recorded, err)
	}
}

func TestScheduledElevatedAutoInstallStagesSelectedRelease(t *testing.T) {
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	settings := config.Defaults()
	settings["update"].(map[string]any)["auto_install"] = true
	auditLogger, err := auditlog.Open(filepath.Join(t.TempDir(), "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, time.December, 25, 12, 0, 0, 0, time.UTC)
	binary := []byte("verified server update")
	digest := sha256.Sum256(binary)
	assetName := "dict-" + runtime.GOOS + "-" + runtime.GOARCH
	if runtime.GOOS == "windows" {
		assetName += ".exe"
	}
	checksum := hex.EncodeToString(digest[:]) + "  " + assetName + "\n"
	client := &http.Client{Transport: updateRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		body := checksum
		if strings.HasSuffix(request.URL.Path, "/binary") {
			body = string(binary)
		}
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body)), Request: request}, nil
	})}
	dataDirectory := t.TempDir()
	releases := []serverRelease{{TagName: "1.2.4", Published: now.Add(-48 * time.Hour), Assets: []serverReleaseAsset{
		{Name: assetName, BrowserDownloadURL: "https://github.com/apimgr/dict/releases/download/1.2.4/binary"},
		{Name: "sha256.txt", BrowserDownloadURL: "https://github.com/apimgr/dict/releases/download/1.2.4/sha256.txt"},
	}}}
	restartRequested := false
	runtimeConfig := schedulerACMERuntime{
		dataDirectory: dataDirectory, updateHTTPClient: client, auditLogger: auditLogger,
		startedElevated: true, requestUpdateRestart: func() { restartRequested = true },
	}
	if err := runScheduledUpdateCheckWithReleases(context.Background(), store, settings, runtimeConfig, now, releases, "1.2.3", fmt.Sprint(now.Add(-7*24*time.Hour).Unix())); err != nil {
		t.Fatalf("scheduled elevated update check: %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(dataDirectory, "update", "dict.new")); err != nil || string(got) != string(binary) {
		t.Fatalf("staged selected update = %q, %v", got, err)
	}
	recorded, err := auditLogger.HasEventDetails("update.staged", map[string]any{"version": "1.2.4"})
	if err != nil || !recorded {
		t.Fatalf("staged update audit event found=%t, err=%v", recorded, err)
	}
	if !restartRequested {
		t.Fatal("staged elevated update did not request supervised restart")
	}
}

func TestFinishStagedServerUpdateNotifiesWhenNoSupervisorIsAvailable(t *testing.T) {
	settings := config.Defaults()
	capture := &updateEmailCapture{}
	runtimeConfig := schedulerACMERuntime{
		emailSender: capture, emailRecipient: "admin@example.test", emailLanguage: "en",
		emailAppName: "dict", emailAppURL: "https://dict.example.test",
	}
	finishStagedServerUpdate(context.Background(), settings, runtimeConfig, "1.2.4")
	if capture.message.To != "admin@example.test" || !strings.Contains(capture.message.Subject, "Update Staged") || !strings.Contains(capture.message.Text, "1.2.4") || !strings.Contains(capture.message.Text, "Restart the server") {
		t.Fatalf("staged update email = %#v", capture.message)
	}
}

func TestScheduledElevatedAutoInstallAuditsChecksumFailure(t *testing.T) {
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	auditLogger, err := auditlog.Open(filepath.Join(t.TempDir(), "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	settings := config.Defaults()
	settings["update"].(map[string]any)["auto_install"] = true
	emailCapture := &updateEmailCapture{}
	assetName := "dict-" + runtime.GOOS + "-" + runtime.GOARCH
	if runtime.GOOS == "windows" {
		assetName += ".exe"
	}
	client := &http.Client{Transport: updateRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		body := "invalid release checksum\n"
		if strings.HasSuffix(request.URL.Path, "/binary") {
			body = "unverified server update"
		}
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body)), Request: request}, nil
	})}
	now := time.Date(2026, time.December, 25, 12, 0, 0, 0, time.UTC)
	releases := []serverRelease{{TagName: "1.2.4", Published: now.Add(-48 * time.Hour), Assets: []serverReleaseAsset{
		{Name: assetName, BrowserDownloadURL: "https://github.com/apimgr/dict/releases/download/1.2.4/binary"},
		{Name: "sha256.txt", BrowserDownloadURL: "https://github.com/apimgr/dict/releases/download/1.2.4/sha256.txt"},
	}}}
	runtimeConfig := schedulerACMERuntime{
		dataDirectory: t.TempDir(), updateHTTPClient: client, auditLogger: auditLogger,
		startedElevated: true,
		emailSender:     emailCapture, emailRecipient: "admin@example.test",
		emailLanguage: "en", emailAppName: "dict", emailAppURL: "https://dict.example.test",
	}
	if err := runScheduledUpdateCheckWithReleases(context.Background(), store, settings, runtimeConfig, now, releases, "1.2.3", fmt.Sprint(now.Add(-7*24*time.Hour).Unix())); err == nil {
		t.Fatal("scheduled auto-install accepted a malformed release checksum")
	}
	recorded, err := auditLogger.HasEventDetails("update.failed", map[string]any{
		"version": "1.2.4", "stage": "checksum", "reason": "release_checksum_invalid",
	})
	if err != nil || !recorded {
		t.Fatalf("failed update audit event found=%t, err=%v", recorded, err)
	}
	if emailCapture.message.To != "admin@example.test" || !strings.Contains(emailCapture.message.Subject, "Update Failed") || !strings.Contains(emailCapture.message.Text, "1.2.3") || !strings.Contains(emailCapture.message.Text, "1.2.4") || !strings.Contains(emailCapture.message.Text, "release_checksum_invalid") {
		t.Fatalf("checksum failure notification = %#v", emailCapture.message)
	}
}

func TestManualUpdateCheckBypassesDeferAndPersistsResult(t *testing.T) {
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	settings := config.Defaults()
	settings["update"].(map[string]any)["defer_days"] = 30
	now := time.Date(2026, time.December, 25, 12, 0, 0, 0, time.UTC)
	releases := []serverRelease{{TagName: "v1.2.4", Published: now.Add(-5 * 24 * time.Hour)}}
	var output strings.Builder
	if err := runManualUpdateCheck(context.Background(), store, settings, now, releases, "1.2.3", fmt.Sprint(now.Add(-60*24*time.Hour).Unix()), "en", &output); err != nil {
		t.Fatalf("manual update check: %v", err)
	}
	result, err := store.LoadUpdateCheckResult(context.Background())
	if err != nil || result == nil || !result.Available || result.LatestVersion != "v1.2.4" || !strings.Contains(output.String(), "v1.2.4") {
		t.Fatalf("manual update result = %#v, output %q, error %v", result, output.String(), err)
	}
}

func TestExtractServerUpdateCommandPreservesOtherFlags(t *testing.T) {
	for _, test := range []struct {
		args    []string
		want    []string
		command string
	}{
		{[]string{"--config", "/config", "--update", "branch", "development", "--status"}, []string{"--config", "/config", "--status"}, "branch devel"},
		{[]string{"--update=check", "--config", "/config"}, []string{"--config", "/config"}, "check"},
		{[]string{"--update"}, []string{}, "yes"},
	} {
		got, command, err := extractServerUpdateCommand(test.args)
		if err != nil || !reflect.DeepEqual(got, test.want) || command != test.command {
			t.Errorf("extractServerUpdateCommand(%v) = %v, %q, %v; want %v, %q", test.args, got, command, err, test.want, test.command)
		}
	}
	if _, _, err := extractServerUpdateCommand([]string{"--update", "unknown"}); err == nil {
		t.Fatal("unknown update command was accepted")
	}
}

func TestServerRelaunchArgsRemoveUpdateCommandAndKeepServerOptions(t *testing.T) {
	for _, test := range []struct {
		name string
		args []string
		want []string
	}{
		{name: "update flag", args: []string{"--config", "/etc/dict", "--update", "yes", "--port", "8080"}, want: []string{"--config", "/etc/dict", "--port", "8080"}},
		{name: "equals update flag", args: []string{"--update=check", "--data", "/var/lib/dict"}, want: []string{"--data", "/var/lib/dict"}},
		{name: "maintenance update", args: []string{"--maintenance", "update", "yes", "--config", "/etc/dict"}, want: []string{"--config", "/etc/dict"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := serverRelaunchArgs(test.args); !reflect.DeepEqual(got, test.want) {
				t.Fatalf("serverRelaunchArgs(%v) = %v, want %v", test.args, got, test.want)
			}
		})
	}
}
