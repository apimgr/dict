package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strconv"
	"strings"
	"time"

	auditlog "github.com/apimgr/dict/src/audit"
	"github.com/apimgr/dict/src/common/i18n"
	"github.com/apimgr/dict/src/config"
	"github.com/apimgr/dict/src/database"
	"github.com/apimgr/dict/src/server"
	"github.com/apimgr/dict/src/svcmgr"
)

const serverReleaseAPI = "https://api.github.com/repos/apimgr/dict/releases"

type serverRelease struct {
	TagName    string               `json:"tag_name"`
	Published  time.Time            `json:"published_at"`
	Draft      bool                 `json:"draft"`
	Prerelease bool                 `json:"prerelease"`
	Assets     []serverReleaseAsset `json:"assets"`
}

type serverReleaseAsset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
}

type releaseVersion struct {
	tag       string
	kind      string
	form      string
	parts     [3]uint64
	timestamp string
	published time.Time
}

func fetchServerReleases(ctx context.Context, client *http.Client) ([]serverRelease, error) {
	return fetchServerReleasesFrom(ctx, client, serverReleaseAPI)
}

func fetchServerReleasesFrom(ctx context.Context, client *http.Client, releaseAPI string) ([]serverRelease, error) {
	if ctx == nil {
		return nil, errors.New("update check context is required")
	}
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	endpoint, err := url.Parse(releaseAPI)
	if err != nil {
		return nil, fmt.Errorf("parse release API URL: %w", err)
	}
	redirectClient := *client
	redirectClient.CheckRedirect = func(request *http.Request, via []*http.Request) error {
		if len(via) > 0 && (!strings.EqualFold(request.URL.Host, via[0].URL.Host) || request.URL.Scheme != via[0].URL.Scheme) {
			return errors.New("release API redirected to an unapproved destination")
		}
		if len(via) >= 3 {
			return errors.New("release API redirected too many times")
		}
		return nil
	}
	var releases []serverRelease
	for page := 1; page <= 100; page++ {
		requestURL := *endpoint
		query := requestURL.Query()
		query.Set("per_page", "100")
		query.Set("page", strconv.Itoa(page))
		requestURL.RawQuery = query.Encode()
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, requestURL.String(), nil)
		if err != nil {
			return nil, fmt.Errorf("create release API request: %w", err)
		}
		request.Header.Set("Accept", "application/vnd.github+json")
		request.Header.Set("X-GitHub-Api-Version", "2022-11-28")
		request.Header.Set("User-Agent", "dict-server/"+Version)
		response, err := redirectClient.Do(request)
		if err != nil {
			return nil, fmt.Errorf("request GitHub releases: %w", err)
		}
		body, readErr := io.ReadAll(io.LimitReader(response.Body, 8<<20))
		closeErr := response.Body.Close()
		if readErr != nil {
			return nil, fmt.Errorf("read GitHub releases: %w", readErr)
		}
		if closeErr != nil {
			return nil, fmt.Errorf("close GitHub releases response: %w", closeErr)
		}
		if response.StatusCode == http.StatusNotFound {
			return nil, nil
		}
		if response.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("GitHub releases returned %s", response.Status)
		}
		var pageReleases []serverRelease
		if err := json.Unmarshal(body, &pageReleases); err != nil {
			return nil, fmt.Errorf("decode GitHub releases: %w", err)
		}
		if len(pageReleases) > 100 {
			return nil, errors.New("GitHub releases page exceeded the requested limit")
		}
		releases = append(releases, pageReleases...)
		if len(pageReleases) < 100 {
			return releases, nil
		}
	}
	return nil, errors.New("GitHub release history exceeded 10000 entries")
}

func selectServerUpdate(current, buildEpoch, channel string, deferDays int, scheduled bool, now time.Time, releases []serverRelease) (string, bool, error) {
	channel = canonicalServerUpdateChannel(channel)
	if channel != "stable" && channel != "beta" && channel != "devel" {
		return "", false, errors.New("update channel must be stable, beta, or devel")
	}
	if deferDays < 0 || deferDays > 365 {
		return "", false, errors.New("update defer_days must be between 0 and 365")
	}
	if strings.TrimSpace(current) == "" {
		return "", false, errors.New("current server version is required")
	}
	if len(releases) == 0 {
		return current, false, nil
	}
	eligible := make([]releaseVersion, 0, len(releases))
	cutoff := now.UTC().Add(-time.Duration(deferDays) * 24 * time.Hour)
	validTag := false
	for _, release := range releases {
		version, ok := parseServerReleaseVersion(release.TagName)
		if !ok {
			continue
		}
		validTag = true
		if release.Draft {
			continue
		}
		if release.Published.IsZero() {
			return "", false, fmt.Errorf("release %q has no published_at time", release.TagName)
		}
		if (version.kind == "beta" && !release.Prerelease) || (version.kind == "stable" && release.Prerelease) {
			return "", false, fmt.Errorf("release %q has inconsistent pre-release metadata", release.TagName)
		}
		version.published = release.Published.UTC()
		if scheduled && deferDays > 0 && channel != "devel" && version.published.After(cutoff) {
			continue
		}
		if channel == "stable" && version.kind != "stable" {
			continue
		}
		eligible = append(eligible, version)
	}
	if len(eligible) == 0 {
		if validTag {
			return current, false, nil
		}
		return "", false, errors.New("GitHub returned no eligible releases for the configured channel")
	}
	selected, err := selectReleaseForChannel(channel, eligible)
	if err != nil {
		return "", false, err
	}
	currentRelease, currentKnown := findCurrentServerRelease(current, releases)
	if !serverReleaseIsNewer(selected, current, buildEpoch, currentRelease, currentKnown) {
		return current, false, nil
	}
	return selected.tag, true, nil
}

func configuredUpdateDeferDays(settings config.Values) int {
	if days := settings.Int("update.defer", -1); days >= 0 {
		return days
	}
	duration, err := config.ParseDuration(settings.Text("update.defer", "0"), "d")
	if err != nil || duration <= 0 {
		return 0
	}
	days := int(duration / (24 * time.Hour))
	if duration%(24*time.Hour) != 0 {
		days++
	}
	return days
}

func canonicalServerUpdateChannel(channel string) string {
	switch strings.ToLower(strings.TrimSpace(channel)) {
	case "daily", "rolling", "dev", "development":
		return "devel"
	default:
		return strings.ToLower(strings.TrimSpace(channel))
	}
}

func extractServerUpdateCommand(args []string) ([]string, string, error) {
	filtered := make([]string, 0, len(args))
	command := ""
	for index := 0; index < len(args); index++ {
		argument := args[index]
		if argument != "--update" && !strings.HasPrefix(argument, "--update=") {
			filtered = append(filtered, argument)
			continue
		}
		if command != "" {
			return nil, "", usageError{message: "--update may be specified only once"}
		}
		command = "yes"
		value := ""
		if strings.HasPrefix(argument, "--update=") {
			value = strings.TrimPrefix(argument, "--update=")
		} else if index+1 < len(args) && !strings.HasPrefix(args[index+1], "-") {
			value = args[index+1]
			index++
		}
		if value == "" {
			continue
		}
		switch value {
		case "check", "yes":
			command = value
		case "branch":
			if index+1 >= len(args) || strings.HasPrefix(args[index+1], "-") {
				return nil, "", usageError{message: "usage: --update [check|yes|branch {stable|beta|devel}]"}
			}
			branch := canonicalServerUpdateChannel(args[index+1])
			if branch != "stable" && branch != "beta" && branch != "devel" {
				return nil, "", usageError{message: "usage: --update [check|yes|branch {stable|beta|devel}]"}
			}
			index++
			command = "branch " + branch
		default:
			return nil, "", usageError{message: "usage: --update [check|yes|branch {stable|beta|devel}]"}
		}
	}
	return filtered, command, nil
}

func parseServerReleaseVersion(tag string) (releaseVersion, bool) {
	value := tag
	if value == "devel" {
		return releaseVersion{tag: tag, kind: "devel"}, true
	}
	prefixed := len(value) > 0 && (value[0] == 'v' || value[0] == 'V')
	if prefixed {
		value = value[1:]
	}
	if strings.HasSuffix(value, "-beta") {
		base := strings.TrimSuffix(value, "-beta")
		if len(base) == 14 {
			if _, err := time.Parse("20060102150405", base); err == nil && !prefixed {
				return releaseVersion{tag: tag, kind: "beta", form: "timestamp", timestamp: base}, true
			}
		}
		parts, ok := parseStrictServerSemver(base)
		if ok {
			return releaseVersion{tag: tag, kind: "beta", form: "semver", parts: parts}, true
		}
		return releaseVersion{}, false
	}
	parts, ok := parseStrictServerSemver(value)
	if !ok {
		return releaseVersion{}, false
	}
	return releaseVersion{tag: tag, kind: "stable", form: "semver", parts: parts}, true
}

func parseStrictServerSemver(value string) ([3]uint64, bool) {
	var result [3]uint64
	parts := strings.Split(value, ".")
	if len(parts) != 3 {
		return result, false
	}
	for index, part := range parts {
		if part == "" || (len(part) > 1 && part[0] == '0') {
			return result, false
		}
		for _, character := range part {
			if character < '0' || character > '9' {
				return result, false
			}
		}
		parsed, err := strconv.ParseUint(part, 10, 64)
		if err != nil {
			return result, false
		}
		result[index] = parsed
	}
	return result, true
}

func selectReleaseForChannel(channel string, releases []releaseVersion) (releaseVersion, error) {
	var stable, beta, devel releaseVersion
	hasStable, hasBeta, hasDevel := false, false, false
	for _, release := range releases {
		switch release.kind {
		case "stable":
			if !hasStable || compareServerSemver(release.parts, stable.parts) > 0 {
				stable, hasStable = release, true
			}
		case "beta":
			if !hasBeta || newerBetaRelease(release, beta) {
				beta, hasBeta = release, true
			}
		case "devel":
			if !hasDevel || release.published.After(devel.published) {
				devel, hasDevel = release, true
			}
		}
	}
	switch channel {
	case "stable":
		if hasStable {
			return stable, nil
		}
	case "beta":
		if hasStable && hasBeta {
			if beta.published.After(stable.published) {
				return beta, nil
			}
			return stable, nil
		}
		if hasStable {
			return stable, nil
		}
		if hasBeta {
			return beta, nil
		}
	case "devel":
		selected, found := releaseVersion{}, false
		for _, candidate := range []releaseVersion{stable, beta, devel} {
			if candidate.kind != "" && (!found || candidate.published.After(selected.published)) {
				selected, found = candidate, true
			}
		}
		if found {
			return selected, nil
		}
	}
	return releaseVersion{}, errors.New("GitHub returned no valid release for the configured channel")
}

func newerBetaRelease(left, right releaseVersion) bool {
	if left.form == right.form {
		if left.form == "timestamp" {
			return left.timestamp > right.timestamp
		}
		if comparison := compareServerSemver(left.parts, right.parts); comparison != 0 {
			return comparison > 0
		}
	}
	return left.published.After(right.published)
}

func compareServerSemver(left, right [3]uint64) int {
	for index := range left {
		if left[index] < right[index] {
			return -1
		}
		if left[index] > right[index] {
			return 1
		}
	}
	return 0
}

func findCurrentServerRelease(current string, releases []serverRelease) (time.Time, bool) {
	wanted, ok := parseServerReleaseVersion(current)
	if !ok {
		return time.Time{}, false
	}
	for _, release := range releases {
		candidate, valid := parseServerReleaseVersion(release.TagName)
		if valid && wanted.kind == candidate.kind && wanted.form == candidate.form && wanted.tag == candidate.tag && !release.Published.IsZero() && !release.Draft {
			return release.Published.UTC(), true
		}
	}
	return time.Time{}, false
}

func serverReleaseIsNewer(candidate releaseVersion, current, buildEpoch string, currentPublished time.Time, currentKnown bool) bool {
	currentVersion, currentValid := parseServerReleaseVersion(current)
	if currentValid && candidate.kind == currentVersion.kind {
		if candidate.kind == "stable" {
			return compareServerSemver(candidate.parts, currentVersion.parts) > 0
		}
		if candidate.kind == "beta" && candidate.form == currentVersion.form {
			if candidate.form == "timestamp" {
				return candidate.timestamp > currentVersion.timestamp
			}
			return compareServerSemver(candidate.parts, currentVersion.parts) > 0
		}
		if candidate.kind == "devel" {
			if currentKnown {
				return candidate.published.After(currentPublished.Add(time.Hour))
			}
			return newerThanBuild(candidate.published, buildEpoch, time.Hour)
		}
	}
	if currentKnown {
		if candidate.kind == "devel" {
			return candidate.published.After(currentPublished.Add(time.Hour))
		}
		return candidate.published.After(currentPublished)
	}
	if candidate.published.IsZero() {
		return false
	}
	if candidate.kind == "devel" {
		return newerThanBuild(candidate.published, buildEpoch, time.Hour)
	}
	return newerThanBuild(candidate.published, buildEpoch, 0)
}

func newerThanBuild(published time.Time, buildEpoch string, margin time.Duration) bool {
	epoch, err := strconv.ParseInt(strings.TrimSpace(buildEpoch), 10, 64)
	if err != nil || epoch <= 0 {
		return false
	}
	return published.After(time.Unix(epoch, 0).UTC().Add(margin))
}

func runScheduledUpdateCheck(ctx context.Context, store *database.Store, settings config.Values, runtime schedulerACMERuntime) error {
	releases, err := fetchServerReleases(ctx, nil)
	if err != nil {
		return err
	}
	return runScheduledUpdateCheckWithElevation(ctx, store, settings, runtime, time.Now().UTC(), releases, Version, BuildEpoch, runtime.startedElevated)
}

func runScheduledUpdateCheckWithReleases(ctx context.Context, store *database.Store, settings config.Values, runtime schedulerACMERuntime, checkedAt time.Time, releases []serverRelease, currentVersion, buildEpoch string) error {
	return runScheduledUpdateCheckWithElevation(ctx, store, settings, runtime, checkedAt, releases, currentVersion, buildEpoch, runtime.startedElevated)
}

func runScheduledUpdateCheckWithElevation(ctx context.Context, store *database.Store, settings config.Values, runtime schedulerACMERuntime, checkedAt time.Time, releases []serverRelease, currentVersion, buildEpoch string, startedElevated bool) error {
	if store == nil {
		return errors.New("update check database is unavailable")
	}
	stagedRelease := false
	previous, err := store.LoadUpdateCheckResult(ctx)
	if err != nil {
		return fmt.Errorf("load previous update check: %w", err)
	}
	checkErr := runUpdateCheckForVersion(ctx, store, settings, checkedAt, releases, currentVersion, buildEpoch, true)
	result, loadErr := store.LoadUpdateCheckResult(ctx)
	if loadErr != nil {
		return errors.Join(checkErr, fmt.Errorf("load checked update result: %w", loadErr))
	}
	newVersion := result != nil && result.Available && (previous == nil || !previous.Available || previous.LatestVersion != result.LatestVersion)
	if newVersion && settings.Bool("update.auto_install", false) && !canAutoInstallServerUpdate(goruntime.GOOS, startedElevated) {
		recordAuditEvent(store, runtime.auditLogger, auditlog.Event{
			Name: "update.install_skipped", Category: "update", Severity: "warning",
			Actor: auditlog.Actor{Type: "system"}, Source: "scheduler", Result: "success",
			Target:  map[string]any{"type": "release", "id": result.LatestVersion},
			Details: map[string]any{"reason": "not_elevated", "version": result.LatestVersion},
		})
		log.Printf("WARN: update %s is available; automatic installation requires an elevated start", result.LatestVersion)
	} else if newVersion && settings.Bool("update.auto_install", false) {
		release, found := findServerRelease(releases, result.LatestVersion)
		if !found {
			return fmt.Errorf("selected update release %q is unavailable for staging", result.LatestVersion)
		}
		if err := stageServerRelease(ctx, runtime.updateHTTPClient, release, runtime.dataDirectory); err != nil {
			if errors.Is(err, errServerUpdatePending) {
				log.Printf("WARN: update %s is available; a previous server update is still pending recovery", result.LatestVersion)
				return checkErr
			}
			stage, reason := recordServerUpdateStageFailure(store, runtime.auditLogger, result.LatestVersion, err)
			if stage == "checksum" && notificationEventEnabled(settings, "update_failed") && runtime.emailSender != nil && runtime.emailRecipient != "" {
				values := schedulerEmailValues(runtime)
				values["version"] = result.LatestVersion
				values["previous_version"] = currentVersion
				values["stage"] = stage
				values["reason"] = reason
				if notifyErr := server.SendOperatorEmail(ctx, runtime.emailSender, runtime.configDirectory, "update_failed", runtime.emailLanguage, runtime.emailRecipient, runtime.emailReplyTo, values); notifyErr != nil {
					log.Printf("WARN: update-failed notification delivery failed")
				}
			}
			return fmt.Errorf("stage server update %s: %w", result.LatestVersion, err)
		}
		recordAuditEvent(store, runtime.auditLogger, auditlog.Event{
			Name: "update.staged", Category: "update", Severity: "info",
			Actor: auditlog.Actor{Type: "system"}, Source: "scheduler", Result: "success",
			Target:  map[string]any{"type": "release", "id": result.LatestVersion},
			Details: map[string]any{"version": result.LatestVersion},
		})
		log.Printf("INFO: update %s was verified and staged", result.LatestVersion)
		stagedRelease = true
	}
	if newVersion && notificationEventEnabled(settings, "update_available") && runtime.emailSender != nil && runtime.emailRecipient != "" {
		values := schedulerEmailValues(runtime)
		values["current_version"] = result.CurrentVersion
		values["new_version"] = result.LatestVersion
		values["channel"] = result.Channel
		values["manual_command"] = serverUpdateManualCommand(goruntime.GOOS, startedElevated)
		if err := server.SendOperatorEmail(ctx, runtime.emailSender, runtime.configDirectory, "update_available", runtime.emailLanguage, runtime.emailRecipient, runtime.emailReplyTo, values); err != nil {
			log.Printf("WARN: update-available notification delivery failed")
		}
	}
	if stagedRelease {
		finishStagedServerUpdate(ctx, settings, runtime, result.LatestVersion)
	}
	return checkErr
}

func finishStagedServerUpdate(ctx context.Context, settings config.Values, runtime schedulerACMERuntime, version string) {
	if runtime.requestUpdateRestart != nil {
		runtime.requestUpdateRestart()
		return
	}
	if !notificationEventEnabled(settings, "update_staged") || runtime.emailSender == nil || runtime.emailRecipient == "" {
		return
	}
	values := schedulerEmailValues(runtime)
	values["version"] = version
	if err := server.SendOperatorEmail(ctx, runtime.emailSender, runtime.configDirectory, "update_staged", runtime.emailLanguage, runtime.emailRecipient, runtime.emailReplyTo, values); err != nil {
		log.Printf("WARN: staged-update notification delivery failed")
	}
}

func recordServerUpdateStageFailure(store *database.Store, logger *auditlog.Logger, version string, err error) (string, string) {
	stage := "download"
	reason := "asset_download_failed"
	if err != nil && strings.Contains(strings.ToLower(err.Error()), "checksum") {
		stage = "checksum"
		reason = "release_checksum_invalid"
	}
	recordAuditEvent(store, logger, auditlog.Event{
		Name: "update.failed", Category: "update", Severity: "error",
		Actor: auditlog.Actor{Type: "system"}, Source: "scheduler", Result: "failure",
		Target:  map[string]any{"type": "release", "id": version},
		Details: map[string]any{"version": version, "stage": stage, "reason": reason},
	})
	log.Printf("ERROR: update %s staging failed at %s (%s)", version, stage, reason)
	return stage, reason
}

func findServerRelease(releases []serverRelease, version string) (serverRelease, bool) {
	for _, release := range releases {
		if release.TagName == version {
			return release, true
		}
	}
	return serverRelease{}, false
}

func canAutoInstallServerUpdate(goos string, startedElevated bool) bool {
	return goos != "windows" && startedElevated
}

func serverUpdateManualCommand(goos string, startedElevated bool) string {
	command := filepath.Base(os.Args[0]) + " --update yes"
	if goos == "windows" {
		return command + " (run from an elevated prompt for a service install)"
	}
	if !startedElevated {
		return "sudo " + command + " for a system install; " + command + " for a per-user install"
	}
	return command
}

func stageServerRelease(ctx context.Context, client *http.Client, release serverRelease, dataDirectory string) error {
	if ctx == nil || strings.TrimSpace(dataDirectory) == "" {
		return errors.New("update staging context and data directory are required")
	}
	currentExecutable, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve installed server path before staging: %w", err)
	}
	pending, err := hasPendingServerUpdate(currentExecutable)
	if err != nil {
		return fmt.Errorf("check pending server update before staging: %w", err)
	}
	if pending {
		return errServerUpdatePending
	}
	if _, valid := parseServerReleaseVersion(release.TagName); !valid || release.Draft {
		return errors.New("update release version is invalid")
	}
	assetName := "dict-" + goruntime.GOOS + "-" + goruntime.GOARCH
	if goruntime.GOOS == "windows" {
		assetName += ".exe"
	}
	var binaryURL, checksumURL string
	for _, asset := range release.Assets {
		if asset.Name == assetName {
			binaryURL = asset.BrowserDownloadURL
		}
		if asset.Name == "sha256.txt" {
			checksumURL = asset.BrowserDownloadURL
		}
	}
	if binaryURL == "" || checksumURL == "" {
		return errors.New("update release is missing the platform binary or sha256.txt")
	}
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	checksums, err := fetchUpdateAsset(ctx, client, checksumURL, 1<<20)
	if err != nil {
		return fmt.Errorf("download update checksum: %w", err)
	}
	expectedHash, err := parseReleaseChecksum(string(checksums), assetName)
	if err != nil {
		return err
	}
	binary, err := fetchUpdateAsset(ctx, client, binaryURL, 512<<20)
	if err != nil {
		return fmt.Errorf("download update binary: %w", err)
	}
	actualHash := sha256.Sum256(binary)
	if !strings.EqualFold(hex.EncodeToString(actualHash[:]), expectedHash) {
		return errors.New("update binary checksum does not match the release checksum")
	}

	updateDirectory := filepath.Join(dataDirectory, "update")
	if err := os.MkdirAll(updateDirectory, 0700); err != nil {
		return fmt.Errorf("create update staging directory: %w", err)
	}
	directoryInfo, err := os.Lstat(updateDirectory)
	if err != nil || !directoryInfo.IsDir() || directoryInfo.Mode()&os.ModeSymlink != 0 {
		return errors.New("update staging path is not a regular directory")
	}
	baseName := filepath.Join(updateDirectory, "dict.new")
	versionPath := baseName + ".version"
	digestPath := baseName + ".sha256"
	if err := removePriorStagedRelease(baseName, digestPath, versionPath); err != nil {
		return err
	}
	if err := writeExclusiveUpdateFile(baseName, binary, 0600); err != nil {
		return fmt.Errorf("write staged update binary: %w", err)
	}
	if err := writeExclusiveUpdateFile(digestPath, []byte(expectedHash+"  "+assetName+"\n"), 0600); err != nil {
		_ = os.Remove(baseName)
		return fmt.Errorf("write staged update checksum: %w", err)
	}
	if err := writeExclusiveUpdateFile(versionPath, []byte(release.TagName+"\n"), 0600); err != nil {
		_ = os.Remove(baseName)
		_ = os.Remove(digestPath)
		return fmt.Errorf("write staged update version: %w", err)
	}
	return nil
}

func protectStagedServerRelease(ctx context.Context, client *http.Client, releaseAPI, dataDirectory, installDirectory, expectedOwner, channel, currentVersion, buildEpoch string) (protectedPath, version string, resultErr error) {
	if ctx == nil || strings.TrimSpace(releaseAPI) == "" || !filepath.IsAbs(dataDirectory) || !filepath.IsAbs(installDirectory) || strings.TrimSpace(expectedOwner) == "" {
		return "", "", errors.New("staged update verification settings are incomplete")
	}
	endpoint, err := url.Parse(releaseAPI)
	if err != nil || endpoint.Scheme != "https" || !strings.EqualFold(endpoint.Host, "api.github.com") || endpoint.Path != "/repos/apimgr/dict/releases" || endpoint.User != nil {
		return "", "", errors.New("staged update release API is not approved")
	}
	channel = canonicalServerUpdateChannel(channel)
	if channel != "stable" && channel != "beta" && channel != "devel" {
		return "", "", errors.New("staged update channel is invalid")
	}
	directory, err := openStagedUpdateDirectory(filepath.Join(dataDirectory, "update"), expectedOwner)
	if err != nil {
		return "", "", err
	}
	cleanup := func(cause error) (string, string, error) {
		removeErr := removeStagedUpdateEntries(directory, "dict.new", "dict.new.sha256", "dict.new.version")
		closeErr := directory.Close()
		return "", "", errors.Join(cause, removeErr, closeErr)
	}
	selector, err := openStagedUpdateFile(directory, "dict.new.version", expectedOwner, 64)
	if err != nil {
		return cleanup(err)
	}
	selectorContents, readErr := io.ReadAll(io.LimitReader(selector, 65))
	selectorCloseErr := selector.Close()
	if readErr != nil || selectorCloseErr != nil || len(selectorContents) == 0 || len(selectorContents) > 64 {
		return cleanup(errors.Join(errors.New("staged update version selector cannot be read"), readErr, selectorCloseErr))
	}
	version = strings.TrimSuffix(string(selectorContents), "\n")
	parsedVersion, valid := parseServerReleaseVersion(version)
	if !valid || version+"\n" != string(selectorContents) || parsedVersion.kind != channel {
		return cleanup(errors.New("staged update version does not match the active channel"))
	}

	releases, err := fetchServerReleasesFrom(ctx, client, releaseAPI)
	if err != nil {
		return cleanup(fmt.Errorf("fetch official update release metadata: %w", err))
	}
	release, found := findServerRelease(releases, version)
	if !found || release.Draft || release.Published.IsZero() {
		return cleanup(errors.New("staged update version is not an official published release"))
	}
	if (parsedVersion.kind == "beta" && !release.Prerelease) || (parsedVersion.kind == "stable" && release.Prerelease) {
		return cleanup(errors.New("official update release metadata does not match its version"))
	}
	parsedVersion.published = release.Published.UTC()
	currentRelease, currentKnown := findCurrentServerRelease(currentVersion, releases)
	if !serverReleaseIsNewer(parsedVersion, currentVersion, buildEpoch, currentRelease, currentKnown) {
		return cleanup(errors.New("staged update is not newer than the running server"))
	}
	assetName := "dict-" + goruntime.GOOS + "-" + goruntime.GOARCH
	if goruntime.GOOS == "windows" {
		assetName += ".exe"
	}
	checksumURL := ""
	for _, asset := range release.Assets {
		if asset.Name == "sha256.txt" {
			checksumURL = asset.BrowserDownloadURL
			break
		}
	}
	if checksumURL == "" {
		return cleanup(errors.New("official update release has no checksum asset"))
	}
	checksumContents, err := fetchUpdateAsset(ctx, client, checksumURL, 1<<20)
	if err != nil {
		return cleanup(fmt.Errorf("fetch official update checksum: %w", err))
	}
	expectedDigest, err := parseReleaseChecksum(string(checksumContents), assetName)
	if err != nil {
		return cleanup(err)
	}
	directoryInfo, err := os.Lstat(installDirectory)
	if err != nil || !directoryInfo.IsDir() || directoryInfo.Mode()&os.ModeSymlink != 0 {
		return cleanup(errors.New("protected update directory is not a regular directory"))
	}
	protected, err := os.CreateTemp(installDirectory, ".dict-update-*")
	if err != nil {
		return cleanup(errors.New("protected update copy cannot be created"))
	}
	protectedPath = protected.Name()
	protectedTempPath := protectedPath
	keepProtected := false
	protectedClosed := false
	defer func() {
		if !protectedClosed {
			if closeErr := protected.Close(); closeErr != nil {
				resultErr = errors.Join(resultErr, errors.New("protected update copy cannot be closed"))
				keepProtected = false
			}
		}
		if !keepProtected {
			if removeErr := os.Remove(protectedTempPath); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
				resultErr = errors.Join(resultErr, errors.New("protected update copy cleanup failed"))
			}
			protectedPath = ""
			version = ""
		}
	}()
	if err := protected.Chmod(0600); err != nil {
		return cleanup(errors.New("protected update copy permissions cannot be set"))
	}
	binary, err := openStagedUpdateFile(directory, "dict.new", expectedOwner, 512<<20)
	if err != nil {
		return cleanup(err)
	}
	digest := sha256.New()
	copied, copyErr := io.Copy(io.MultiWriter(protected, digest), io.LimitReader(binary, (512<<20)+1))
	binaryCloseErr := binary.Close()
	if copyErr != nil || binaryCloseErr != nil || copied <= 0 || copied > 512<<20 {
		return cleanup(errors.Join(errors.New("staged update binary cannot be copied safely"), copyErr, binaryCloseErr))
	}
	if !strings.EqualFold(hex.EncodeToString(digest.Sum(nil)), expectedDigest) {
		return cleanup(errors.New("protected update copy does not match the official release checksum"))
	}
	if err := protected.Sync(); err != nil {
		return cleanup(errors.New("protected update copy cannot be synchronized"))
	}
	if err := protected.Chmod(0700); err != nil {
		return cleanup(errors.New("protected update copy cannot be made executable"))
	}
	protectedCloseErr := protected.Close()
	protectedClosed = true
	if protectedCloseErr != nil {
		return cleanup(errors.New("protected update copy cannot be closed"))
	}
	if closeErr := directory.Close(); closeErr != nil {
		return "", "", errors.Join(errors.New("staged update directory cannot be closed"), closeErr)
	}
	keepProtected = true
	return protectedPath, version, nil
}

func applyStagedServerRelease(ctx context.Context, client *http.Client, currentPath, dataDirectory, channel, expectedOwner string, auditLogger *auditlog.Logger) (bool, error) {
	if ctx == nil || auditLogger == nil {
		return false, errors.New("staged server update requires a context and audit log")
	}
	stagedPath := filepath.Join(dataDirectory, "update", "dict.new")
	if _, err := os.Lstat(stagedPath); errors.Is(err, os.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, fmt.Errorf("inspect staged server update: %w", err)
	}
	protectedPath, version, err := protectStagedServerRelease(ctx, client, serverReleaseAPI, dataDirectory, filepath.Dir(currentPath), expectedOwner, channel, Version, BuildEpoch)
	if err != nil {
		_, auditErr := auditLogger.Append(auditlog.Event{
			Name: "update.failed", Category: "update", Severity: "error",
			Actor: auditlog.Actor{Type: "system"}, Source: "startup", Result: "failure",
			Details: map[string]any{"failure_stage": "verify", "reason": "staged release verification failed"},
		})
		if auditErr != nil {
			return false, errors.Join(fmt.Errorf("verify staged server update: %w", err), auditErr)
		}
		return false, nil
	}
	keepProtected := false
	defer func() {
		if !keepProtected {
			_ = os.Remove(protectedPath)
		}
	}()
	if err := removeUpdateMarker(dataDirectory, version, ".ready", expectedOwner); err != nil {
		return false, fmt.Errorf("clear stale server update readiness marker: %w", err)
	}
	pending := pendingServerUpdate{
		PreviousVersion: Version, AttemptedVersion: version,
		InstallPath: currentPath, Attempt: version,
	}
	previousPath, err := replaceServerBinary(currentPath, protectedPath, pending)
	if err != nil {
		_, auditErr := auditLogger.Append(auditlog.Event{
			Name: "update.failed", Category: "update", Severity: "error",
			Actor: auditlog.Actor{Type: "system"}, Source: "startup", Result: "failure",
			Details: map[string]any{"attempted_version": version, "failure_stage": "replace", "reason": "verified release could not replace the installed server"},
		})
		if auditErr != nil {
			return false, errors.Join(fmt.Errorf("replace staged server update: %w", err), auditErr)
		}
		return false, nil
	}
	keepProtected = true
	if err := clearStagedServerRelease(dataDirectory, expectedOwner); err != nil {
		return false, fmt.Errorf("remove staged server update: %w", err)
	}
	if err := restartUpdatedServer(currentPath, version, dataDirectory); err != nil {
		restoreErr := restorePreviousServerBinary(currentPath, previousPath)
		if restoreErr != nil {
			return false, errors.Join(fmt.Errorf("restart updated server: %w", err), fmt.Errorf("restore previous server: %w", restoreErr))
		}
		cleanupErr := errors.Join(
			removePendingServerUpdate(currentPath+".update-pending.json"),
			removeServerUpdateAttemptMarkers(dataDirectory, version, expectedOwner),
		)
		_, auditErr := auditLogger.Append(auditlog.Event{
			Name: "update.failed", Category: "update", Severity: "error",
			Actor: auditlog.Actor{Type: "system"}, Source: "startup", Result: "failure",
			Details: map[string]any{"attempted_version": version, "failure_stage": "restart", "reason": "updated server could not be re-executed"},
		})
		if cleanupErr != nil || auditErr != nil {
			return false, errors.Join(fmt.Errorf("restart updated server: %w", err), cleanupErr, auditErr)
		}
		return false, nil
	}
	return true, nil
}

func removePriorStagedRelease(paths ...string) error {
	for _, path := range paths {
		info, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("inspect prior staged update: %w", err)
		}
		if info.IsDir() || info.Mode()&os.ModeType != 0 && info.Mode()&os.ModeSymlink == 0 {
			return errors.New("prior staged update contains a non-file entry")
		}
		if err := os.Remove(path); err != nil {
			return fmt.Errorf("remove prior staged update: %w", err)
		}
	}
	return nil
}

func fetchUpdateAsset(ctx context.Context, client *http.Client, assetURL string, limit int64) ([]byte, error) {
	parsed, err := url.Parse(assetURL)
	if err != nil || parsed.Scheme != "https" || parsed.User != nil || !allowedUpdateHost(parsed.Hostname()) {
		return nil, errors.New("update asset URL is not an approved HTTPS URL")
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, parsed.String(), nil)
	if err != nil {
		return nil, err
	}
	assetClient := *client
	assetClient.CheckRedirect = func(request *http.Request, via []*http.Request) error {
		if len(via) >= 4 || request.URL.Scheme != "https" || !allowedUpdateHost(request.URL.Hostname()) {
			return errors.New("update asset redirected to an unapproved destination")
		}
		return nil
	}
	response, err := assetClient.Do(request)
	if err != nil {
		return nil, err
	}
	if response.StatusCode != http.StatusOK {
		closeErr := response.Body.Close()
		if closeErr != nil {
			return nil, errors.Join(fmt.Errorf("update asset returned %s", response.Status), closeErr)
		}
		return nil, fmt.Errorf("update asset returned %s", response.Status)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	closeErr := response.Body.Close()
	if err != nil || closeErr != nil {
		return nil, errors.Join(err, closeErr)
	}
	if int64(len(body)) > limit {
		return nil, errors.New("update asset exceeds its size limit")
	}
	return body, nil
}

func allowedUpdateHost(host string) bool {
	switch strings.ToLower(host) {
	case "github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com":
		return true
	default:
		return false
	}
}

func parseReleaseChecksum(contents, assetName string) (string, error) {
	var found string
	for _, line := range strings.Split(contents, "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 || fields[1] != assetName {
			continue
		}
		if found != "" || len(fields[0]) != sha256.Size*2 {
			return "", errors.New("release checksum entry is duplicated or malformed")
		}
		if _, err := hex.DecodeString(fields[0]); err != nil {
			return "", errors.New("release checksum is not hexadecimal")
		}
		found = strings.ToLower(fields[0])
	}
	if found == "" {
		return "", fmt.Errorf("release checksum is missing for %s", assetName)
	}
	return found, nil
}

func writeExclusiveUpdateFile(path string, data []byte, mode os.FileMode) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return err
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(path)
		return err
	}
	return nil
}

func runUpdateCheckForVersion(ctx context.Context, store *database.Store, settings config.Values, checkedAt time.Time, releases []serverRelease, currentVersion, buildEpoch string, scheduled bool) error {
	if store == nil {
		return errors.New("update check database is unavailable")
	}
	channel := canonicalServerUpdateChannel(settings.String("update.branch", "stable"))
	deferDays := configuredUpdateDeferDays(settings)
	previous, err := store.LoadUpdateCheckResult(ctx)
	if err != nil {
		return fmt.Errorf("load previous update check: %w", err)
	}
	checkedAt = checkedAt.UTC()
	latest, available, err := selectServerUpdate(currentVersion, buildEpoch, channel, deferDays, scheduled, checkedAt, releases)
	if err != nil {
		return err
	}
	result := database.UpdateCheckResult{
		Channel: channel, CurrentVersion: currentVersion, LatestVersion: latest,
		Available: available, CheckedAt: checkedAt.Unix(),
	}
	if err := store.SaveUpdateCheckResult(ctx, result); err != nil {
		return fmt.Errorf("persist successful update check: %w", err)
	}
	if available && (previous == nil || !previous.Available || previous.LatestVersion != latest) {
		log.Printf("WARN: server update available: %s (running %s)", latest, currentVersion)
	}
	return nil
}

func runManualUpdateCheck(ctx context.Context, store *database.Store, settings config.Values, checkedAt time.Time, releases []serverRelease, currentVersion, buildEpoch, locale string, output io.Writer) error {
	if store == nil || output == nil {
		return errors.New("update check database and output are required")
	}
	channel := canonicalServerUpdateChannel(settings.String("update.branch", "stable"))
	latest, available, err := selectServerUpdate(currentVersion, buildEpoch, channel, configuredUpdateDeferDays(settings), false, checkedAt, releases)
	if err != nil {
		return err
	}
	result := database.UpdateCheckResult{Channel: channel, CurrentVersion: currentVersion, LatestVersion: latest, Available: available, CheckedAt: checkedAt.UTC().Unix()}
	if err := store.SaveUpdateCheckResult(ctx, result); err != nil {
		return fmt.Errorf("persist successful update check: %w", err)
	}
	status := "cli.server.status.update_current"
	if available {
		status = "cli.server.status.update_available"
	}
	if _, err := fmt.Fprintf(output, "%s: %s\n", i18n.Text(locale, "cli.server.status.update"), i18n.Text(locale, status)); err != nil {
		return err
	}
	if available {
		_, err := fmt.Fprintf(output, "%s\n", latest)
		return err
	}
	return nil
}

func runServerUpdateCommand(ctx context.Context, command string, store *database.Store, manager *config.Manager, settings config.Values, dataDirectory string, locale string, output io.Writer, auditLogger *auditlog.Logger) error {
	parts := strings.Fields(strings.TrimSpace(command))
	if len(parts) == 0 {
		parts = []string{"yes"}
	}
	if parts[0] == "branch" {
		if len(parts) != 2 || manager == nil {
			return usageError{message: "usage: --update branch {stable|beta|devel}"}
		}
		branch := canonicalServerUpdateChannel(parts[1])
		if branch != "stable" && branch != "beta" && branch != "devel" {
			return usageError{message: "usage: --update branch {stable|beta|devel}"}
		}
		if err := manager.Set("update.branch", branch); err != nil {
			return err
		}
		_, err := fmt.Fprintf(output, "Update channel: %s\n", branch)
		return err
	}
	if len(parts) != 1 || (parts[0] != "check" && parts[0] != "yes") {
		return usageError{message: "usage: --update [check|yes|branch {stable|beta|devel}]"}
	}
	releases, err := fetchServerReleases(ctx, nil)
	if err != nil {
		return err
	}
	if err := runManualUpdateCheck(ctx, store, settings, time.Now().UTC(), releases, Version, BuildEpoch, locale, output); err != nil {
		return err
	}
	if parts[0] == "yes" {
		result, err := store.LoadUpdateCheckResult(ctx)
		if err != nil {
			return err
		}
		if result != nil && result.Available {
			release, found := findServerRelease(releases, result.LatestVersion)
			if !found {
				return errors.New("selected server update is missing from release metadata")
			}
			return installManualServerUpdate(ctx, release, dataDirectory, settings.String("update.branch", "stable"), auditLogger)
		}
	}
	return nil
}

func installManualServerUpdate(ctx context.Context, release serverRelease, dataDirectory, channel string, auditLogger *auditlog.Logger) error {
	identity, err := currentServiceIdentity()
	if err != nil {
		return err
	}
	currentPath, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve installed server for update: %w", err)
	}
	currentPath, err = filepath.EvalSymlinks(currentPath)
	if err != nil {
		return fmt.Errorf("resolve installed server for update: %w", err)
	}
	currentPath, err = filepath.Abs(currentPath)
	if err != nil {
		return fmt.Errorf("resolve installed server for update: %w", err)
	}
	if err := validateManualServerInstall(currentPath); err != nil {
		return err
	}
	stagingOwner, serviceInstall, err := serverUpdateServiceOwner()
	if err != nil {
		return err
	}
	if stagingOwner == "" {
		stagingOwner = currentStagedUpdateOwner()
	}
	userManager := svcmgr.Manager("")
	userServiceManaged := false
	if goruntime.GOOS != "windows" && !processIsRoot() {
		userManager, userServiceManaged, err = svcmgr.DetectUserService(ctx, identity.name, identity.launchdLabel)
		if err != nil {
			return fmt.Errorf("detect per-user service manager: %w", err)
		}
		if userServiceManaged && auditLogger == nil {
			return errors.New("per-user service update requires an available audit log")
		}
	}
	if serviceInstall && auditLogger == nil {
		return errors.New("windows service update requires an available audit log")
	}
	if goruntime.GOOS == "windows" && !serviceInstall && auditLogger == nil {
		return errors.New("per-user Windows update requires an available audit log")
	}
	if err := stageServerRelease(ctx, nil, release, dataDirectory); err != nil {
		return fmt.Errorf("stage server update: %w", err)
	}
	if err := prepareManualServerUpdateStaging(dataDirectory, stagingOwner); err != nil {
		return fmt.Errorf("prepare server update staging: %w", err)
	}
	protectedPath, version, err := protectStagedServerRelease(ctx, nil, "https://api.github.com/repos/apimgr/dict/releases", dataDirectory, filepath.Dir(currentPath), stagingOwner, canonicalServerUpdateChannel(channel), Version, BuildEpoch)
	if err != nil {
		return fmt.Errorf("verify staged server update: %w", err)
	}
	if err := removeUpdateMarker(dataDirectory, version, ".ready", stagingOwner); err != nil {
		return fmt.Errorf("clear stale server update readiness marker: %w", err)
	}
	keepProtected := false
	defer func() {
		if !keepProtected {
			_ = os.Remove(protectedPath)
		}
	}()
	pending := pendingServerUpdate{
		PreviousVersion: Version, AttemptedVersion: version,
		InstallPath: currentPath, Attempt: version,
	}
	previousPath, err := replaceServerBinary(currentPath, protectedPath, pending)
	if err != nil {
		return fmt.Errorf("replace installed server: %w", err)
	}
	keepProtected = true
	if err := clearStagedServerRelease(dataDirectory, stagingOwner); err != nil {
		restoreErr := restorePreviousServerBinary(currentPath, previousPath)
		return errors.Join(fmt.Errorf("remove staged server update: %w", err), fmt.Errorf("restore previous server: %w", restoreErr))
	}
	if serviceInstall {
		if err := writeServerUpdateAttemptMarker(dataDirectory, version, stagingOwner); err != nil {
			restoreErr := restorePreviousServerBinary(currentPath, previousPath)
			return errors.Join(fmt.Errorf("write server update attempt marker: %w", err), fmt.Errorf("restore previous server: %w", restoreErr))
		}
		if err := svcmgr.Control(ctx, svcmgr.Windows, "restart", identity.name); err != nil {
			return rollbackWindowsServiceUpdate(ctx, currentPath, previousPath, dataDirectory, stagingOwner, pending, auditLogger, "restart", err)
		}
		if err := waitForServerUpdateReady(ctx, dataDirectory, version, stagingOwner, 90*time.Second); err != nil {
			return rollbackWindowsServiceUpdate(ctx, currentPath, previousPath, dataDirectory, stagingOwner, pending, auditLogger, "readiness", err)
		}
		if err := appendPendingServerUpdateAudit(auditLogger, "update.installed", "success", "info", pending, nil); err != nil {
			return fmt.Errorf("record installed server update: %w", err)
		}
		if err := finalizePendingServerUpdate(currentPath, dataDirectory, pending, stagingOwner); err != nil {
			return fmt.Errorf("finalize Windows service update: %w", err)
		}
		return nil
	}
	if goruntime.GOOS != "windows" && !processIsRoot() {
		if err := writeServerUpdateAttemptMarker(dataDirectory, version, stagingOwner); err != nil {
			return errors.Join(fmt.Errorf("write per-user server update attempt marker: %w", err), fmt.Errorf("restore previous server: %w", restorePreviousServerBinary(currentPath, previousPath)))
		}
		if !userServiceManaged {
			return nil
		}
		if err := svcmgr.ControlUser(ctx, userManager, "restart", identity.name, identity.launchdLabel); err != nil {
			return rollbackPerUserServerUpdate(ctx, userManager, currentPath, previousPath, dataDirectory, stagingOwner, pending, auditLogger, "restart", err)
		}
		if err := waitForServerUpdateReady(ctx, dataDirectory, version, stagingOwner, 90*time.Second); err != nil {
			return rollbackPerUserServerUpdate(ctx, userManager, currentPath, previousPath, dataDirectory, stagingOwner, pending, auditLogger, "readiness", err)
		}
		if err := appendPendingServerUpdateAudit(auditLogger, "update.installed", "success", "info", pending, nil); err != nil {
			return fmt.Errorf("record installed per-user server update: %w", err)
		}
		if err := finalizePendingServerUpdate(currentPath, dataDirectory, pending, stagingOwner); err != nil {
			return fmt.Errorf("finalize per-user server update: %w", err)
		}
		return nil
	}
	if goruntime.GOOS == "windows" {
		if err := restartUpdatedServer(currentPath, version, dataDirectory); err != nil {
			return rollbackDirectServerUpdate(currentPath, previousPath, dataDirectory, stagingOwner, pending, auditLogger, "readiness", err)
		}
		if err := appendPendingServerUpdateAudit(auditLogger, "update.installed", "success", "info", pending, nil); err != nil {
			return fmt.Errorf("record installed per-user Windows update: %w", err)
		}
		if err := finalizePendingServerUpdate(currentPath, dataDirectory, pending, stagingOwner); err != nil {
			return fmt.Errorf("finalize per-user Windows update: %w", err)
		}
		return nil
	}
	if err := restartUpdatedServer(currentPath, version, dataDirectory); err != nil {
		return errors.Join(fmt.Errorf("restart updated server: %w", err), fmt.Errorf("restore previous server: %w", restorePreviousServerBinary(currentPath, previousPath)))
	}
	return nil
}

func rollbackDirectServerUpdate(currentPath, previousPath, dataDirectory, owner string, pending pendingServerUpdate, auditLogger *auditlog.Logger, stage string, cause error) error {
	if err := appendPendingServerUpdateAudit(auditLogger, "update.rollback_started", "started", "warning", pending, map[string]any{
		"failure_stage": stage, "reason": "updated server did not become ready",
	}); err != nil {
		return errors.Join(fmt.Errorf("server update %s failed: %w", stage, cause), err)
	}
	if err := removeServerUpdateAttemptMarkers(dataDirectory, pending.AttemptedVersion, owner); err != nil {
		return errors.Join(fmt.Errorf("server update %s failed: %w", stage, cause), fmt.Errorf("remove update attempt markers: %w", err))
	}
	if err := restorePreviousServerBinary(currentPath, previousPath); err != nil {
		logErr := appendPendingServerUpdateAudit(auditLogger, "update.rollback_failed", "failure", "critical", pending, map[string]any{
			"failure_stage": "restore", "reason": "previous server binary could not be restored",
		})
		return errors.Join(fmt.Errorf("server update %s failed: %w", stage, cause), fmt.Errorf("restore previous server: %w", err), logErr)
	}
	if err := appendPendingServerUpdateAudit(auditLogger, "update.rolled_back", "success", "warning", pending, map[string]any{
		"failure_stage": stage, "reason": "updated server did not become ready",
	}); err != nil {
		return errors.Join(fmt.Errorf("server update %s failed: %w", stage, cause), err)
	}
	if err := restartPreviousServer(currentPath); err != nil {
		return errors.Join(fmt.Errorf("server update %s failed: %w", stage, cause), fmt.Errorf("restart restored server: %w", err))
	}
	return fmt.Errorf("server update %s failed and was rolled back: %w", stage, cause)
}

func rollbackPerUserServerUpdate(ctx context.Context, manager svcmgr.Manager, currentPath, previousPath, dataDirectory, owner string, pending pendingServerUpdate, auditLogger *auditlog.Logger, stage string, cause error) error {
	if _, err := os.Lstat(currentPath + ".update-pending.json"); errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("per-user server update %s failed after startup recovery cleared pending state: %w", stage, cause)
	} else if err != nil {
		return errors.Join(fmt.Errorf("per-user server update %s failed: %w", stage, cause), fmt.Errorf("inspect per-user pending update: %w", err))
	}
	identity, err := currentServiceIdentity()
	if err != nil {
		return err
	}
	stopErr := svcmgr.ControlUser(ctx, manager, "stop", identity.name, identity.launchdLabel)
	if stopErr != nil {
		return errors.Join(fmt.Errorf("per-user server update %s failed: %w", stage, cause), fmt.Errorf("stop per-user server before rollback: %w", stopErr))
	}
	if err := appendPendingServerUpdateAudit(auditLogger, "update.rollback_started", "started", "warning", pending, map[string]any{
		"failure_stage": stage, "reason": "updated server did not become ready",
	}); err != nil {
		return errors.Join(fmt.Errorf("per-user server update %s failed: %w", stage, cause), err)
	}
	if err := removeServerUpdateAttemptMarkers(dataDirectory, pending.AttemptedVersion, owner); err != nil {
		return errors.Join(fmt.Errorf("per-user server update %s failed: %w", stage, cause), fmt.Errorf("remove per-user update attempt markers: %w", err))
	}
	if err := restorePreviousServerBinary(currentPath, previousPath); err != nil {
		logErr := appendPendingServerUpdateAudit(auditLogger, "update.rollback_failed", "failure", "critical", pending, map[string]any{
			"failure_stage": "restore", "reason": "previous server binary could not be restored",
		})
		return errors.Join(fmt.Errorf("per-user server update %s failed: %w", stage, cause), fmt.Errorf("restore previous server: %w", err), logErr)
	}
	if err := appendPendingServerUpdateAudit(auditLogger, "update.rolled_back", "success", "warning", pending, map[string]any{
		"failure_stage": stage, "reason": "updated server did not become ready",
	}); err != nil {
		return errors.Join(fmt.Errorf("per-user server update %s failed: %w", stage, cause), err)
	}
	if err := svcmgr.ControlUser(ctx, manager, "start", identity.name, identity.launchdLabel); err != nil {
		return errors.Join(fmt.Errorf("per-user server update %s failed: %w", stage, cause), fmt.Errorf("start restored per-user server: %w", err))
	}
	return fmt.Errorf("per-user server update %s failed and was rolled back: %w", stage, cause)
}

func waitForServerUpdateReady(ctx context.Context, dataDirectory, version, owner string, timeout time.Duration) error {
	if ctx == nil {
		return errors.New("server update readiness context is required")
	}
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		ready, err := matchingServerUpdateReadyMarker(dataDirectory, version, owner)
		if err != nil {
			return err
		}
		if ready {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline.C:
			return errors.New("updated server did not become ready within the allowed time")
		case <-ticker.C:
		}
	}
}

func rollbackWindowsServiceUpdate(ctx context.Context, currentPath, previousPath, dataDirectory, owner string, pending pendingServerUpdate, auditLogger *auditlog.Logger, stage string, cause error) error {
	identity, err := currentServiceIdentity()
	if err != nil {
		return err
	}
	stopErr := svcmgr.Control(ctx, svcmgr.Windows, "stop", identity.name)
	if stopErr != nil {
		rollbackErr := appendPendingServerUpdateAudit(auditLogger, "update.rollback_failed", "failure", "critical", pending, map[string]any{
			"failure_stage": "stop", "reason": rollbackNoticeReason("stop"),
		})
		noticeErr := writeServerUpdateRollbackNotice(dataDirectory, serverUpdateRollbackNotice{
			PreviousVersion: pending.PreviousVersion, AttemptedVersion: pending.AttemptedVersion,
			FailureStage: "stop", Reason: rollbackNoticeReason("stop"),
		}, owner)
		return errors.Join(fmt.Errorf("windows service update %s failed: %w", stage, cause), fmt.Errorf("stop Windows service before rollback: %w", stopErr), rollbackErr, noticeErr)
	}
	if err := appendPendingServerUpdateAudit(auditLogger, "update.rollback_started", "started", "warning", pending, map[string]any{
		"failure_stage": stage, "reason": "updated server did not become ready",
	}); err != nil {
		return errors.Join(fmt.Errorf("windows service update %s failed: %w", stage, cause), err)
	}
	if err := restorePreviousServerBinary(currentPath, previousPath); err != nil {
		logErr := appendPendingServerUpdateAudit(auditLogger, "update.rollback_failed", "failure", "critical", pending, map[string]any{
			"failure_stage": "restore", "reason": rollbackNoticeReason("restore"),
		})
		noticeErr := writeServerUpdateRollbackNotice(dataDirectory, serverUpdateRollbackNotice{
			PreviousVersion: pending.PreviousVersion, AttemptedVersion: pending.AttemptedVersion,
			FailureStage: "restore", Reason: rollbackNoticeReason("restore"),
		}, owner)
		return errors.Join(fmt.Errorf("windows service update %s failed: %w", stage, cause), fmt.Errorf("restore previous server: %w", err), logErr, noticeErr)
	}
	if err := appendPendingServerUpdateAudit(auditLogger, "update.rolled_back", "success", "warning", pending, map[string]any{
		"failure_stage": stage, "reason": rollbackNoticeReason(stage),
	}); err != nil {
		return errors.Join(fmt.Errorf("windows service update %s failed: %w", stage, cause), err)
	}
	notice := serverUpdateRollbackNotice{
		PreviousVersion: pending.PreviousVersion, AttemptedVersion: pending.AttemptedVersion,
		FailureStage: stage, Reason: rollbackNoticeReason(stage),
	}
	if err := writeServerUpdateRollbackNotice(dataDirectory, notice, owner); err != nil {
		return errors.Join(fmt.Errorf("windows service update %s failed: %w", stage, cause), fmt.Errorf("write rollback notification marker: %w", err))
	}
	if err := removeServerUpdateAttemptMarkers(dataDirectory, pending.AttemptedVersion, owner); err != nil {
		return errors.Join(fmt.Errorf("windows service update %s failed: %w", stage, cause), fmt.Errorf("remove Windows update attempt markers: %w", err))
	}
	if err := svcmgr.Control(ctx, svcmgr.Windows, "start", identity.name); err != nil {
		return errors.Join(fmt.Errorf("windows service update %s failed: %w", stage, cause), fmt.Errorf("start restored Windows service: %w", err))
	}
	return fmt.Errorf("windows service update %s failed and was rolled back: %w", stage, cause)
}

func serverRelaunchArgs(args []string) []string {
	result := make([]string, 0, len(args))
	for index := 0; index < len(args); index++ {
		argument := args[index]
		if argument == "--update" {
			if index+1 < len(args) {
				index++
			}
			continue
		}
		if strings.HasPrefix(argument, "--update=") {
			continue
		}
		if argument == "--maintenance" && index+1 < len(args) && strings.HasPrefix(args[index+1], "update") {
			index++
			if args[index] == "update" && index+1 < len(args) && (args[index+1] == "yes" || args[index+1] == "check") {
				index++
			}
			continue
		}
		if strings.HasPrefix(argument, "--maintenance=update") {
			continue
		}
		result = append(result, argument)
	}
	return result
}
