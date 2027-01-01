package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"github.com/apimgr/dict/src/common/i18n"
)

type cliRelease struct {
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
}

type cliDiscovery struct {
	Name          string                `json:"name"`
	Version       string                `json:"version"`
	CLIVersions   map[string]cliRelease `json:"cli_versions"`
	CLIMinVersion string                `json:"cli_min_version"`
}

var (
	clientStableVersionPattern     = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)
	clientSemverBetaVersionPattern = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)-beta$`)
	clientTimestampBetaPattern     = regexp.MustCompile(`^[0-9]{14}-beta$`)
	clientDevelVersionPattern      = regexp.MustCompile(`^[0-9a-fA-F]{7,12}$`)
	clientSHA256Pattern            = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
)

func fetchCLIDiscovery(serverURL *url.URL, timeout time.Duration, locales ...string) (cliDiscovery, error) {
	return fetchCLIDiscoveryWithCache(serverURL, timeout, responseCacheConfig{}, locales...)
}

func fetchCLIDiscoveryWithCache(serverURL *url.URL, timeout time.Duration, cache responseCacheConfig, locales ...string) (cliDiscovery, error) {
	if serverURL == nil {
		return cliDiscovery{}, errors.New(clientDiagnostic(clientRequestLocale(locales), "cli.error.discovery_empty_server"))
	}
	requestURL := *serverURL
	requestURL.Path = strings.TrimRight(serverURL.Path, "/") + "/api/autodiscover"
	requestURL.RawQuery = ""
	requestURL.Fragment = ""
	request, err := http.NewRequest(http.MethodGet, requestURL.String(), nil)
	if err != nil {
		return cliDiscovery{}, errors.New(clientDiagnostic(clientRequestLocale(locales), "cli.error.discovery_detail", "{action}", "create request", "{detail}", err.Error()))
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Accept-Language", clientRequestLocale(locales))
	request.Header.Set("User-Agent", projectName+"-cli/"+Version)
	client := &http.Client{Timeout: timeout, CheckRedirect: func(request *http.Request, via []*http.Request) error {
		if len(via) > 0 && strings.EqualFold(via[0].URL.Scheme, "https") && !strings.EqualFold(request.URL.Scheme, "https") {
			return errors.New(clientDiagnostic(clientRequestLocale(locales), "cli.error.update_redirect_https"))
		}
		if len(via) > 0 && !strings.EqualFold(request.URL.Host, via[0].URL.Host) {
			return errors.New(clientDiagnostic(clientRequestLocale(locales), "cli.error.discovery_redirect_host"))
		}
		if len(via) >= 3 {
			return errors.New(clientDiagnostic(clientRequestLocale(locales), "cli.error.discovery_redirect_limit"))
		}
		return nil
	}}
	response, err := cache.do(client, request, 0, 0)
	if err != nil {
		return cliDiscovery{}, errors.New(clientDiagnostic(clientRequestLocale(locales), "cli.error.discovery_detail", "{action}", "request", "{detail}", err.Error()))
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return cliDiscovery{}, errors.New(clientDiagnostic(clientRequestLocale(locales), "cli.error.discovery_status", "{status}", response.Status))
	}
	var envelope struct {
		OK   bool         `json:"ok"`
		Data cliDiscovery `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&envelope); err != nil {
		return cliDiscovery{}, errors.New(clientDiagnostic(clientRequestLocale(locales), "cli.error.discovery_invalid", "{detail}", err.Error()))
	}
	if !envelope.OK || envelope.Data.Name != projectName {
		return cliDiscovery{}, errors.New(clientDiagnostic(clientRequestLocale(locales), "cli.error.discovery_project", "{project}", projectName))
	}
	for platform, release := range envelope.Data.CLIVersions {
		if !validCLIPlatform(platform) || clientVersionFormat(release.Version) == "" || !clientSHA256Pattern.MatchString(release.SHA256) {
			delete(envelope.Data.CLIVersions, platform)
		}
	}
	if clientVersionFormat(envelope.Data.CLIMinVersion) == "" {
		envelope.Data.CLIMinVersion = ""
	}
	return envelope.Data, nil
}

func validCLIPlatform(value string) bool {
	parts := strings.Split(value, "-")
	if len(parts) != 2 {
		return false
	}
	return (parts[0] == "linux" || parts[0] == "darwin" || parts[0] == "windows" || parts[0] == "freebsd") && (parts[1] == "amd64" || parts[1] == "arm64")
}

func clientVersionFormat(value string) string {
	switch {
	case clientStableVersionPattern.MatchString(value):
		return "stable"
	case clientSemverBetaVersionPattern.MatchString(value):
		return "semver-beta"
	case clientTimestampBetaPattern.MatchString(value):
		if _, err := time.Parse("20060102150405", strings.TrimSuffix(value, "-beta")); err == nil {
			return "timestamp-beta"
		}
		return ""
	case clientDevelVersionPattern.MatchString(value):
		return "devel"
	default:
		return ""
	}
}

func cliVersionNeedsUpdate(current, published string) bool {
	currentFormat, publishedFormat := clientVersionFormat(current), clientVersionFormat(published)
	if currentFormat == "" || publishedFormat == "" || currentFormat != publishedFormat {
		return true
	}
	if currentFormat == "devel" {
		return !strings.EqualFold(current, published)
	}
	comparison, comparable := compareCLIReleaseVersions(current, published, currentFormat)
	return !comparable || comparison < 0
}

func cliVersionMeetsMinimum(current, minimum string) bool {
	currentFormat, minimumFormat := clientVersionFormat(current), clientVersionFormat(minimum)
	if minimum == "" || minimumFormat == "" {
		return true
	}
	if currentFormat == "" || currentFormat != minimumFormat {
		return false
	}
	if currentFormat == "devel" {
		return strings.EqualFold(current, minimum)
	}
	comparison, comparable := compareCLIReleaseVersions(current, minimum, currentFormat)
	return comparable && comparison >= 0
}

func compareCLIReleaseVersions(left, right, format string) (int, bool) {
	if format == "timestamp-beta" {
		return strings.Compare(left[:14], right[:14]), true
	}
	left = strings.TrimSuffix(left, "-beta")
	right = strings.TrimSuffix(right, "-beta")
	leftParts, rightParts := strings.Split(left, "."), strings.Split(right, ".")
	if len(leftParts) != 3 || len(rightParts) != 3 {
		return 0, false
	}
	for index := range leftParts {
		leftValue, leftErr := strconv.ParseUint(leftParts[index], 10, 64)
		rightValue, rightErr := strconv.ParseUint(rightParts[index], 10, 64)
		if leftErr != nil || rightErr != nil {
			return 0, false
		}
		if leftValue < rightValue {
			return -1, true
		}
		if leftValue > rightValue {
			return 1, true
		}
	}
	return 0, true
}

func currentCLIPlatform() string {
	return runtime.GOOS + "-" + runtime.GOARCH
}

func currentCLIBinaryName() string {
	name := projectName + "-cli-" + currentCLIPlatform()
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	return name
}

func downloadAndReplaceCLI(serverURL *url.URL, apiVersion, token string, release cliRelease, timeout time.Duration, logPath, logLevel, logRotate, logKeep string, stderr io.Writer, locale string) (string, error) {
	if serverURL == nil {
		return "", errors.New(clientDiagnostic(locale, "cli.error.discovery_empty_server"))
	}
	if serverURL.Scheme != "https" && !isLocalURLHost(serverURL.Hostname()) {
		return "", errors.New(i18n.Text(locale, "cli.update.https_required"))
	}
	if !clientSHA256Pattern.MatchString(release.SHA256) || clientVersionFormat(release.Version) == "" {
		return "", errors.New(clientDiagnostic(locale, "cli.error.update_metadata_invalid"))
	}
	name := currentCLIBinaryName()
	executable, err := os.Executable()
	if err != nil {
		return "", errors.New(clientDiagnostic(locale, "cli.error.update_detail", "{action}", "locate installed client", "{detail}", err.Error()))
	}
	executable, err = filepath.EvalSymlinks(executable)
	if err != nil {
		return "", errors.New(clientDiagnostic(locale, "cli.error.update_detail", "{action}", "resolve installed client path", "{detail}", err.Error()))
	}
	installedInfo, err := os.Lstat(executable)
	if err != nil || !installedInfo.Mode().IsRegular() || installedInfo.Mode()&os.ModeSymlink != 0 {
		return "", errors.New(clientDiagnostic(locale, "cli.error.update_file_invalid", "{path}", executable))
	}
	tempDir, err := cliUpdateTempDir(locale)
	if err != nil {
		return "", err
	}
	defer func() { _ = os.RemoveAll(tempDir) }()
	staged := filepath.Join(tempDir, "cli.update.tmp")
	requestURL := *serverURL
	requestURL.Path = strings.TrimRight(serverURL.Path, "/") + "/api/" + apiVersion + "/cli/binaries/" + url.PathEscape(name)
	requestURL.RawQuery = ""
	requestURL.Fragment = ""
	request, err := http.NewRequest(http.MethodGet, requestURL.String(), nil)
	if err != nil {
		return "", errors.New(clientDiagnostic(locale, "cli.error.update_detail", "{action}", "create download request", "{detail}", err.Error()))
	}
	request.Header.Set("Accept", "application/octet-stream")
	request.Header.Set("Accept-Language", clientRequestLocale([]string{locale}))
	request.Header.Set("User-Agent", projectName+"-cli/"+Version)
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	client := &http.Client{Timeout: timeout, CheckRedirect: func(request *http.Request, via []*http.Request) error {
		if len(via) > 0 && strings.EqualFold(via[0].URL.Scheme, "https") && !strings.EqualFold(request.URL.Scheme, "https") {
			return errors.New(clientDiagnostic(locale, "cli.error.update_redirect_https"))
		}
		if len(via) > 0 && !strings.EqualFold(request.URL.Host, via[0].URL.Host) {
			return errors.New(clientDiagnostic(locale, "cli.error.update_redirect_host"))
		}
		if len(via) >= 3 {
			return errors.New(clientDiagnostic(locale, "cli.error.update_redirect_limit"))
		}
		return nil
	}}
	response, err := client.Do(request)
	if err != nil {
		return "", errors.New(clientDiagnostic(locale, "cli.error.update_detail", "{action}", "download update", "{detail}", err.Error()))
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return "", errors.New(clientDiagnostic(locale, "cli.error.update_status", "{status}", response.Status))
	}
	stageFile, err := os.OpenFile(staged, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return "", errors.New(clientDiagnostic(locale, "cli.error.update_detail", "{action}", "create update staging file", "{detail}", err.Error()))
	}
	hash := sha256.New()
	_, copyErr := io.Copy(io.MultiWriter(stageFile, hash), response.Body)
	syncErr := stageFile.Sync()
	closeErr := stageFile.Close()
	if copyErr != nil {
		return "", errors.New(clientDiagnostic(locale, "cli.error.update_detail", "{action}", "write update", "{detail}", copyErr.Error()))
	}
	if syncErr != nil {
		return "", errors.New(clientDiagnostic(locale, "cli.error.update_detail", "{action}", "flush update", "{detail}", syncErr.Error()))
	}
	if closeErr != nil {
		return "", errors.New(clientDiagnostic(locale, "cli.error.update_detail", "{action}", "close update", "{detail}", closeErr.Error()))
	}
	if !strings.EqualFold(hex.EncodeToString(hash.Sum(nil)), release.SHA256) {
		_ = writeCLIUpdateAudit(logPath, logLevel, logRotate, logKeep, "cli.update_checksum_invalid", map[string]any{"current_version": runningCLIVersion(), "published_version": release.Version, "platform": currentCLIPlatform()}, stderr, locale)
		return "", errors.New(i18n.Text(locale, "cli.update_checksum_invalid"))
	}
	if err := replaceCLIBinary(staged, executable, installedInfo.Mode().Perm(), locale); err != nil {
		return "", err
	}
	return executable, nil
}

func replaceCLIBinary(staged, executable string, mode os.FileMode, locales ...string) error {
	locale := clientRequestLocale(locales)
	newPath := filepath.Join(filepath.Dir(executable), "."+filepath.Base(executable)+".new")
	newFile, err := os.OpenFile(newPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return errors.New(clientDiagnostic(locale, "cli.error.update_write_denied", "{path}", executable, "{detail}", err.Error()))
	}
	removeNew := true
	defer func() {
		_ = newFile.Close()
		if removeNew {
			_ = os.Remove(newPath)
		}
	}()
	if err := copyCLIFile(newFile, staged); err != nil {
		return errors.New(clientDiagnostic(locale, "cli.error.update_detail", "{action}", "stage replacement beside installed client", "{detail}", err.Error()))
	}
	if err := newFile.Chmod(mode); err != nil {
		return errors.New(clientDiagnostic(locale, "cli.error.update_detail", "{action}", "set replacement permissions", "{detail}", err.Error()))
	}
	if err := newFile.Sync(); err != nil {
		return errors.New(clientDiagnostic(locale, "cli.error.update_detail", "{action}", "flush replacement", "{detail}", err.Error()))
	}
	if err := newFile.Close(); err != nil {
		return errors.New(clientDiagnostic(locale, "cli.error.update_detail", "{action}", "close replacement", "{detail}", err.Error()))
	}
	if err := replaceCLIFile(newPath, executable); err != nil {
		return errors.New(clientDiagnostic(locale, "cli.error.update_detail", "{action}", "replace installed client {path}", "{path}", executable, "{detail}", err.Error()))
	}
	removeNew = false
	if directory, err := os.Open(filepath.Dir(executable)); err == nil {
		_ = directory.Sync()
		_ = directory.Close()
	}
	return nil
}

func cliUpdateTempDir(locales ...string) (string, error) {
	locale := clientRequestLocale(locales)
	root := strings.TrimSpace(os.Getenv("TMPDIR"))
	if root == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", errors.New(clientDiagnostic(locale, "cli.error.update_detail", "{action}", "locate update temporary directory", "{detail}", err.Error()))
		}
		root = filepath.Join(home, ".local", "tmp")
	}
	owner := ""
	if buildInfo, ok := debug.ReadBuildInfo(); ok {
		module := strings.Split(strings.Trim(buildInfo.Main.Path, "/"), "/")
		if len(module) > 2 {
			owner = module[len(module)-2]
		}
	}
	if owner == "" {
		return "", errors.New(clientDiagnostic(locale, "cli.error.update_owner_missing"))
	}
	runs := filepath.Join(root, owner, projectName, "runs")
	if err := os.MkdirAll(runs, 0700); err != nil {
		return "", errors.New(clientDiagnostic(locale, "cli.error.update_detail", "{action}", "create update temporary directory", "{detail}", err.Error()))
	}
	return os.MkdirTemp(runs, projectName+"-")
}

func copyCLIFile(destination *os.File, source string) error {
	input, err := os.Open(source)
	if err != nil {
		return err
	}
	defer func() { _ = input.Close() }()
	_, err = io.Copy(destination, input)
	return err
}

func isLocalURLHost(host string) bool {
	if strings.EqualFold(host, "localhost") || strings.HasSuffix(strings.ToLower(host), ".localhost") {
		return true
	}
	address := net.ParseIP(strings.Trim(host, "[]"))
	return address != nil && address.IsLoopback()
}

func runningCLIVersion() string {
	if Version != "devel" {
		return Version
	}
	if clientVersionFormat(CommitID) != "" {
		return CommitID
	}
	return Version
}

type clientRestart struct {
	path string
	args []string
}

func (restart clientRestart) Error() string { return "CLI update installed" }

func parseClientUpdateArgs(enabled bool, commandArgs []string, locale string) (string, []string, error) {
	if !enabled {
		return "", commandArgs, nil
	}
	if len(commandArgs) > 0 && (commandArgs[0] == "check" || commandArgs[0] == "yes") {
		if len(commandArgs) > 1 {
			return "", nil, usageError{message: i18n.Text(locale, "cli.error.update_action")}
		}
		return commandArgs[0], nil, nil
	}
	if len(commandArgs) > 0 {
		return "", nil, usageError{message: i18n.Text(locale, "cli.error.update_action")}
	}
	return "yes", nil, nil
}

func checkAndUpdateCLI(serverURL *url.URL, apiVersion, token string, automatic bool, action string, interactive bool, input io.Reader, output io.Writer, timeout time.Duration, originalArgs []string, logPath, logLevel, logRotate, logKeep string, stderr io.Writer, locale string, caches ...responseCacheConfig) (io.Reader, bool, error) {
	cache := responseCacheConfig{}
	if len(caches) > 0 {
		cache = caches[0]
	}
	discovery, err := fetchCLIDiscoveryWithCache(serverURL, timeout, cache, locale)
	if err != nil {
		if action != "" {
			return input, true, errors.New(updateMessage(locale, "cli.error.update_failed", "{reason}", err.Error()))
		}
		return input, false, nil
	}
	release, found := discovery.CLIVersions[currentCLIPlatform()]
	if !found {
		if action == "check" || action == "yes" {
			_, _ = fmt.Fprintln(output, i18n.Text(locale, "cli.update_none"))
			return input, true, nil
		}
		return input, false, nil
	}
	current := runningCLIVersion()
	needsUpdate := cliVersionNeedsUpdate(current, release.Version)
	forced := !cliVersionMeetsMinimum(current, discovery.CLIMinVersion)
	if action == "check" {
		if needsUpdate {
			_, _ = fmt.Fprintln(output, updateMessage(locale, "cli.update_available", "{version}", release.Version, "{current}", current))
		} else {
			_, _ = fmt.Fprintln(output, updateMessage(locale, "cli.update_current", "{version}", current))
		}
		return input, true, nil
	}
	install := action == "yes" || automatic && !interactive && needsUpdate
	if interactive && needsUpdate && action == "" {
		var accepted bool
		var reader *bufio.Reader
		accepted, reader, err = promptCLIUpdate(input, output, release.Version, locale)
		input = reader
		if err != nil {
			return input, false, err
		}
		install = accepted
	}
	if install && needsUpdate {
		installed, installErr := downloadAndReplaceCLI(serverURL, apiVersion, token, release, timeout, logPath, logLevel, logRotate, logKeep, stderr, locale)
		if installErr != nil {
			return input, true, errors.New(updateMessage(locale, "cli.error.update_failed", "{reason}", installErr.Error()))
		}
		if err := writeCLIUpdateAudit(logPath, logLevel, logRotate, logKeep, "cli.update_completed", map[string]any{"old_version": current, "new_version": release.Version, "platform": currentCLIPlatform()}, stderr, locale); err != nil {
			_, _ = fmt.Fprintln(stderr, clientDiagnostic(locale, "cli.error.update_audit_failed", "{detail}", err.Error()))
		}
		return input, true, clientRestart{path: installed, args: append([]string(nil), originalArgs...)}
	}
	if action == "yes" && forced {
		_ = writeCLIUpdateAudit(logPath, logLevel, logRotate, logKeep, "cli.update_forced", map[string]any{"current_version": current, "minimum_version": discovery.CLIMinVersion}, stderr, locale)
		return input, true, errors.New(updateMessage(locale, "cli.update_minimum", "{minimum}", discovery.CLIMinVersion, "{binary}", projectName))
	}
	if action == "yes" {
		_, _ = fmt.Fprintln(output, updateMessage(locale, "cli.update_current", "{version}", current))
		return input, true, nil
	}
	if forced {
		_ = writeCLIUpdateAudit(logPath, logLevel, logRotate, logKeep, "cli.update_forced", map[string]any{"current_version": current, "minimum_version": discovery.CLIMinVersion}, stderr, locale)
		return input, false, errors.New(updateMessage(locale, "cli.update_minimum", "{minimum}", discovery.CLIMinVersion, "{binary}", projectName))
	}
	return input, false, nil
}

func promptCLIUpdate(input io.Reader, output io.Writer, version, locale string) (bool, *bufio.Reader, error) {
	reader, ok := input.(*bufio.Reader)
	if !ok {
		reader = bufio.NewReader(input)
	}
	if _, err := io.WriteString(output, updateMessage(locale, "cli.update_prompt", "{version}", version)); err != nil {
		return false, reader, err
	}
	answer, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return false, reader, errors.New(clientDiagnostic(locale, "cli.error.update_detail", "{action}", "read update confirmation", "{detail}", err.Error()))
	}
	accepted, choiceErr := parseSetupChoice(answer, false, locale)
	if choiceErr != nil {
		return false, reader, choiceErr
	}
	return accepted, reader, nil
}

func updateMessage(locale, key string, replacements ...string) string {
	message := i18n.Text(locale, key)
	for index := 0; index+1 < len(replacements); index += 2 {
		message = strings.ReplaceAll(message, replacements[index], replacements[index+1])
	}
	return message
}
