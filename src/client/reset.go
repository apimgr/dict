package main

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/gofrs/flock"
	"gopkg.in/yaml.v3"
)

var (
	errClientAlreadyRunning      = errors.New("already running")
	errClientInstanceLockInvalid = errors.New("client instance lock is not a regular file")
	errClientLocalAppDataMissing = errors.New("LOCALAPPDATA is not set")
)

var (
	clientAppResetEnabled        = true
	clientAppResetCutoff         = "202701010828"
	clientAppResetFloor          = ""
	clientAppResetBaselineCutoff = "202612311211"
	clientSpecVersion            = "202701010244"
)

func clientResetCutoffAt(now time.Time) string {
	cutoff := clientAppResetBaselineCutoff
	if clientAppResetEnabled && validClientSpecVersion(clientAppResetCutoff) && clientAppResetCutoff <= now.UTC().Format("200601021504") && clientAppResetCutoff > cutoff {
		cutoff = clientAppResetCutoff
	}
	if validClientSpecVersion(clientAppResetFloor) && clientAppResetFloor > cutoff {
		cutoff = clientAppResetFloor
	}
	return cutoff
}

func currentClientSpecVersionAt(now time.Time) string {
	version := clientSpecVersion
	if cutoff := clientResetCutoffAt(now); cutoff > version {
		version = cutoff
	}
	return version
}

func currentClientSpecVersion() string {
	return currentClientSpecVersionAt(time.Now())
}

func clientResetActive() bool {
	return clientAppResetEnabled || validClientSpecVersion(clientAppResetFloor)
}

func prepareClientStateWithLock(defaultConfigPath, locale string, lock *flock.Flock) error {
	configDirectory := filepath.Dir(defaultConfigPath)
	dataDirectory, err := clientDataDirectory()
	if err != nil {
		return clientResetError(locale, err)
	}
	cacheDirectory, err := clientCacheDirectory()
	if err != nil {
		return clientResetError(locale, err)
	}
	logDirectory, err := clientLogDirectory()
	if err != nil {
		return clientResetError(locale, err)
	}
	configStateExists, err := clientConfigStateExists(configDirectory)
	if err != nil {
		return clientResetError(locale, err)
	}
	stateExists, err := anyClientStateExists([]string{dataDirectory, cacheDirectory})
	if err != nil {
		return clientResetError(locale, err)
	}
	logStateExists, err := clientAuditLogExists(logDirectory)
	if err != nil {
		return clientResetError(locale, err)
	}
	stateExists = stateExists || logStateExists
	stateExists = stateExists || configStateExists
	version, found, err := clientSpecVersionFromFile(defaultConfigPath)
	if err != nil {
		return clientResetError(locale, err)
	}
	stale := found && (!validClientSpecVersion(version) || version < clientResetCutoffAt(time.Now()))
	if !found && stateExists {
		stale = true
	}
	resetLockExclusive := false
	resetActive := clientResetActive()
	if stale && resetActive {
		if err := lockClientStateForReset(lock); err != nil {
			return clientResetError(locale, err)
		}
		resetLockExclusive = true
		for _, directory := range []struct {
			path string
			keep func(string, fs.FileInfo) bool
		}{
			{path: configDirectory, keep: keepClientConfigEntry},
			{path: dataDirectory, keep: keepClientDataEntry},
			{path: cacheDirectory, keep: neverKeepClientEntry},
			{path: logDirectory, keep: keepSharedClientLogEntry},
		} {
			if err := clearClientDirectory(directory.path, directory.keep); err != nil {
				return clientResetError(locale, err)
			}
		}
	}
	if (!found && !stateExists) || (stale && resetActive) {
		if err := ensureClientConfig(defaultConfigPath, true, locale); err != nil {
			return err
		}
	}
	if resetLockExclusive {
		if err := lockClientStateForUse(lock); err != nil {
			return clientResetError(locale, err)
		}
	}
	return nil
}

func acquireClientInstanceLock(configDirectory string) (*flock.Flock, error) {
	if err := os.MkdirAll(configDirectory, 0700); err != nil {
		return nil, err
	}
	path := filepath.Join(configDirectory, "instance.lock")
	info, err := os.Lstat(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	if err == nil && (info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular()) {
		return nil, errClientInstanceLockInvalid
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		return nil, err
	}
	if err := file.Close(); err != nil {
		return nil, err
	}
	lock := flock.New(path, flock.SetFlag(os.O_RDWR), flock.SetPermissions(0600))
	ok, err := lock.TryRLock()
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errClientAlreadyRunning
	}
	return lock, nil
}

func lockClientStateForReset(lock *flock.Flock) error {
	if err := lock.Unlock(); err != nil {
		return err
	}
	ok, err := lock.TryLock()
	if err != nil {
		return err
	}
	if !ok {
		return errClientAlreadyRunning
	}
	return nil
}

func lockClientStateForUse(lock *flock.Flock) error {
	if err := lock.Unlock(); err != nil {
		return err
	}
	ok, err := lock.TryRLock()
	if err != nil {
		return err
	}
	if !ok {
		return errClientAlreadyRunning
	}
	return nil
}

func removeUnknownClientConfigKeys(path string, writable bool) {
	if !writable {
		return
	}
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		path = resolved
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		return
	}
	decoder := yaml.NewDecoder(strings.NewReader(string(contents)))
	var document yaml.Node
	if err := decoder.Decode(&document); err != nil {
		return
	}
	var trailing yaml.Node
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return
	}
	if !pruneUnknownClientKeys(&document, "") {
		return
	}
	updated, err := yaml.Marshal(&document)
	if err != nil {
		return
	}
	if err := writeClientPrivateFile(path+".bak", contents); err != nil {
		return
	}
	_ = writeClientPrivateFile(path, updated)
}

func pruneUnknownClientKeys(node *yaml.Node, parent string) bool {
	if node.Kind == yaml.DocumentNode {
		changed := false
		for _, child := range node.Content {
			changed = pruneUnknownClientKeys(child, parent) || changed
		}
		return changed
	}
	if node.Kind != yaml.MappingNode {
		return false
	}
	changed := false
	retained := node.Content[:0]
	for index := 0; index+1 < len(node.Content); index += 2 {
		key, value := node.Content[index], node.Content[index+1]
		name := key.Value
		if !knownClientConfigKey(parent, name) {
			changed = true
			continue
		}
		childPath := name
		if parent != "" {
			childPath = parent + "." + name
		}
		if value.Kind == yaml.MappingNode {
			changed = pruneUnknownClientKeys(value, childPath) || changed
		}
		retained = append(retained, key, value)
	}
	node.Content = retained
	return changed
}

func knownClientConfigKey(parent, key string) bool {
	allowed := map[string]map[string]bool{
		"":         {"app": true, "server": true, "auth": true, "output": true, "terminal": true, "tui": true, "display": true, "logging": true, "cache": true, "update": true, "debug": true, "defaults": true},
		"app":      {"spec_version": true},
		"server":   {"url": true, "api_version": true, "timeout": true},
		"auth":     {"token": true, "token_file": true},
		"output":   {"format": true, "quiet": true, "verbose": true},
		"terminal": {"color": true, "emoji": true, "pager": true},
		"tui":      {"enabled": true, "mouse": true, "unicode": true, "theme": true},
		"display":  {"mode": true},
		"logging":  {"level": true, "file": true, "rotate": true, "retention": true},
		"cache":    {"response_expiry": true, "max_size": true},
		"update":   {"auto_install": true},
		"defaults": {"lang": true, "database": true, "strategy": true, "language": true},
	}
	return allowed[parent][key]
}

func writeClientPrivateFile(path string, contents []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	temporary, err := os.CreateTemp(filepath.Dir(path), ".dict-cli-config-*")
	if err != nil {
		return err
	}
	temporaryPath := temporary.Name()
	defer func() { _ = os.Remove(temporaryPath) }()
	if err := temporary.Chmod(0600); err != nil {
		_ = temporary.Close()
		return err
	}
	if _, err := temporary.Write(contents); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	return replaceClientConfigFile(temporaryPath, path)
}

func clientResetError(locale string, err error) error {
	switch {
	case errors.Is(err, errClientAlreadyRunning):
		return errors.New(clientDiagnostic(locale, "cli.error.client_already_running"))
	case errors.Is(err, errClientInstanceLockInvalid):
		return errors.New(clientDiagnostic(locale, "cli.error.client_lock_invalid"))
	case errors.Is(err, errClientLocalAppDataMissing):
		return errors.New(clientDiagnostic(locale, "cli.error.localappdata_missing"))
	}
	return errors.New(clientDiagnostic(locale, "cli.error.reset_failed", "{detail}", err.Error()))
}

func validClientSpecVersion(version string) bool {
	if len(version) != 12 {
		return false
	}
	for _, digit := range version {
		if digit < '0' || digit > '9' {
			return false
		}
	}
	return true
}

func clientDataDirectory() (string, error) {
	if runtime.GOOS == "windows" {
		root := strings.TrimSpace(os.Getenv("LOCALAPPDATA"))
		if root == "" {
			return "", errClientLocalAppDataMissing
		}
		return filepath.Join(root, "apimgr", projectName, "client", "data"), nil
	}
	if runtime.GOOS == "darwin" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		return filepath.Join(home, "Library", "Application Support", "apimgr", projectName, "client", "data"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".local", "share", "apimgr", projectName, "client", "data"), nil
}

func clientLogDirectory() (string, error) {
	if runtime.GOOS == "windows" {
		root := strings.TrimSpace(os.Getenv("LOCALAPPDATA"))
		if root == "" {
			return "", errClientLocalAppDataMissing
		}
		return filepath.Join(root, "apimgr", projectName, "log"), nil
	}
	if runtime.GOOS == "darwin" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		return filepath.Join(home, "Library", "Logs", "apimgr", projectName), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".local", "log", "apimgr", projectName), nil
}

func anyClientStateExists(paths []string) (bool, error) {
	for _, path := range paths {
		entries, err := os.ReadDir(path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return false, err
		}
		if len(entries) > 0 {
			return true, nil
		}
	}
	return false, nil
}

func clientAuditLogExists(directory string) (bool, error) {
	for _, name := range []string{"cli.log"} {
		info, err := os.Lstat(filepath.Join(directory, name))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return false, err
		}
		if info.Mode().IsRegular() {
			return true, nil
		}
	}
	return false, nil
}

func clientConfigStateExists(directory string) (bool, error) {
	entries, err := os.ReadDir(directory)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	for _, entry := range entries {
		if entry.IsDir() || !isClientConfigFile(entry.Name()) {
			continue
		}
		if isClientConfigBackup(entry.Name()) {
			continue
		}
		return true, nil
	}
	return false, nil
}

func isClientConfigFile(name string) bool {
	base := name
	if isClientConfigBackup(name) {
		base = strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(name, ".bak"), ".orig"), "~")
	}
	if base == "server.yml" || base == "secrets.yml" {
		return false
	}
	extension := strings.ToLower(filepath.Ext(base))
	return extension == ".yml" || extension == ".yaml"
}

func isClientConfigBackup(name string) bool {
	return strings.HasSuffix(name, ".bak") || strings.HasSuffix(name, ".orig") || strings.HasSuffix(name, "~")
}

func clientSpecVersionFromFile(path string) (string, bool, error) {
	contents, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	var document struct {
		App struct {
			SpecVersion string `yaml:"spec_version"`
		} `yaml:"app"`
	}
	if err := yaml.Unmarshal(contents, &document); err != nil {
		return "", false, nil
	}
	version := strings.TrimSpace(document.App.SpecVersion)
	return version, version != "", nil
}

func keepClientConfigEntry(name string, info fs.FileInfo) bool {
	if info.IsDir() {
		return true
	}
	return !isClientConfigFile(name)
}

func keepClientDataEntry(name string, info fs.FileInfo) bool {
	return info.IsDir() && (name == "tor" || name == "i2p")
}

func neverKeepClientEntry(string, fs.FileInfo) bool { return false }

func keepSharedClientLogEntry(string, fs.FileInfo) bool {
	return true
}

func clearClientDirectory(path string, keep func(string, fs.FileInfo) bool) error {
	entries, err := os.ReadDir(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, entry := range entries {
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if keep(entry.Name(), info) {
			continue
		}
		if err := os.RemoveAll(filepath.Join(path, entry.Name())); err != nil {
			return err
		}
	}
	return nil
}
