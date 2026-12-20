package config

import (
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"
)

// PathOptions contains explicit directory and PID overrides.
type PathOptions struct {
	Config string
	Data   string
	Cache  string
	Log    string
	Backup string
	PID    string
}

// Paths contains resolved paths used by the server process.
type Paths struct {
	Config string
	Data   string
	Cache  string
	Log    string
	Backup string
	PID    string
	System bool
}

// ResolvePaths applies flag, environment, and platform-default precedence.
func ResolvePaths(options PathOptions) (Paths, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return Paths{}, fmt.Errorf("resolve home directory: %w", err)
	}
	system := os.Geteuid() == 0
	defaults := defaultPaths(system, home)
	selectPath := func(flagValue, envName, fallback string) (string, error) {
		value := flagValue
		if value == "" {
			value = os.Getenv(envName)
		}
		if value == "" {
			value = fallback
		}
		return safeDirectory(value)
	}
	paths := Paths{System: system}
	if paths.Config, err = selectPath(options.Config, "CONFIG_DIR", defaults.Config); err != nil {
		return Paths{}, fmt.Errorf("invalid config directory: %w", err)
	}
	if paths.Data, err = selectPath(options.Data, "DATA_DIR", defaults.Data); err != nil {
		return Paths{}, fmt.Errorf("invalid data directory: %w", err)
	}
	if paths.Cache, err = selectPath(options.Cache, "CACHE_DIR", defaults.Cache); err != nil {
		return Paths{}, fmt.Errorf("invalid cache directory: %w", err)
	}
	if paths.Log, err = selectPath(options.Log, "LOG_DIR", defaults.Log); err != nil {
		return Paths{}, fmt.Errorf("invalid log directory: %w", err)
	}
	if paths.Backup, err = selectPath(options.Backup, "BACKUP_DIR", defaults.Backup); err != nil {
		return Paths{}, fmt.Errorf("invalid backup directory: %w", err)
	}
	if options.Backup == "" && os.Getenv("BACKUP_DIR") == "" {
		mode := os.FileMode(0700)
		if system {
			mode = 0755
		}
		if err := ensureDirectory(paths.Backup, mode); err != nil {
			if system {
				paths.Backup = filepath.Join(paths.Data, "backup")
			} else {
				paths.Backup = defaults.Backup
			}
		}
	}
	pid := options.PID
	if pid == "" {
		pid = os.Getenv("PID_FILE")
	}
	if pid == "" {
		pid = defaults.PID
	}
	if pid != "" {
		paths.PID, err = SafeDirPath(pid)
		if err != nil {
			return Paths{}, fmt.Errorf("invalid PID file path: %w", err)
		}
		if err := ValidatePIDPath(paths.PID); err != nil {
			return Paths{}, err
		}
	}
	return paths, nil
}

func defaultPaths(system bool, home string) PathOptions {
	if runtime.GOOS == "windows" {
		return windowsPaths(system, os.Getenv("PROGRAMDATA"), os.Getenv("APPDATA"), os.Getenv("LOCALAPPDATA"), home)
	}
	if runtime.GOOS == "darwin" {
		if system {
			root := "/Library/Application Support/apimgr/dict"
			return PathOptions{Config: root, Data: filepath.Join(root, "data"), Cache: "/Library/Caches/apimgr/dict", Log: "/Library/Logs/apimgr/dict", Backup: "/Library/Backups/apimgr/dict", PID: "/var/run/apimgr/dict/dict.pid"}
		}
		root := filepath.Join(home, "Library", "Application Support", "apimgr", "dict")
		return PathOptions{Config: root, Data: filepath.Join(root, "data"), Cache: filepath.Join(home, "Library", "Caches", "apimgr", "dict"), Log: filepath.Join(home, "Library", "Logs", "apimgr", "dict"), Backup: filepath.Join(home, "Library", "Backups", "apimgr", "dict"), PID: filepath.Join(root, "dict.pid")}
	}
	if system {
		return PathOptions{Config: "/etc/apimgr/dict", Data: "/var/lib/apimgr/dict", Cache: "/var/cache/apimgr/dict", Log: "/var/log/apimgr/dict", Backup: "/mnt/Backups/apimgr/dict", PID: "/var/run/apimgr/dict/dict.pid"}
	}
	return PathOptions{
		Config: filepath.Join(home, ".config", "apimgr", "dict"),
		Data:   filepath.Join(home, ".local", "share", "apimgr", "dict"),
		Cache:  filepath.Join(home, ".cache", "apimgr", "dict"),
		Log:    filepath.Join(home, ".local", "log", "apimgr", "dict"),
		Backup: filepath.Join(home, ".local", "share", "Backups", "apimgr", "dict"),
		PID:    filepath.Join(home, ".local", "share", "apimgr", "dict", "dict.pid"),
	}
}

func windowsPaths(system bool, programData, appData, localAppData, home string) PathOptions {
	if localAppData == "" {
		localAppData = filepath.Join(home, "AppData", "Local")
	}
	if system {
		if programData == "" {
			programData = localAppData
		}
		root := filepath.Join(programData, "apimgr", "dict")
		return PathOptions{
			Config: filepath.Join(root, "config"), Data: filepath.Join(root, "data"),
			Cache: filepath.Join(root, "cache"), Log: filepath.Join(root, "logs"),
			Backup: filepath.Join(programData, "Backups", "apimgr", "dict"),
		}
	}
	if appData == "" {
		appData = filepath.Join(home, "AppData", "Roaming")
	}
	config := filepath.Join(appData, "apimgr", "dict")
	data := filepath.Join(localAppData, "apimgr", "dict")
	return PathOptions{
		Config: config, Data: data, Cache: filepath.Join(data, "cache"),
		Log: filepath.Join(data, "logs"),
		Backup: filepath.Join(localAppData, "Backups", "apimgr", "dict"),
	}
}

// Ensure creates configured directories with their required modes and verifies writability.
func (p Paths) Ensure() error {
	mode := os.FileMode(0700)
	if p.System {
		mode = 0755
	}
	if err := ensurePrivateDirectory(p.Config); err != nil {
		return err
	}
	items := []struct {
		path string
		mode os.FileMode
	}{{p.Data, mode}, {p.Cache, mode}, {p.Log, mode}, {p.Backup, mode}}
	if p.PID != "" {
		items = append(items, struct {
			path string
			mode os.FileMode
		}{filepath.Dir(p.PID), mode})
	}
	for _, item := range items {
		if err := ensureDirectory(item.path, item.mode); err != nil {
			return err
		}
	}
	return nil
}

func ensurePrivateDirectory(path string) error {
	logAppSymlinkResolution(path)
	if err := os.MkdirAll(path, 0700); err != nil {
		return fmt.Errorf("create private directory %s: %w", path, err)
	}
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("inspect private directory %s: %w", path, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("private path %s is not a directory", path)
	}
	if err := os.Chmod(path, 0700); err != nil {
		if info.Mode().Perm()&0022 != 0 {
			return fmt.Errorf("private directory %s has unsafe mode %04o: %w", path, info.Mode().Perm(), err)
		}
		log.Printf("WARN: cannot set private directory mode on %s: %v", path, err)
	}
	return nil
}

func ensureDirectory(path string, mode os.FileMode) error {
	logAppSymlinkResolution(path)
	if err := os.MkdirAll(path, mode); err != nil {
		return fmt.Errorf("create directory %s: %w", path, err)
	}
	if err := os.Chmod(path, mode); err != nil {
		return fmt.Errorf("set directory mode on %s: %w", path, err)
	}
	test, err := os.CreateTemp(path, ".write-check-*")
	if err != nil {
		return fmt.Errorf("directory %s is not writable: %w", path, err)
	}
	name := test.Name()
	if err := test.Close(); err != nil {
		_ = os.Remove(name)
		return fmt.Errorf("close directory write check in %s: %w", path, err)
	}
	if err := os.Remove(name); err != nil {
		return fmt.Errorf("remove directory write check in %s: %w", path, err)
	}
	return nil
}

func logAppSymlinkResolution(path string) {
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSymlink == 0 {
		return
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return
	}
	warnConfigurationPath("app-symlink:"+path, "INFO: resolved app path %s -> %s", path, resolved)
}

// SafeDirPath validates a filesystem path without changing its absolute/relative nature.
func SafeDirPath(value string) (string, error) {
	return safeDirectory(value)
}

var errInvalidPIDPath = errors.New("PID path must name a file")

// ValidatePIDPath rejects a path that resolves to a directory.
func ValidatePIDPath(path string) error {
	if filepath.Base(path) == "." || filepath.Base(path) == string(filepath.Separator) {
		return errInvalidPIDPath
	}
	return nil
}
