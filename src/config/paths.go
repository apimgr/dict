package config

import (
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"sort"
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

// ResolvePathOptions resolves flag, environment, and platform-default paths without creating files.
func ResolvePathOptions(options PathOptions) (Paths, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return Paths{}, fmt.Errorf("resolve home directory: %w", err)
	}
	system := os.Geteuid() == 0 || windowsSystemMode()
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

// ResolvePaths resolves paths and selects a usable default backup directory.
func ResolvePaths(options PathOptions) (Paths, error) {
	paths, err := ResolvePathOptions(options)
	if err != nil {
		return Paths{}, err
	}
	if options.Backup == "" && os.Getenv("BACKUP_DIR") == "" {
		mode := os.FileMode(0700)
		if paths.System {
			mode = 0755
		}
		if err := ensureDirectory(paths.Backup, mode); err != nil && paths.System {
			paths.Backup = filepath.Join(paths.Data, "backup")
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
	if runtime.GOOS == "freebsd" || runtime.GOOS == "openbsd" || runtime.GOOS == "netbsd" {
		return bsdPaths(system, home)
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

func bsdPaths(system bool, home string) PathOptions {
	if system {
		return PathOptions{
			Config: "/usr/local/etc/apimgr/dict", Data: "/var/db/apimgr/dict",
			Cache: "/var/cache/apimgr/dict", Log: "/var/log/apimgr/dict",
			Backup: "/var/backups/apimgr/dict", PID: "/var/run/apimgr/dict/dict.pid",
		}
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
			drive := filepath.VolumeName(home)
			if drive == "" {
				drive = "C:"
			}
			programData = filepath.Join(drive+string(filepath.Separator), "ProgramData")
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
		Log:    filepath.Join(data, "logs"),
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
		if err := enforcePrivateACL(item.path, true); err != nil {
			return fmt.Errorf("enforce private ACL on %s: %w", item.path, err)
		}
	}
	if p.System && runtime.GOOS != "windows" {
		if err := ensureSystemPathParents(p); err != nil {
			return err
		}
	}
	privateTrees := []string{
		filepath.Join(p.Config, "ssl"), filepath.Join(p.Config, "tor"),
		filepath.Join(p.Config, "i2p"), filepath.Join(p.Data, "assets"),
		filepath.Join(p.Data, "security"), filepath.Join(p.Data, "tor"),
	}
	for _, path := range privateTrees {
		if err := enforcePrivateTree(path); err != nil {
			return err
		}
	}
	return nil
}

func ensureSystemPathParents(paths Paths) error {
	return ensureSystemPathParentsForDefaults(paths, defaultPaths(true, ""))
}

func ensureSystemPathParentsForDefaults(paths Paths, defaults PathOptions) error {
	defaultDirectories := []string{
		defaults.Config, defaults.Data, defaults.Cache, defaults.Log,
		filepath.Dir(defaults.PID),
	}
	defaultDirectorySet := make(map[string]struct{}, len(defaultDirectories))
	organizationParents := make(map[string]struct{}, len(defaultDirectories))
	for _, directory := range defaultDirectories {
		if directory == "" {
			continue
		}
		defaultDirectorySet[filepath.Clean(directory)] = struct{}{}
		parent := filepath.Dir(directory)
		if parent != directory && parent != string(filepath.Separator) {
			organizationParents[filepath.Clean(parent)] = struct{}{}
		}
	}
	for _, directory := range defaultDirectories {
		delete(organizationParents, filepath.Clean(directory))
	}
	actualDirectories := []string{paths.Config, paths.Data, paths.Cache, paths.Log}
	if paths.PID != "" {
		actualDirectories = append(actualDirectories, filepath.Dir(paths.PID))
	}
	for _, directory := range actualDirectories {
		if directory == "" {
			continue
		}
		parent := filepath.Clean(filepath.Dir(directory))
		if _, ok := organizationParents[parent]; !ok {
			continue
		}
		if _, ok := defaultDirectorySet[parent]; ok {
			continue
		}
		if err := ensureSystemOrganizationDirectory(parent); err != nil {
			return err
		}
	}
	return nil
}

func ensureSystemOrganizationDirectory(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("inspect system path parent %s: %w", path, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("system path parent %s is not a directory", path)
	}
	if info.Mode().Perm() == 0755 {
		return nil
	}
	if err := os.Chmod(path, 0755); err != nil {
		return fmt.Errorf("system path parent %s has mode %04o and cannot be repaired: %w", path, info.Mode().Perm(), err)
	}
	log.Printf("INFO: repaired system path parent mode on %s from %04o to 0755", path, info.Mode().Perm())
	return nil
}

func enforcePrivateTree(root string) error {
	if err := ensurePrivateDirectory(root); err != nil {
		return err
	}
	resolved, err := filepath.EvalSymlinks(root)
	if err != nil {
		return fmt.Errorf("resolve private tree %s: %w", root, err)
	}
	return filepath.WalkDir(resolved, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return fmt.Errorf("inspect private path %s: %w", path, err)
		}
		mode := os.FileMode(0600)
		if info.IsDir() {
			mode = 0700
		} else if !info.Mode().IsRegular() {
			return fmt.Errorf("private path %s is not a regular file or directory", path)
		}
		if runtime.GOOS != "windows" && info.Mode().Perm() != mode {
			if err := os.Chmod(path, mode); err != nil {
				return fmt.Errorf("private path %s has mode %04o and cannot be fixed: %w", path, info.Mode().Perm(), err)
			}
			log.Printf("INFO: repaired private path mode on %s from %04o to %04o", path, info.Mode().Perm(), mode)
		}
		if err := enforcePrivateACL(path, info.IsDir()); err != nil {
			return fmt.Errorf("enforce private ACL on %s: %w", path, err)
		}
		return nil
	})
}

// EnforceConfigPrivate secures configuration paths before any configuration
// file is opened. Symlinked app paths are resolved by the filesystem; symlinks
// inside drop-in directories are left untouched.
func EnforceConfigPrivate(directory string) error {
	if err := ensurePrivateDirectory(directory); err != nil {
		return err
	}
	for _, name := range []string{"server.yml", "secrets.yml"} {
		path := filepath.Join(directory, name)
		if err := enforcePrivateFile(path, true); err != nil {
			return err
		}
	}
	for _, name := range []string{"server.d"} {
		dropins := filepath.Join(directory, name)
		_, err := os.Lstat(dropins)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("inspect private configuration directory %s: %w", dropins, err)
		}
		if err := ensurePrivateDirectory(dropins); err != nil {
			return err
		}
		resolved, err := filepath.EvalSymlinks(dropins)
		if err != nil {
			return fmt.Errorf("resolve private configuration directory %s: %w", dropins, err)
		}
		entries, err := os.ReadDir(resolved)
		if err != nil {
			return fmt.Errorf("read private configuration directory %s: %w", dropins, err)
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
		for _, entry := range entries {
			if entry.IsDir() || entry.Type()&os.ModeSymlink != 0 || entry.Name()[0] == '.' || !isConfigDropin(entry.Name()) {
				continue
			}
			if err := enforcePrivateFile(filepath.Join(resolved, entry.Name()), false); err != nil {
				return err
			}
		}
	}
	return nil
}

func isConfigDropin(name string) bool {
	return filepath.Ext(name) == ".yml" || filepath.Ext(name) == ".yaml"
}

func enforcePrivateFile(path string, resolveAppSymlink bool) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect private configuration file %s: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		if !resolveAppSymlink {
			return nil
		}
		resolved, resolveErr := resolvePathForCreate(path)
		if resolveErr != nil {
			return fmt.Errorf("resolve private configuration file %s: %w", path, resolveErr)
		}
		path = resolved
		info, err = os.Stat(path)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("inspect private configuration file %s: %w", path, err)
		}
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("private configuration path %s is not a regular file", path)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
		if err := os.Chmod(path, 0600); err != nil {
			return fmt.Errorf("private configuration file %s has unsafe mode %04o and cannot be fixed: %w", path, info.Mode().Perm(), err)
		}
	}
	if err := enforcePrivateACL(path, false); err != nil {
		return fmt.Errorf("enforce private ACL on %s: %w", path, err)
	}
	return nil
}

func ensurePrivateDirectory(path string) error {
	parent := filepath.Dir(path)
	parentResolved, parentErr := resolvePathForCreate(parent)
	if parentErr != nil {
		return fmt.Errorf("resolve parent directory for %s: %w", path, parentErr)
	}
	parentInfo, statErr := os.Stat(parentResolved)
	if errors.Is(statErr, os.ErrNotExist) {
		parentMode := os.FileMode(0700)
		if os.Geteuid() == 0 {
			parentMode = 0755
		}
		if mkdirErr := os.MkdirAll(parentResolved, parentMode); mkdirErr != nil {
			return fmt.Errorf("create parent directory for %s: %w", path, mkdirErr)
		}
		log.Printf("INFO: created directory %s with mode %04o", parent, parentMode)
	} else if statErr != nil {
		return fmt.Errorf("inspect parent directory for %s: %w", path, statErr)
	}
	if parentInfo == nil {
		parentInfo, statErr = os.Stat(parentResolved)
		if statErr != nil {
			return fmt.Errorf("inspect parent directory for %s: %w", path, statErr)
		}
	}
	if !parentInfo.IsDir() {
		return fmt.Errorf("parent path for %s is not a directory", path)
	}
	logAppSymlinkResolution(path)
	resolved, err := resolvePathForCreate(path)
	if err != nil {
		return fmt.Errorf("resolve private directory %s: %w", path, err)
	}
	before, err := os.Stat(resolved)
	created := errors.Is(err, os.ErrNotExist)
	if err != nil && !created {
		return fmt.Errorf("inspect private directory %s: %w", path, err)
	}
	if err == nil && !before.IsDir() {
		return fmt.Errorf("private path %s is not a directory", path)
	}
	if err := os.MkdirAll(resolved, 0700); err != nil {
		return fmt.Errorf("create private directory %s: %w", path, err)
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return fmt.Errorf("inspect private directory %s: %w", path, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("private path %s is not a directory", path)
	}
	if runtime.GOOS != "windows" {
		if info.Mode().Perm() != 0700 {
			if err := os.Chmod(resolved, 0700); err != nil {
				return fmt.Errorf("private directory %s has unsafe mode %04o and cannot be fixed: %w", path, info.Mode().Perm(), err)
			}
			log.Printf("INFO: repaired private directory mode on %s from %04o to 0700", path, info.Mode().Perm())
		}
	}
	if created {
		log.Printf("INFO: created private directory %s with mode 0700", path)
	}
	if err := enforcePrivateACL(resolved, true); err != nil {
		return fmt.Errorf("enforce private ACL on %s: %w", path, err)
	}
	if err := verifyDirectoryWritable(resolved); err != nil {
		return fmt.Errorf("private directory %s is not writable: %w", path, err)
	}
	return nil
}

func verifyDirectoryWritable(path string) error {
	test, err := os.CreateTemp(path, ".write-check-*")
	if err != nil {
		return err
	}
	testPath := test.Name()
	if err := test.Close(); err != nil {
		closeErr := fmt.Errorf("close directory write check: %w", err)
		if removeErr := os.Remove(testPath); removeErr != nil {
			return errors.Join(closeErr, fmt.Errorf("remove directory write check: %w", removeErr))
		}
		return closeErr
	}
	if err := os.Remove(testPath); err != nil {
		return fmt.Errorf("remove directory write check: %w", err)
	}
	return nil
}

func ensureDirectory(path string, mode os.FileMode) error {
	logAppSymlinkResolution(path)
	resolved, err := resolvePathForCreate(path)
	if err != nil {
		return fmt.Errorf("resolve directory %s: %w", path, err)
	}
	before, err := os.Stat(resolved)
	created := errors.Is(err, os.ErrNotExist)
	if err != nil && !created {
		return fmt.Errorf("inspect directory %s: %w", path, err)
	}
	if err == nil && !before.IsDir() {
		return fmt.Errorf("path %s is not a directory", path)
	}
	if err := os.MkdirAll(resolved, mode); err != nil {
		return fmt.Errorf("create directory %s: %w", path, err)
	}
	if created {
		log.Printf("INFO: created directory %s with mode %04o", path, mode.Perm())
	}
	if runtime.GOOS != "windows" {
		if !created && before.Mode().Perm() != mode.Perm() {
			if err := os.Chmod(resolved, mode); err != nil {
				return fmt.Errorf("directory %s has mode %04o and cannot be fixed: %w", path, before.Mode().Perm(), err)
			}
			log.Printf("INFO: repaired directory mode on %s from %04o to %04o", path, before.Mode().Perm(), mode.Perm())
		}
	}
	test, err := os.CreateTemp(resolved, ".write-check-*")
	if err != nil {
		return fmt.Errorf("directory %s is not writable: %w", path, err)
	}
	name := test.Name()
	if err := test.Close(); err != nil {
		closeErr := fmt.Errorf("close directory write check in %s: %w", path, err)
		if removeErr := os.Remove(name); removeErr != nil {
			return errors.Join(closeErr, fmt.Errorf("remove failed directory write check in %s: %w", path, removeErr))
		}
		return closeErr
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
