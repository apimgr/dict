package app

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/apimgr/dict/src/cache"
	"github.com/apimgr/dict/src/config"
	"github.com/apimgr/dict/src/database"
)

type startupResetState struct {
	nodeVersion               string
	databaseVersion           string
	databaseExists            bool
	databaseRecordFound       bool
	dataExists                bool
	firstRun                  bool
	recordSpecVersion         bool
	remoteDatabase            bool
	remoteDatabaseUnavailable bool
	databaseNeedsReset        bool
	nodeNeedsReset            bool
	needsReset                bool
}

type startupResetInspection struct {
	state    startupResetState
	settings config.Values
	options  database.DatabaseOptions
}

func inspectStartupReset(paths config.Paths, databaseDirectory string, defaults config.Values) (startupResetInspection, error) {
	inspection := startupResetInspection{}
	state := &inspection.state
	settings, err := config.LoadReadOnly(paths.Config, defaults)
	if err != nil {
		return inspection, fmt.Errorf("inspect configuration before reset: %w", err)
	}
	hasSavedConfiguration, err := config.HasInstallConfiguration(paths.Config)
	if err != nil {
		return inspection, fmt.Errorf("inspect installation configuration: %w", err)
	}
	state.dataExists, err = hasStoredData(paths.Data)
	if err != nil {
		return inspection, fmt.Errorf("inspect installation data: %w", err)
	}
	if !hasSavedConfiguration {
		settings = config.SeedInitialValues(settings)
	}
	state.nodeVersion = settings.String("server.spec_version", "")
	options, err := databaseOptionsFromSettings(settings, databaseDirectory, projectNameFromExecutable(os.Args[0]), databaseCallbacks{})
	if err != nil {
		return inspection, fmt.Errorf("inspect database settings before reset: %w", err)
	}
	inspection.settings = settings
	inspection.options = options
	driver := strings.ToLower(strings.TrimSpace(settings.String("db.driver", "sqlite")))
	state.remoteDatabase = driver != "sqlite" && driver != "sqlite2" && driver != "sqlite3"
	databaseVersion, databaseExists, err := database.ReadSpecVersion(context.Background(), options)
	if err != nil {
		state.remoteDatabaseUnavailable = state.remoteDatabase
		if state.remoteDatabaseUnavailable {
			log.Printf("WARN: configured remote database is unavailable; startup reset skipped and will be retried")
			return inspection, nil
		}
		return inspection, fmt.Errorf("inspect database version before reset: %w", err)
	}
	state.databaseExists = databaseExists
	state.databaseRecordFound = databaseVersion != ""
	if databaseVersion == "" && state.remoteDatabase {
		localOptions := options
		localOptions.Driver = "sqlite"
		localOptions.URL = ""
		localOptions.Directory = databaseDirectory
		localVersion, localDatabaseExists, localErr := database.ReadSpecVersion(context.Background(), localOptions)
		if localErr != nil {
			return inspection, fmt.Errorf("inspect local database version before reset: %w", localErr)
		}
		state.databaseExists = state.databaseExists || localDatabaseExists
		if localVersion != "" {
			databaseVersion = localVersion
		}
	}
	if !state.databaseExists {
		ignoredDatabasePaths := make([]string, 0, 12)
		primaryPath, pathErr := database.SQLitePath(options.URL, databaseDirectory)
		if pathErr == nil {
			ignoredDatabasePaths = append(ignoredDatabasePaths, primaryPath, primaryPath+"-wal", primaryPath+"-shm", primaryPath+"-journal")
		}
		if state.remoteDatabase {
			if options.MirrorPath != "" {
				ignoredDatabasePaths = append(ignoredDatabasePaths, options.MirrorPath, options.MirrorPath+"-wal", options.MirrorPath+"-shm", options.MirrorPath+"-journal")
			}
			localPath, localPathErr := database.SQLitePath("", databaseDirectory)
			if localPathErr == nil {
				ignoredDatabasePaths = append(ignoredDatabasePaths, localPath, localPath+"-wal", localPath+"-shm", localPath+"-journal")
			}
		}
		state.dataExists, err = hasStoredDataExcept(paths.Data, ignoredDatabasePaths...)
		if err != nil {
			return inspection, fmt.Errorf("inspect installation data: %w", err)
		}
	}
	state.databaseVersion = databaseVersion
	storeExists := state.databaseExists || state.dataExists || state.nodeVersion != ""
	state.firstRun = !storeExists
	state.recordSpecVersion = state.firstRun || (state.nodeVersion != "" && !state.databaseExists)
	state.databaseNeedsReset = state.databaseExists && versionIsBeforeCutoff(databaseVersion)
	state.nodeNeedsReset = storeExists && versionIsBeforeCutoff(state.nodeVersion)
	state.needsReset = state.databaseNeedsReset || state.nodeNeedsReset
	return inspection, nil
}

func applyStartupReset(paths config.Paths, databaseDirectory string, defaults config.Values, inspection startupResetInspection) (startupResetState, error) {
	state := inspection.state
	settings := inspection.settings
	options := inspection.options
	if !appResetActive() {
		if state.needsReset {
			log.Printf("WARN: installation is older than reset cutoff %s; app_reset is not set", resetCutoffAt(time.Now()))
		}
		return state, nil
	}
	if !state.needsReset {
		return state, nil
	}
	if state.databaseNeedsReset {
		cacheConfig, cacheErr := cacheSettings(settings, paths.Config)
		if cacheErr != nil {
			log.Printf("WARN: application cache keys could not be removed during reset: cache configuration is unavailable")
		} else if clearErr := cache.ClearPrefix(context.Background(), cacheConfig); clearErr != nil {
			log.Printf("WARN: application cache keys could not be removed during reset: %v", clearErr)
		}
		if err := database.ResetDatabase(context.Background(), options); err != nil {
			return state, fmt.Errorf("reset application database: %w", err)
		}
	}
	if state.nodeNeedsReset {
		connections, err := config.ReadResetConnectionSettings(paths.Config, defaults)
		if err != nil {
			return state, fmt.Errorf("read database connection settings before reset: %w", err)
		}
		if err := config.WriteResetConnectionSettings(paths.Config, connections); err != nil {
			return state, fmt.Errorf("preserve database connection settings before reset: %w", err)
		}
		kept := []string{
			filepath.Join(paths.Config, "instance.lock"), filepath.Join(paths.Config, "ssl"), filepath.Join(paths.Config, "tor"), filepath.Join(paths.Config, "i2p"),
			filepath.Join(paths.Data, "tor"), filepath.Join(paths.Data, "i2p"),
			filepath.Join(paths.Log, "audit"), filepath.Join(paths.Log, "audit.log"), filepath.Join(paths.Log, "audit.log.anchor"),
		}
		if !state.remoteDatabase {
			databasePath, pathErr := database.SQLitePath(options.URL, databaseDirectory)
			if pathErr != nil {
				return state, fmt.Errorf("preserve current SQLite database during reset: %w", pathErr)
			}
			info, statErr := os.Lstat(databasePath)
			if statErr != nil && !errors.Is(statErr, fs.ErrNotExist) {
				return state, fmt.Errorf("inspect SQLite database during reset: %w", statErr)
			}
			if state.databaseNeedsReset {
				if statErr == nil && info.Mode()&os.ModeSymlink != 0 {
					kept = append(kept, databasePath)
				}
			} else {
				kept = append(kept, databasePath, databasePath+"-wal", databasePath+"-shm", databasePath+"-journal")
			}
		}
		if state.remoteDatabase && !state.databaseNeedsReset && options.MirrorPath != "" {
			kept = append(kept, options.MirrorPath, options.MirrorPath+"-wal", options.MirrorPath+"-shm", options.MirrorPath+"-journal")
		}
		ownedRoots := []string{paths.Config, paths.Data}
		var externalPaths []string
		for _, candidate := range []string{databaseDirectory, paths.Cache, paths.Log, paths.Backup} {
			if pathWithinAny(candidate, ownedRoots) {
				ownedRoots = append(ownedRoots, candidate)
			} else {
				externalPaths = append(externalPaths, candidate)
			}
		}
		if len(externalPaths) > 0 {
			log.Printf("WARN: reset left configured paths outside application-owned directories untouched: %s", strings.Join(externalPaths, ", "))
		}
		if err := resetInstallDirectories(ownedRoots, kept, []string{filepath.Join(paths.Config, "server.yml")}); err != nil {
			return state, fmt.Errorf("reset application directories: %w", err)
		}
		if err := config.CompleteResetConnectionSettings(paths.Config, connections, currentSpecVersion()); err != nil {
			return state, fmt.Errorf("finish reset configuration: %w", err)
		}
	}
	log.Printf("WARN: installation reset; database spec version %q and node spec version %q; required cutoff %s", state.databaseVersion, state.nodeVersion, resetCutoffAt(time.Now()))
	if state.databaseNeedsReset {
		state.databaseVersion = ""
		state.databaseRecordFound = false
	}
	if state.nodeNeedsReset {
		state.nodeVersion = ""
	}
	state.recordSpecVersion = state.recordSpecVersion || state.databaseNeedsReset || state.nodeNeedsReset
	return state, nil
}

func hasStoredData(directory string) (bool, error) {
	return hasStoredDataExcept(directory)
}

func hasStoredDataExcept(directory string, ignoredPaths ...string) (bool, error) {
	info, err := os.Lstat(directory)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return true, nil
	}
	ignored := make(map[string]struct{}, len(ignoredPaths))
	for _, ignoredPath := range ignoredPaths {
		absolute, err := filepath.Abs(ignoredPath)
		if err != nil {
			return false, err
		}
		ignored[filepath.Clean(absolute)] = struct{}{}
	}
	found := false
	err = filepath.WalkDir(directory, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if path == directory || entry.IsDir() {
			return nil
		}
		absolute, err := filepath.Abs(path)
		if err != nil {
			return err
		}
		if _, isIgnored := ignored[filepath.Clean(absolute)]; isIgnored {
			return nil
		}
		found = true
		return fs.SkipAll
	})
	return found, err
}

func versionIsBeforeCutoff(version string) bool {
	return version == "" || version < resetCutoffAt(time.Now())
}

func resetInstallDirectories(roots, preserved, last []string) error {
	absPreserved := make([]string, 0, len(preserved))
	for _, path := range preserved {
		if strings.TrimSpace(path) == "" {
			continue
		}
		absolute, err := filepath.Abs(path)
		if err != nil {
			return err
		}
		absPreserved = append(absPreserved, filepath.Clean(absolute))
	}
	absLast := make(map[string]bool, len(last))
	for _, path := range last {
		absolute, err := filepath.Abs(path)
		if err != nil {
			return err
		}
		absLast[filepath.Clean(absolute)] = true
	}
	seen := make(map[string]bool)
	for _, path := range roots {
		if strings.TrimSpace(path) == "" {
			continue
		}
		absolute, err := filepath.Abs(path)
		if err != nil {
			return err
		}
		root := filepath.Clean(absolute)
		if seen[root] {
			continue
		}
		seen[root] = true
		if root == string(filepath.Separator) {
			return errors.New("refusing to reset a filesystem root")
		}
		info, err := os.Lstat(root)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		linked := info.Mode()&os.ModeSymlink != 0
		if linked {
			resolved, resolveErr := filepath.EvalSymlinks(root)
			if resolveErr != nil {
				return fmt.Errorf("resolve reset path symlink %q: %w", root, resolveErr)
			}
			info, err = os.Stat(resolved)
			if err != nil {
				return fmt.Errorf("inspect reset path target %q: %w", root, err)
			}
		}
		if !info.IsDir() {
			return fmt.Errorf("reset path %q is not a directory", root)
		}
		if pathIsPreserved(root, absPreserved) {
			continue
		}
		entries, err := os.ReadDir(root)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			if err := resetPath(filepath.Join(root, entry.Name()), absPreserved, absLast); err != nil {
				return err
			}
		}
		if linked {
			continue
		}
	}
	for path := range absLast {
		if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("deferred reset path %q disappeared before final write", path)
		} else if err != nil {
			return err
		}
	}
	return nil
}

func pathWithinAny(path string, roots []string) bool {
	abs, err := filepath.Abs(path)
	if err != nil {
		return false
	}
	abs = filepath.Clean(abs)
	for _, root := range roots {
		rootAbs, err := filepath.Abs(root)
		if err != nil {
			continue
		}
		rootAbs = filepath.Clean(rootAbs)
		if abs == rootAbs || pathContains(rootAbs, abs) {
			return true
		}
	}
	return false
}

func resetPath(path string, preserved []string, last map[string]bool) error {
	if last[path] {
		return nil
	}
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		if err := os.Remove(path); err != nil {
			return fmt.Errorf("remove reset path %q: %w", path, err)
		}
		return nil
	}
	if pathIsPreserved(path, preserved) {
		return nil
	}
	if !info.IsDir() {
		if err := os.Remove(path); err != nil {
			return fmt.Errorf("remove reset path %q: %w", path, err)
		}
		return nil
	}
	entries, err := os.ReadDir(path)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if err := resetPath(filepath.Join(path, entry.Name()), preserved, last); err != nil {
			return err
		}
	}
	for _, preserve := range preserved {
		if pathContains(path, preserve) {
			return nil
		}
	}
	for deferred := range last {
		if pathContains(path, deferred) {
			return nil
		}
	}
	return os.RemoveAll(path)
}

func pathIsPreserved(path string, preserved []string) bool {
	for _, preserve := range preserved {
		if path == preserve || pathContains(preserve, path) {
			return true
		}
	}
	return false
}

func pathContains(parent, child string) bool {
	relative, err := filepath.Rel(parent, child)
	return err == nil && relative != "." && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator))
}
