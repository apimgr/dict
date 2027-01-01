package config

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// RecordSpecVersion writes installation state to server.yml.
func (m *Manager) RecordSpecVersion(version string) error {
	path := filepath.Join(m.directory, "server.yml")
	resolved, err := resolveConfigWritePath(path)
	if err != nil {
		return fmt.Errorf("resolve server configuration path: %w", err)
	}
	path = resolved
	m.mu.Lock()
	m.sources["server.spec_version"] = path
	m.mu.Unlock()
	return m.Set("server.spec_version", version)
}

// RemoveSpecVersion removes the server.yml copy of the version record.
func (m *Manager) RemoveSpecVersion() error {
	path := filepath.Join(m.directory, "server.yml")
	_, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	path, err = resolveConfigWritePath(path)
	if err != nil {
		return fmt.Errorf("resolve server configuration path: %w", err)
	}
	return removeYAMLKey(path, "server.spec_version")
}

// HasInstallConfiguration reports whether an installation has any settings files.
func HasInstallConfiguration(directory string) (bool, error) {
	rootInfo, err := os.Lstat(directory)
	if err == nil && rootInfo.Mode()&os.ModeSymlink != 0 {
		return true, nil
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}
	if err == nil && !rootInfo.IsDir() {
		return false, nil
	}
	for _, path := range []string{filepath.Join(directory, "server.yml"), filepath.Join(directory, "secrets.yml")} {
		if _, err := os.Lstat(path); err == nil {
			return true, nil
		} else if !errors.Is(err, fs.ErrNotExist) {
			return false, err
		}
	}
	dropins := filepath.Join(directory, "server.d")
	info, err := os.Lstat(dropins)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return true, nil
	}
	if !info.IsDir() {
		return false, nil
	}
	entries, err := os.ReadDir(dropins)
	if err != nil {
		return false, err
	}
	for _, entry := range entries {
		if entry.IsDir() || strings.HasPrefix(entry.Name(), ".") || strings.HasSuffix(entry.Name(), ".bak") || strings.HasSuffix(entry.Name(), "~") || strings.HasSuffix(entry.Name(), ".orig") {
			continue
		}
		if strings.HasSuffix(entry.Name(), ".yml") || strings.HasSuffix(entry.Name(), ".yaml") {
			return true, nil
		}
	}
	return false, nil
}

// ReadResetConnectionSettings reads only saved database connection values without expanding references.
func ReadResetConnectionSettings(directory string, defaults Values) (Values, error) {
	dir, err := safeDirectory(directory)
	if err != nil {
		return nil, err
	}
	files := []string{filepath.Join(dir, "server.yml")}
	dropins := filepath.Join(dir, "server.d")
	if info, err := os.Lstat(dropins); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			dropins, err = filepath.EvalSymlinks(dropins)
			if err != nil {
				return nil, err
			}
		}
		info, err = os.Stat(dropins)
		if err != nil {
			return nil, err
		}
		if !info.IsDir() {
			return nil, fmt.Errorf("configuration drop-in path %s is not a directory", dropins)
		}
		entries, err := os.ReadDir(dropins)
		if err != nil {
			return nil, err
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
		for _, entry := range entries {
			name := entry.Name()
			if entry.IsDir() || strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".bak") || strings.HasSuffix(name, "~") || strings.HasSuffix(name, ".orig") {
				continue
			}
			if strings.HasSuffix(name, ".yml") || strings.HasSuffix(name, ".yaml") {
				files = append(files, filepath.Join(dropins, name))
			}
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	files = append(files, filepath.Join(dir, "secrets.yml"))
	merged := make(map[string]any)
	for _, path := range files {
		values, err := readOnlyConfigFile(path, map[string]any(defaults))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("read reset connection settings from %s: %w", path, err)
		}
		if filepath.Base(path) == "secrets.yml" {
			values = filterSecretValues(values, "")
		}
		merge(merged, values, map[string]any(defaults))
	}
	hasSavedConfiguration, err := HasInstallConfiguration(dir)
	if err != nil {
		return nil, fmt.Errorf("inspect configuration before preserving reset connections: %w", err)
	}
	if !hasSavedConfiguration {
		seeded := SeedInitialValues(defaults)
		if databaseSettings, ok := seeded["db"].(map[string]any); ok {
			merged["db"] = databaseSettings
		}
	}
	connections := make(map[string]any)
	if databaseSettings, ok := merged["db"].(map[string]any); ok {
		connections["db"] = databaseSettings
	}
	return Values(connections), nil
}

// WriteResetConnectionSettings atomically keeps only connection settings for a reset.
func WriteResetConnectionSettings(directory string, connections Values) error {
	serverValues, secretValues := resetConnectionValues(connections, 0)
	secretBytes, err := yaml.Marshal(secretValues)
	if err != nil {
		return err
	}
	serverBytes, err := yaml.Marshal(serverValues)
	if err != nil {
		return err
	}
	secretPath, err := resolveConfigWritePath(filepath.Join(directory, "secrets.yml"))
	if err != nil {
		return fmt.Errorf("resolve reset secrets configuration: %w", err)
	}
	if err := writeConfigAtomic(secretPath, secretBytes); err != nil {
		return fmt.Errorf("write reset secrets configuration: %w", err)
	}
	serverPath, err := resolveConfigWritePath(filepath.Join(directory, "server.yml"))
	if err != nil {
		return fmt.Errorf("resolve reset server configuration: %w", err)
	}
	if err := writeConfigAtomic(serverPath, serverBytes); err != nil {
		return fmt.Errorf("write reset server configuration: %w", err)
	}
	return nil
}

// CompleteResetConnectionSettings atomically replaces the in-progress reset marker with its final version.
func CompleteResetConnectionSettings(directory string, connections Values, version string) error {
	serverValues, _ := resetConnectionValues(connections, version)
	serverBytes, err := yaml.Marshal(serverValues)
	if err != nil {
		return err
	}
	serverPath, err := resolveConfigWritePath(filepath.Join(directory, "server.yml"))
	if err != nil {
		return fmt.Errorf("resolve reset server configuration: %w", err)
	}
	if err := writeConfigAtomic(serverPath, serverBytes); err != nil {
		return fmt.Errorf("write final reset server configuration: %w", err)
	}
	return nil
}

func resetConnectionValues(connections Values, version any) (map[string]any, map[string]any) {
	serverValues := make(map[string]any)
	secretValues := make(map[string]any)
	if databaseSettings, ok := connections["db"].(map[string]any); ok {
		collectResetConnectionValues(databaseSettings, "db", serverValues, secretValues)
	}
	setNested(serverValues, "server.spec_version", version)
	return serverValues, secretValues
}

func collectResetConnectionValues(values map[string]any, prefix string, serverValues, secretValues map[string]any) {
	for key, value := range values {
		path := prefix + "." + key
		if nested, ok := value.(map[string]any); ok {
			collectResetConnectionValues(nested, path, serverValues, secretValues)
			continue
		}
		if !strings.HasPrefix(path, "db.") {
			continue
		}
		target := serverValues
		if isSecretConfigKey(path, value) {
			target = secretValues
		}
		setNested(target, path, value)
	}
}

func resolveConfigWritePath(path string) (string, error) {
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return path, nil
		}
		return "", err
	}
	if info.Mode()&os.ModeSymlink == 0 {
		return path, nil
	}
	target, err := os.Readlink(path)
	if err != nil {
		return "", err
	}
	if !filepath.IsAbs(target) {
		target = filepath.Join(filepath.Dir(path), target)
	}
	if resolved, err := filepath.EvalSymlinks(target); err == nil {
		return resolved, nil
	}
	parent, err := filepath.EvalSymlinks(filepath.Dir(target))
	if err != nil {
		return "", err
	}
	return filepath.Join(parent, filepath.Base(target)), nil
}
