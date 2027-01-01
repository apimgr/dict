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

// LoadReadOnly merges configuration files without creating or
// changing permissions on any path. It is intended for maintenance checks
// that must inspect effective values before authorizing a write.
func LoadReadOnly(directory string, defaults Values) (Values, error) {
	dir, err := safeDirectory(directory)
	if err != nil {
		return nil, err
	}
	files := []string{filepath.Join(dir, "server.yml")}
	dropDir := filepath.Join(dir, "server.d")
	if info, err := os.Lstat(dropDir); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			dropDir, err = filepath.EvalSymlinks(dropDir)
			if err != nil {
				return nil, err
			}
		}
		info, err = os.Stat(dropDir)
		if err != nil {
			return nil, err
		}
		if !info.IsDir() {
			return nil, fmt.Errorf("configuration drop-in path %s is not a directory", dropDir)
		}
		entries, err := os.ReadDir(dropDir)
		if err != nil {
			return nil, err
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
		for _, entry := range entries {
			name := entry.Name()
			if entry.IsDir() || strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".bak") || strings.HasSuffix(name, "~") || strings.HasSuffix(name, ".orig") {
				continue
			}
			if filepath.Ext(name) == ".yml" || filepath.Ext(name) == ".yaml" {
				files = append(files, filepath.Join(dropDir, name))
			}
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	files = append(files, filepath.Join(dir, "secrets.yml"))

	merged := cloneMap(map[string]any(defaults))
	for _, path := range files {
		values, err := readOnlyConfigFile(path, map[string]any(defaults))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("read configuration %s: %w", path, err)
		}
		if path == filepath.Join(dir, "secrets.yml") {
			values = filterSecretValues(values, "")
		}
		merge(merged, values, map[string]any(defaults))
	}
	return ExpandReferences(Values(merged)), nil
}

func readOnlyConfigFile(path string, defaults map[string]any) (Values, error) {
	readPath := path
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		readPath, err = filepath.EvalSymlinks(path)
		if err != nil {
			return nil, err
		}
		info, err = os.Stat(readPath)
		if err != nil {
			return nil, err
		}
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	data, err := os.ReadFile(readPath)
	if err != nil {
		return nil, err
	}
	var root yaml.Node
	if err := yaml.Unmarshal(data, &root); err != nil {
		return nil, err
	}
	if len(root.Content) == 0 || root.Content[0].Kind != yaml.MappingNode {
		return nil, errors.New("configuration root must be a YAML mapping")
	}
	value, err := decodeNode(root.Content[0], path, "", defaults, defaults, nil)
	if err != nil {
		return nil, err
	}
	values, ok := value.(map[string]any)
	if !ok {
		return nil, errors.New("configuration root must be a YAML mapping")
	}
	return Values(values), nil
}

// CreateServerConfigIfMissing creates only the base server.yml with the
// standard initial listener values. It never reads or writes secrets.yml.
func CreateServerConfigIfMissing(directory string, initialPort int) (bool, error) {
	dir, err := safeDirectory(directory)
	if err != nil {
		return false, err
	}
	if err := ensurePrivateDirectory(dir); err != nil {
		return false, err
	}
	path := filepath.Join(dir, "server.yml")
	exists, err := initialFileExists(path)
	if err != nil || exists {
		return false, err
	}
	if initialPort < 1 || initialPort > 65535 {
		initialPort = defaultHTTPPort()
	}
	values := map[string]any{"server": map[string]any{"address": "[::]", "port": initialPort}}
	serialized, err := yaml.Marshal(values)
	if err != nil {
		return false, err
	}
	content := "# Base configuration. Files in server.d/ override it, credentials are in secrets.yml; see docs/configuration.md.\n" + string(serialized)
	if err := writeInitialFile(path, content); err != nil {
		return false, err
	}
	return true, nil
}
