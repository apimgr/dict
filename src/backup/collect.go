package backup

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// CollectFiles applies the config, asset, SSL, and data selection rules.
func CollectFiles(configDirectory, dataDirectory string, includeData, includeSSL bool) ([]File, error) {
	if !filepath.IsAbs(configDirectory) || !filepath.IsAbs(dataDirectory) {
		return nil, errors.New("backup source directories must be absolute paths")
	}
	files := make(map[string]File)
	addFile := func(source, archivePath string, required bool) error {
		info, err := os.Lstat(source)
		if errors.Is(err, fs.ErrNotExist) && !required {
			return nil
		}
		if err != nil {
			return fmt.Errorf("inspect selected backup file %s: %w", source, err)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("selected backup path %s is not a regular file", source)
		}
		files[archivePath] = File{Source: source, Path: archivePath}
		return nil
	}
	addTree := func(root, archiveRoot string, include func(string) bool) error {
		info, err := os.Lstat(root)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("inspect selected backup directory %s: %w", root, err)
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("selected backup path %s is not a directory", root)
		}
		return filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return fmt.Errorf("walk selected backup path %s: %w", path, walkErr)
			}
			if path == root || entry.IsDir() {
				return nil
			}
			if entry.Type()&os.ModeSymlink != 0 {
				return nil
			}
			entryInfo, err := entry.Info()
			if err != nil {
				return fmt.Errorf("inspect selected backup file %s: %w", path, err)
			}
			if !entryInfo.Mode().IsRegular() {
				return nil
			}
			relative, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			if include != nil && !include(filepath.ToSlash(relative)) {
				return nil
			}
			archivePath := filepath.ToSlash(filepath.Join(archiveRoot, relative))
			files[archivePath] = File{Source: path, Path: archivePath}
			return nil
		})
	}
	if err := addFile(filepath.Join(configDirectory, "server.yml"), "server.yml", true); err != nil {
		return nil, err
	}
	if err := addFile(filepath.Join(configDirectory, "secrets.yml"), "secrets.yml", false); err != nil {
		return nil, err
	}
	for _, directory := range []struct{ source, archive string }{
		{filepath.Join(configDirectory, "server.d"), "server.d"},
		{filepath.Join(configDirectory, "template"), "template"},
	} {
		if err := addTree(directory.source, directory.archive, nil); err != nil {
			return nil, err
		}
	}
	for _, name := range []string{"pgp.pub.asc", "pgp.priv.asc.enc", "keyservers.state"} {
		if err := addFile(filepath.Join(configDirectory, "security", name), filepath.ToSlash(filepath.Join("security", name)), false); err != nil {
			return nil, err
		}
	}
	if includeSSL {
		if err := addTree(filepath.Join(configDirectory, "ssl"), "ssl", nil); err != nil {
			return nil, err
		}
	}
	if err := addTree(filepath.Join(dataDirectory, "assets"), filepath.ToSlash(filepath.Join("data", "assets")), nil); err != nil {
		return nil, err
	}
	if includeData {
		if err := addTree(dataDirectory, "data", func(name string) bool {
			base := strings.ToLower(filepath.Base(name))
			return base != "server.db" && base != "db.cache.db" && base != "server.db-wal" && base != "server.db-shm"
		}); err != nil {
			return nil, err
		}
	}
	result := make([]File, 0, len(files))
	for _, file := range files {
		result = append(result, file)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Path < result[j].Path })
	return result, nil
}
