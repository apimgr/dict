package config

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Watch reloads configuration after config or asset files change and reports when its watcher stops.
func (m *Manager) Watch(ctx context.Context, interval time.Duration, onChange func(Values)) <-chan struct{} {
	done := make(chan struct{})
	if interval <= 0 {
		interval = 500 * time.Millisecond
	}
	dropDir, err := resolveDropinDirectory(m.directory)
	if err != nil {
		log.Printf("ERROR: resolve configuration drop-ins: %v", err)
		close(done)
		return done
	}
	previous, err := fingerprint(m.directory, dropDir)
	if err != nil {
		log.Printf("ERROR: fingerprint configuration files: %v", err)
	}
	go func() {
		defer close(done)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				current, err := fingerprint(m.directory, dropDir)
				if err != nil {
					log.Printf("ERROR: fingerprint configuration files: %v", err)
					continue
				}
				if current == previous {
					continue
				}
				values, err := m.Load()
				if err != nil {
					log.Printf("ERROR: reload configuration: %v", err)
					continue
				}
				previous = current
				if onChange != nil {
					onChange(values)
				}
			}
		}
	}()
	return done
}

func fingerprint(directory, dropDir string) (string, error) {
	paths := []string{filepath.Join(directory, "server.yml"), filepath.Join(directory, "secrets.yml")}
	paths = append(paths, dropDir)
	entries, err := os.ReadDir(dropDir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".bak") || strings.HasSuffix(name, "~") || strings.HasSuffix(name, ".orig") {
			continue
		}
		if !strings.HasSuffix(name, ".yml") && !strings.HasSuffix(name, ".yaml") {
			continue
		}
		path := filepath.Join(dropDir, name)
		paths = append(paths, path)
		if entry.Type()&os.ModeSymlink != 0 {
			resolved, err := filepath.EvalSymlinks(path)
			if err != nil {
				continue
			}
			logConfigurationSymlink(path, resolved)
			paths = append(paths, resolved)
		}
	}
	assets := filepath.Join(directory, "assets")
	assetRoot := assets
	assetInfo, statErr := os.Lstat(assets)
	if statErr == nil && assetInfo.Mode()&os.ModeSymlink != 0 {
		resolved, resolveErr := filepath.EvalSymlinks(assets)
		if resolveErr == nil {
			logConfigurationSymlink(assets, resolved)
			paths = append(paths, assets, resolved)
			assetRoot = resolved
		}
	}
	err = filepath.WalkDir(assetRoot, func(path string, entry fs.DirEntry, walkErr error) error {
		if errors.Is(walkErr, fs.ErrNotExist) {
			return filepath.SkipDir
		}
		if walkErr != nil {
			return walkErr
		}
		if path != assetRoot {
			paths = append(paths, path)
			if entry.Type()&os.ModeSymlink != 0 {
				resolved, err := filepath.EvalSymlinks(path)
				if err == nil {
					logConfigurationSymlink(path, resolved)
					paths = append(paths, resolved)
				}
			}
		}
		return nil
	})
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	sort.Strings(paths)
	hasher := sha256.New()
	for _, path := range paths {
		info, err := os.Lstat(path)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			return "", err
		}
		if _, err := fmt.Fprintf(hasher, "%s\x00%o\x00", path, info.Mode()); err != nil {
			return "", err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			target, err := os.Readlink(path)
			if err != nil {
				return "", err
			}
			_, _ = io.WriteString(hasher, target)
			continue
		}
		if !info.Mode().IsRegular() {
			continue
		}
		file, err := os.Open(path)
		if err != nil {
			return "", err
		}
		_, copyErr := io.Copy(hasher, file)
		closeErr := file.Close()
		if copyErr != nil {
			return "", copyErr
		}
		if closeErr != nil {
			return "", closeErr
		}
	}
	return fmt.Sprintf("%x", hasher.Sum(nil)), nil
}
