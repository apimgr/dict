package app

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const staleBackupStageAge = 24 * time.Hour

func sweepStaleBackupStaging(directory, projectName string, now time.Time) error {
	entries, err := os.ReadDir(directory)
	if err != nil {
		return fmt.Errorf("read backup directory for stale staging files: %w", err)
	}
	for _, entry := range entries {
		name := entry.Name()
		if !isBackupStagingName(name, projectName) {
			continue
		}
		path := filepath.Join(directory, name)
		info, err := os.Lstat(path)
		if err != nil {
			return fmt.Errorf("inspect stale backup staging path %s: %w", path, err)
		}
		if info.ModTime().After(now.Add(-staleBackupStageAge)) {
			continue
		}
		if info.IsDir() && !strings.HasPrefix(name, ".backup-verify-") {
			continue
		}
		if !info.IsDir() && !info.Mode().IsRegular() {
			continue
		}
		if info.IsDir() {
			err = os.RemoveAll(path)
		} else {
			err = os.Remove(path)
		}
		if err != nil {
			return fmt.Errorf("remove stale backup staging path %s: %w", path, err)
		}
	}
	return nil
}

func isBackupStagingName(name, projectName string) bool {
	if strings.HasPrefix(name, ".backup-verify-") {
		return true
	}
	for _, suffix := range []string{"-daily", "-hourly"} {
		prefix := "." + projectName + suffix + "-"
		if strings.HasPrefix(name, prefix) && strings.HasSuffix(name, ".tmp") && len(name) > len(prefix)+len(".tmp") {
			return true
		}
	}
	return false
}
