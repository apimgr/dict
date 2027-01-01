package backup

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

var ErrProtectedRestoreSetExceedsSize = errors.New("protected restore set exceeds backup size target")

var backupRetentionNamePattern = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2})(?:_(\d{6}))?\.tar\.gz(?:\.enc)?$`)

type RetentionPolicy struct {
	MaxBackups   int
	KeepWeekly   int
	KeepMonthly  int
	KeepYearly   int
	MaxTotalSize int64
}

type retainedArchive struct {
	name string
	date time.Time
	keep bool
}

// ApplyRetention prunes only regular full-backup files matching the project prefix.
func ApplyRetention(directory, projectName string, policy RetentionPolicy) ([]string, error) {
	if !filepath.IsAbs(directory) || strings.TrimSpace(projectName) == "" {
		return nil, fmt.Errorf("backup retention needs an absolute directory and project name")
	}
	if policy.MaxBackups < 1 {
		policy.MaxBackups = 1
	}
	if policy.KeepWeekly < 0 {
		policy.KeepWeekly = 0
	}
	if policy.KeepMonthly < 0 {
		policy.KeepMonthly = 0
	}
	if policy.KeepYearly < 0 {
		policy.KeepYearly = 0
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		return nil, fmt.Errorf("read backup directory for retention: %w", err)
	}
	prefix := projectName + "_backup_"
	archives := make([]retainedArchive, 0)
	protected := make(map[string]bool)
	var rollingSize int64
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || name != projectName+"-daily.tar.gz" && name != projectName+"-daily.tar.gz.enc" && name != projectName+"-hourly.tar.gz" && name != projectName+"-hourly.tar.gz.enc" {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			return nil, fmt.Errorf("inspect rolling backup %s: %w", name, err)
		}
		if !info.Mode().IsRegular() {
			continue
		}
		baseName, baseErr := IncrementalBaseName(filepath.Join(directory, name))
		if baseErr != nil {
			return nil, fmt.Errorf("inspect rolling restore set %s: %w", name, baseErr)
		}
		if baseName != "" {
			protected[baseName] = true
		}
		rollingSize += info.Size()
	}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasPrefix(name, prefix) {
			continue
		}
		if !strings.HasSuffix(name, ".tar.gz") && !strings.HasSuffix(name, ".tar.gz.enc") {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			return nil, fmt.Errorf("inspect backup for retention %s: %w", name, err)
		}
		if !info.Mode().IsRegular() {
			continue
		}
		date := info.ModTime().UTC()
		remainder := strings.TrimPrefix(name, prefix)
		remainder = strings.TrimSuffix(strings.TrimSuffix(remainder, ".enc"), ".tar.gz")
		if match := backupRetentionNamePattern.FindStringSubmatch(remainder + ".tar.gz"); match != nil {
			parsed, parseErr := time.Parse("2006-01-02", match[1])
			if parseErr == nil && match[2] != "" {
				parsedTime, timeErr := time.Parse("150405", match[2])
				if timeErr == nil {
					parsed = time.Date(parsed.Year(), parsed.Month(), parsed.Day(), parsedTime.Hour(), parsedTime.Minute(), parsedTime.Second(), 0, time.UTC)
				}
			}
			if parseErr == nil {
				date = parsed
			}
		}
		archives = append(archives, retainedArchive{name: name, date: date, keep: protected[name]})
	}
	sort.Slice(archives, func(i, j int) bool {
		if archives[i].date.Equal(archives[j].date) {
			return archives[i].name > archives[j].name
		}
		return archives[i].date.After(archives[j].date)
	})
	categories := map[string]int{"yearly": 0, "monthly": 0, "weekly": 0, "daily": 0}
	for index := range archives {
		archive := &archives[index]
		category, limit := retentionCategory(archive.date, policy)
		if archive.keep || categories[category] < limit {
			archive.keep = true
			if !protected[archive.name] {
				categories[category]++
			}
		}
	}
	deleted := make([]string, 0)
	for _, archive := range archives {
		if archive.keep {
			continue
		}
		if err := os.Remove(filepath.Join(directory, archive.name)); err != nil {
			return deleted, fmt.Errorf("remove expired backup %s: %w", archive.name, err)
		}
		deleted = append(deleted, archive.name)
	}
	if policy.MaxTotalSize > 0 {
		total := rollingSize
		kept := make([]retainedArchive, 0, len(archives))
		for _, archive := range archives {
			path := filepath.Join(directory, archive.name)
			info, statErr := os.Stat(path)
			if errors.Is(statErr, os.ErrNotExist) {
				continue
			}
			if statErr != nil {
				return deleted, fmt.Errorf("inspect backup size %s: %w", archive.name, statErr)
			}
			total += info.Size()
			kept = append(kept, archive)
		}
		for index := len(kept) - 1; total > policy.MaxTotalSize && index >= 0; index-- {
			archive := kept[index]
			if protected[archive.name] {
				continue
			}
			info, statErr := os.Stat(filepath.Join(directory, archive.name))
			if statErr != nil {
				return deleted, fmt.Errorf("inspect backup for size pruning %s: %w", archive.name, statErr)
			}
			if err := os.Remove(filepath.Join(directory, archive.name)); err != nil {
				return deleted, fmt.Errorf("remove over-limit backup %s: %w", archive.name, err)
			}
			deleted = append(deleted, archive.name)
			total -= info.Size()
		}
		if total > policy.MaxTotalSize {
			return deleted, ErrProtectedRestoreSetExceedsSize
		}
	}
	return deleted, nil
}

func retentionCategory(date time.Time, policy RetentionPolicy) (string, int) {
	if date.Month() == time.January && date.Day() == 1 && policy.KeepYearly > 0 {
		return "yearly", policy.KeepYearly
	}
	if date.Day() == 1 && policy.KeepMonthly > 0 {
		return "monthly", policy.KeepMonthly
	}
	if date.Weekday() == time.Sunday && policy.KeepWeekly > 0 {
		return "weekly", policy.KeepWeekly
	}
	return "daily", policy.MaxBackups
}
