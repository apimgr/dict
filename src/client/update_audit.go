package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

var cliLogWarning sync.Once

var cliUpdateAuditFields = map[string]map[string]struct{}{
	"cli.update_completed": {
		"old_version": {}, "new_version": {}, "platform": {},
	},
	"cli.update_checksum_invalid": {
		"current_version": {}, "published_version": {}, "platform": {},
	},
	"cli.update_forced": {
		"current_version": {}, "minimum_version": {},
	},
}

func writeCLIUpdateAudit(configuredPath, logLevel, logRotate, logKeep, event string, fields map[string]any, stderr io.Writer, locales ...string) error {
	locale := clientRequestLocale(locales)
	if stderr == nil {
		stderr = os.Stderr
	}
	if err := validateCLIUpdateAuditFields(event, fields); err != nil {
		return errors.New(clientDiagnostic(locale, "cli.error.update_audit_failed", "{detail}", err.Error()))
	}
	path, err := cliLogPath(configuredPath, locale)
	if err != nil && configuredPath != "" {
		cliLogWarning.Do(func() {
			_, _ = fmt.Fprintf(stderr, "%s\n", clientDiagnostic(locale, "cli.error.log_fallback", "{detail}", err.Error()))
		})
		path, err = cliLogPath("", locale)
	}
	if err != nil {
		return err
	}
	record := map[string]any{"timestamp": time.Now().UTC().Format(time.RFC3339), "event": event}
	for key, value := range fields {
		record[key] = value
	}
	line, err := json.Marshal(record)
	if err != nil {
		return errors.New(clientDiagnostic(locale, "cli.error.log_detail", "{action}", "encode update audit event", "{detail}", err.Error()))
	}
	line = append(line, '\n')
	if err := rotateCLIEventLog(path, logRotate, logKeep, time.Now().UTC(), int64(len(line))); err != nil {
		return errors.New(clientDiagnostic(locale, "cli.error.log_detail", "{action}", "rotate audit log", "{detail}", err.Error()))
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0600)
	if err != nil {
		return errors.New(clientDiagnostic(locale, "cli.error.log_detail", "{action}", "open audit log", "{detail}", err.Error()))
	}
	info, statErr := file.Stat()
	if statErr != nil || !info.Mode().IsRegular() {
		_ = file.Close()
		return errors.New(clientDiagnostic(locale, "cli.error.log_not_regular"))
	}
	pathInfo, pathErr := os.Lstat(path)
	if pathErr != nil || !pathInfo.Mode().IsRegular() || pathInfo.Mode()&os.ModeSymlink != 0 || !os.SameFile(info, pathInfo) {
		_ = file.Close()
		return errors.New(clientDiagnostic(locale, "cli.error.log_not_regular"))
	}
	if runtime.GOOS != "windows" {
		if err := file.Chmod(0600); err != nil {
			_ = file.Close()
			return errors.New(clientDiagnostic(locale, "cli.error.log_detail", "{action}", "secure audit log", "{detail}", err.Error()))
		}
	}
	if _, err := file.Write(line); err != nil {
		_ = file.Close()
		return errors.New(clientDiagnostic(locale, "cli.error.log_detail", "{action}", "write update audit event", "{detail}", err.Error()))
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return errors.New(clientDiagnostic(locale, "cli.error.log_detail", "{action}", "flush update audit event", "{detail}", err.Error()))
	}
	if err := file.Close(); err != nil {
		return errors.New(clientDiagnostic(locale, "cli.error.log_detail", "{action}", "close audit log", "{detail}", err.Error()))
	}
	if cliLogSeverityAllowed(event, logLevel) {
		_, err = stderr.Write(line)
		return err
	}
	return nil
}

func validateCLIUpdateAuditFields(event string, fields map[string]any) error {
	allowed, ok := cliUpdateAuditFields[event]
	if !ok {
		return fmt.Errorf("unsupported CLI update audit event %q", event)
	}
	for key := range fields {
		if _, ok := allowed[key]; !ok {
			return fmt.Errorf("unsupported field %q for CLI update audit event", key)
		}
	}
	for key := range allowed {
		value, ok := fields[key].(string)
		if !ok || strings.TrimSpace(value) == "" {
			return fmt.Errorf("missing or invalid field %q for CLI update audit event", key)
		}
	}
	return nil
}

func cliLogSeverityAllowed(event, level string) bool {
	severity := 1
	if strings.Contains(event, "forced") {
		severity = 2
	}
	if strings.Contains(event, "invalid") || strings.Contains(event, "failed") {
		severity = 3
	}
	threshold, ok := map[string]int{"debug": 0, "info": 1, "warn": 2, "error": 3}[strings.ToLower(strings.TrimSpace(level))]
	if !ok {
		threshold = 2
	}
	return severity >= threshold
}

func validCLIRotation(value string) bool {
	parts := strings.Split(strings.TrimSpace(value), ",")
	if len(parts) == 1 {
		return validCLIRotationPart(parts[0])
	}
	if len(parts) != 2 {
		return false
	}
	period := strings.ToLower(strings.TrimSpace(parts[0]))
	return (period == "daily" || period == "weekly" || period == "monthly" || period == "yearly") && validCLISizeRotation(strings.TrimSpace(parts[1]))
}

func validCLIRotationPart(value string) bool {
	value = strings.ToLower(strings.TrimSpace(value))
	return value == "never" || value == "daily" || value == "weekly" || value == "monthly" || value == "yearly" || validCLISizeRotation(value)
}

func validCLISizeRotation(value string) bool {
	value = strings.ToUpper(strings.TrimSpace(value))
	if !strings.HasSuffix(value, "MB") && !strings.HasSuffix(value, "GB") {
		return false
	}
	size, err := parseClientCacheSize(value)
	return err == nil && size > 0
}

func validCLIRetention(value string) bool {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "none" || value == "forever" {
		return true
	}
	if value == "" {
		return false
	}
	suffix := value[len(value)-1]
	if suffix == 'd' || suffix == 'w' || suffix == 'm' {
		count, err := strconv.Atoi(value[:len(value)-1])
		return err == nil && count > 0
	}
	count, err := strconv.Atoi(value)
	return err == nil && count >= 0
}

func rotateCLIEventLog(path, rotation, retention string, now time.Time, incomingBytes int64) error {
	if strings.TrimSpace(rotation) == "" || strings.EqualFold(strings.TrimSpace(rotation), "never") {
		return nil
	}
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) || err == nil && info.Size() == 0 {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New(clientDiagnostic(clientRequestLocale(nil), "cli.error.log_not_regular"))
	}
	if !validCLIRotation(rotation) || !validCLIRetention(retention) {
		return errors.New(clientDiagnostic(clientRequestLocale(nil), "cli.error.log_policy_invalid"))
	}
	rotate := false
	parts := strings.Split(rotation, ",")
	for _, part := range parts {
		part = strings.ToLower(strings.TrimSpace(part))
		if part == "never" {
			continue
		}
		if part == "daily" || part == "weekly" || part == "monthly" || part == "yearly" {
			if cliLogBucket(part, info.ModTime().UTC()) != cliLogBucket(part, now) {
				rotate = true
			}
			continue
		}
		if validCLISizeRotation(part) {
			limit, _ := parseClientCacheSize(part)
			if info.Size()+incomingBytes >= limit {
				rotate = true
			}
		}
	}
	if !rotate {
		return nil
	}
	archive := fmt.Sprintf("%s.rotate-%s", path, now.Format("20060102T150405.000000000Z"))
	if _, err := os.Lstat(archive); err == nil {
		return errors.New(clientDiagnostic(clientRequestLocale(nil), "cli.error.log_archive_exists"))
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Rename(path, archive); err != nil {
		return err
	}
	if err := os.Chmod(archive, 0600); err != nil {
		return err
	}
	return pruneCLIEventLogs(path, retention, now)
}

func cliLogBucket(period string, value time.Time) string {
	switch period {
	case "daily":
		return value.Format("2006-01-02")
	case "weekly":
		year, week := value.ISOWeek()
		return fmt.Sprintf("%04d-%02d", year, week)
	case "monthly":
		return value.Format("2006-01")
	case "yearly":
		return value.Format("2006")
	default:
		return ""
	}
}

func pruneCLIEventLogs(path, retention string, now time.Time) error {
	if retention == "forever" {
		return nil
	}
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		return err
	}
	prefix := filepath.Base(path) + ".rotate-"
	archives := make([]os.FileInfo, 0)
	for _, item := range entries {
		if !strings.HasPrefix(item.Name(), prefix) {
			continue
		}
		info, infoErr := item.Info()
		if infoErr != nil || !info.Mode().IsRegular() {
			continue
		}
		archives = append(archives, info)
	}
	sort.Slice(archives, func(left, right int) bool { return archives[left].ModTime().After(archives[right].ModTime()) })
	if retention == "none" {
		return removeCLIArchives(path, archives)
	}
	if suffix := retention[len(retention)-1]; suffix == 'd' || suffix == 'w' || suffix == 'm' {
		count, _ := strconv.Atoi(retention[:len(retention)-1])
		cutoff := now.AddDate(0, 0, -count)
		switch suffix {
		case 'w':
			cutoff = now.AddDate(0, 0, -7*count)
		case 'm':
			cutoff = now.AddDate(0, -count, 0)
		}
		for _, archive := range archives {
			if archive.ModTime().Before(cutoff) {
				if err := os.Remove(filepath.Join(filepath.Dir(path), archive.Name())); err != nil && !errors.Is(err, os.ErrNotExist) {
					return err
				}
			}
		}
		return nil
	}
	count, _ := strconv.Atoi(retention)
	if count < len(archives) {
		return removeCLIArchives(path, archives[count:])
	}
	return nil
}

func removeCLIArchives(path string, archives []os.FileInfo) error {
	for _, archive := range archives {
		if err := os.Remove(filepath.Join(filepath.Dir(path), archive.Name())); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

func cliLogPath(configured string, locales ...string) (string, error) {
	locale := clientRequestLocale(locales)
	configured = strings.TrimSpace(configured)
	if configured != "" {
		if !filepath.IsAbs(configured) {
			return "", errors.New(clientDiagnostic(locale, "cli.error.log_path_invalid"))
		}
		parent := filepath.Dir(configured)
		info, err := os.Stat(parent)
		if err != nil || !info.IsDir() {
			return "", errors.New(clientDiagnostic(locale, "cli.error.log_parent_missing"))
		}
		if info, err := os.Lstat(configured); err == nil && (!info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0) {
			return "", errors.New(clientDiagnostic(locale, "cli.error.log_not_regular"))
		} else if err != nil && !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
		return configured, nil
	}
	owner := ""
	if buildInfo, ok := debug.ReadBuildInfo(); ok {
		module := strings.Split(strings.Trim(buildInfo.Main.Path, "/"), "/")
		if len(module) > 2 {
			owner = module[len(module)-2]
		}
	}
	if owner == "" {
		return "", errors.New(clientDiagnostic(locale, "cli.error.log_owner_missing"))
	}
	var directory string
	if runtime.GOOS == "windows" {
		root := strings.TrimSpace(os.Getenv("LOCALAPPDATA"))
		if root == "" {
			return "", errors.New(clientDiagnostic(locale, "cli.error.log_localappdata_missing"))
		}
		directory = filepath.Join(root, owner, projectName, "log")
	} else if runtime.GOOS == "darwin" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		directory = filepath.Join(home, "Library", "Logs", owner, projectName)
	} else {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		directory = filepath.Join(home, ".local", "log", owner, projectName)
	}
	if err := os.MkdirAll(directory, 0700); err != nil {
		return "", errors.New(clientDiagnostic(locale, "cli.error.log_detail", "{action}", "create log directory", "{detail}", err.Error()))
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(directory, 0700); err != nil {
			return "", errors.New(clientDiagnostic(locale, "cli.error.log_detail", "{action}", "secure log directory", "{detail}", err.Error()))
		}
	}
	return filepath.Join(directory, "cli.log"), nil
}
