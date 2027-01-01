package securitylog

import (
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/gofrs/flock"
)

type Event struct {
	Name    string         `json:"event"`
	Level   string         `json:"level"`
	Message string         `json:"msg"`
	Source  string         `json:"source,omitempty"`
	Result  string         `json:"result,omitempty"`
	Details map[string]any `json:"details,omitempty"`
}

type Options struct {
	Path     string
	Format   string
	Rotate   string
	Keep     string
	Compress bool
	AppName  string
	Hostname string
}

type rotationRule struct {
	period string
	bytes  int64
}

type retentionRule struct {
	count   int
	age     time.Duration
	months  int
	forever bool
}

type Logger struct {
	mu        sync.Mutex
	path      string
	lock      *flock.Flock
	format    string
	rotate    []rotationRule
	retention retentionRule
	compress  bool
	appName   string
	hostname  string
	remote    io.Writer
}

// SetRemoteWriter attaches an asynchronous writer for events already committed locally.
func (logger *Logger) SetRemoteWriter(writer io.Writer) {
	if logger == nil {
		return
	}
	logger.mu.Lock()
	logger.remote = writer
	logger.mu.Unlock()
}

func Open(options Options) (*Logger, error) {
	options.Path = filepath.Clean(strings.TrimSpace(options.Path))
	if options.Path == "." || options.Path == "" {
		return nil, errors.New("security log path is required")
	}
	format := strings.ToLower(strings.TrimSpace(options.Format))
	if format == "" {
		format = "fail2ban"
	}
	if !validFormat(format) {
		return nil, fmt.Errorf("unsupported security log format %q", format)
	}
	rotate, err := parseRotation(options.Rotate)
	if err != nil {
		return nil, err
	}
	retention, err := parseRetention(options.Keep)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(options.Path), 0700); err != nil {
		return nil, fmt.Errorf("create security log directory: %w", err)
	}
	if info, err := os.Lstat(options.Path); err == nil {
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return nil, errors.New("security log must be a regular file")
		}
		if info.Mode().Perm() != 0600 {
			if err := os.Chmod(options.Path, 0600); err != nil {
				return nil, fmt.Errorf("set security log permissions: %w", err)
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("inspect security log: %w", err)
	}
	lockPath := options.Path + ".lock"
	if info, err := os.Lstat(lockPath); err == nil {
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return nil, errors.New("security log lock must be a regular file")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("inspect security log lock: %w", err)
	}
	appName := safeText(options.AppName)
	if appName == "" {
		appName = "dict"
	}
	hostname := safeText(options.Hostname)
	if hostname == "" {
		hostname, _ = os.Hostname()
		hostname = safeText(hostname)
	}
	if hostname == "" {
		hostname = "-"
	}
	return &Logger{
		path: options.Path, lock: flock.New(options.Path + ".lock"), format: format,
		rotate: rotate, retention: retention, compress: options.Compress,
		appName: appName, hostname: hostname,
	}, nil
}

func validFormat(value string) bool {
	switch value {
	case "fail2ban", "syslog", "cef", "json", "text":
		return true
	default:
		return false
	}
}

func (logger *Logger) Append(event Event) error {
	if logger == nil {
		return nil
	}
	if strings.TrimSpace(event.Name) == "" {
		return errors.New("security log event name is required")
	}
	if strings.TrimSpace(event.Level) == "" {
		event.Level = "INFO"
	}
	now := time.Now()
	line, err := logger.formatEvent(event, now)
	if err != nil {
		return err
	}
	return logger.appendLine(line, now)
}

// AppendLine writes one preformatted text log record through the logger's
// existing permissions, interprocess lock, rotation, retention and sink path.
func (logger *Logger) AppendLine(line string) error {
	if logger == nil {
		return nil
	}
	if !utf8.ValidString(line) || len(line) < 2 || len(line) > 1<<20 || !strings.HasSuffix(line, "\n") || strings.Count(line, "\n") != 1 {
		return errors.New("formatted log record must be one bounded UTF-8 line")
	}
	for _, character := range line[:len(line)-1] {
		if unicode.IsControl(character) {
			return errors.New("formatted log record contains a control character")
		}
	}
	return logger.appendLine(line, time.Now())
}

// Write lets the standard logger use the configured rotating text log safely.
func (logger *Logger) Write(value []byte) (int, error) {
	if logger == nil {
		return len(value), nil
	}
	line := strings.ToValidUTF8(string(value), "�")
	line = strings.TrimSuffix(line, "\n")
	var sanitized strings.Builder
	for _, character := range line {
		if character == '\n' {
			sanitized.WriteString(`\n`)
		} else if unicode.IsControl(character) {
			sanitized.WriteRune('�')
		} else {
			sanitized.WriteRune(character)
		}
	}
	if err := logger.AppendLine(sanitized.String() + "\n"); err != nil {
		return 0, err
	}
	return len(value), nil
}

// RotateIfNeeded applies configured rotation and retention rules without a
// new log event.
func (logger *Logger) RotateIfNeeded(now time.Time) error {
	if logger == nil {
		return nil
	}
	logger.mu.Lock()
	defer logger.mu.Unlock()
	if err := logger.lock.Lock(); err != nil {
		return fmt.Errorf("lock security log: %w", err)
	}
	defer func() { _ = logger.lock.Unlock() }()
	return logger.rotateIfNeeded(now.UTC(), 0)
}

func (logger *Logger) appendLine(line string, now time.Time) error {
	logger.mu.Lock()
	defer logger.mu.Unlock()
	if err := logger.lock.Lock(); err != nil {
		return fmt.Errorf("lock security log: %w", err)
	}
	defer func() { _ = logger.lock.Unlock() }()
	if err := logger.rotateIfNeeded(now, int64(len(line))); err != nil {
		return err
	}
	file, err := os.OpenFile(logger.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return fmt.Errorf("open security log: %w", err)
	}
	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		return fmt.Errorf("set security log permissions: %w", err)
	}
	_, writeErr := io.WriteString(file, line)
	closeErr := file.Close()
	if writeErr != nil {
		return fmt.Errorf("write security log: %w", writeErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close security log: %w", closeErr)
	}
	if logger.remote != nil {
		_, _ = io.WriteString(logger.remote, line)
	}
	return nil
}

func (logger *Logger) formatEvent(event Event, now time.Time) (string, error) {
	timestamp := now.UTC().Format(time.RFC3339Nano)
	level := strings.ToUpper(safeText(event.Level))
	name := safeText(event.Name)
	message := safeText(event.Message)
	if message == "" {
		message = name
	}
	source := safeText(event.Source)
	result := safeText(event.Result)
	details := cleanDetails(event.Details)
	switch logger.format {
	case "json":
		encoded, err := json.Marshal(struct {
			Time    string         `json:"time"`
			Level   string         `json:"level"`
			Event   string         `json:"event"`
			Message string         `json:"msg"`
			Source  string         `json:"source,omitempty"`
			Result  string         `json:"result,omitempty"`
			Details map[string]any `json:"details,omitempty"`
		}{timestamp, level, name, message, source, result, details})
		if err != nil {
			return "", fmt.Errorf("encode security log event: %w", err)
		}
		return string(encoded) + "\n", nil
	case "fail2ban":
		return now.Format(time.RFC3339) + " [security] " + message + formatDetails(details) + "\n", nil
	case "cef":
		severity := cefSeverity(level)
		extensions := []string{"event=" + cefEscape(name)}
		if source != "" {
			extensions = append(extensions, "source="+cefEscape(source))
		}
		if result != "" {
			extensions = append(extensions, "result="+cefEscape(result))
		}
		keys := make([]string, 0, len(details))
		for key := range details {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			extensions = append(extensions, cefEscape(key)+"="+cefEscape(fmt.Sprint(details[key])))
		}
		return fmt.Sprintf("CEF:0|%s|dict|1|%s|%s|%d|%s\n", cefEscape(logger.appName), cefEscape(name), cefEscape(message), severity, strings.Join(extensions, " ")), nil
	case "syslog":
		priority := 10*8 + syslogSeverity(level)
		return fmt.Sprintf("<%d>1 %s %s %s %d %s - %s %s\n", priority, timestamp, logger.hostname, logger.appName, os.Getpid(), name, message, formatDetails(details)), nil
	default:
		return fmt.Sprintf("%s [%s] %s source=%s result=%s%s\n", now.Format(time.RFC3339), level, name, fallback(source, "-"), fallback(result, "-"), formatDetails(details)), nil
	}
}

func (logger *Logger) rotateIfNeeded(now time.Time, incoming int64) error {
	if len(logger.rotate) == 0 {
		return nil
	}
	info, err := os.Lstat(logger.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect security log for rotation: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("security log must be a regular file")
	}
	rotate := false
	for _, rule := range logger.rotate {
		if rule.bytes > 0 && info.Size()+incoming > rule.bytes {
			rotate = true
		}
		if rule.period != "" && periodChanged(info.ModTime(), now, rule.period) {
			rotate = true
		}
	}
	if !rotate {
		return nil
	}
	archive := logger.path + "." + now.UTC().Format("20060102T150405.000000000Z")
	for suffix := 1; ; suffix++ {
		if _, err := os.Lstat(archive); errors.Is(err, os.ErrNotExist) {
			break
		} else if err != nil {
			return err
		}
		archive = logger.path + "." + now.UTC().Format("20060102T150405.000000000Z") + "." + strconv.Itoa(suffix)
	}
	if err := os.Rename(logger.path, archive); err != nil {
		return fmt.Errorf("rotate security log: %w", err)
	}
	file, err := os.OpenFile(logger.path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		if restoreErr := os.Rename(archive, logger.path); restoreErr != nil {
			return errors.Join(fmt.Errorf("create active security log after rotation: %w", err), fmt.Errorf("restore rotated security log: %w", restoreErr))
		}
		return fmt.Errorf("create active security log after rotation: %w", err)
	}
	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		return fmt.Errorf("set active security log permissions: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close active security log after rotation: %w", err)
	}
	if logger.compress {
		if err := compressFile(archive); err != nil {
			return err
		}
	}
	return logger.pruneArchives(now)
}

func (logger *Logger) pruneArchives(now time.Time) error {
	matches, err := filepath.Glob(logger.path + ".*")
	if err != nil {
		return fmt.Errorf("find security log archives: %w", err)
	}
	type archiveInfo struct {
		path string
		info os.FileInfo
	}
	archives := make([]archiveInfo, 0, len(matches))
	for _, path := range matches {
		if !isArchivePath(logger.path, path) {
			continue
		}
		info, err := os.Lstat(path)
		if err != nil {
			return fmt.Errorf("inspect security log archive: %w", err)
		}
		if info.Mode().IsRegular() && info.Mode()&os.ModeSymlink == 0 {
			archives = append(archives, archiveInfo{path: path, info: info})
		}
	}
	sort.Slice(archives, func(i, j int) bool { return archives[i].info.ModTime().After(archives[j].info.ModTime()) })
	for index, archive := range archives {
		info := archive.info
		remove := false
		switch {
		case logger.retention.forever:
		case logger.retention.count > 0:
			remove = index >= logger.retention.count
		case logger.retention.months > 0:
			remove = info.ModTime().Before(now.AddDate(0, -logger.retention.months, 0))
		case logger.retention.age > 0:
			remove = now.Sub(info.ModTime()) > logger.retention.age
		default:
			remove = true
		}
		if remove {
			if err := os.Remove(archive.path); err != nil {
				return fmt.Errorf("remove expired security log archive: %w", err)
			}
		}
	}
	return nil
}

func isArchivePath(current, path string) bool {
	base := strings.TrimPrefix(filepath.Base(path), filepath.Base(current)+".")
	if base == filepath.Base(path) {
		return false
	}
	base = strings.TrimSuffix(base, ".gz")
	const timestampLength = len("20060102T150405.000000000Z")
	if len(base) < timestampLength {
		return false
	}
	if _, err := time.Parse("20060102T150405.000000000Z", base[:timestampLength]); err != nil {
		return false
	}
	suffix := base[timestampLength:]
	if suffix != "" {
		if !strings.HasPrefix(suffix, ".") {
			return false
		}
		if _, err := strconv.Atoi(strings.TrimPrefix(suffix, ".")); err != nil {
			return false
		}
	}
	return true
}

func parseRotation(value string) ([]rotationRule, error) {
	value = strings.TrimSpace(strings.ToLower(value))
	if value == "" {
		value = "weekly,50mb"
	}
	if value == "never" {
		return nil, nil
	}
	rules := make([]rotationRule, 0, 2)
	for _, part := range strings.Split(value, ",") {
		part = strings.TrimSpace(part)
		switch part {
		case "daily", "weekly", "monthly", "yearly":
			rules = append(rules, rotationRule{period: part})
		default:
			bytes, err := parseSize(part)
			if err != nil {
				return nil, fmt.Errorf("invalid security log rotation %q", part)
			}
			rules = append(rules, rotationRule{bytes: bytes})
		}
	}
	if len(rules) == 0 {
		return nil, errors.New("security log rotation is empty")
	}
	return rules, nil
}

func parseSize(value string) (int64, error) {
	multiplier := int64(1)
	switch {
	case strings.HasSuffix(value, "kb"):
		multiplier = 1024
		value = strings.TrimSuffix(value, "kb")
	case strings.HasSuffix(value, "mb"):
		multiplier = 1024 * 1024
		value = strings.TrimSuffix(value, "mb")
	case strings.HasSuffix(value, "gb"):
		multiplier = 1024 * 1024 * 1024
		value = strings.TrimSuffix(value, "gb")
	}
	number, err := strconv.ParseInt(value, 10, 64)
	if err != nil || number < 1 || number > int64(^uint64(0)>>1)/multiplier {
		return 0, errors.New("invalid rotation size")
	}
	return number * multiplier, nil
}

func parseRetention(value string) (retentionRule, error) {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" || value == "none" {
		return retentionRule{}, nil
	}
	if value == "forever" {
		return retentionRule{forever: true}, nil
	}
	unit := value[len(value)-1]
	if unit == 'd' || unit == 'w' || unit == 'm' {
		number, err := strconv.Atoi(value[:len(value)-1])
		if err != nil || number < 1 {
			return retentionRule{}, errors.New("invalid security log retention")
		}
		switch unit {
		case 'd':
			return retentionRule{age: time.Duration(number) * 24 * time.Hour}, nil
		case 'w':
			return retentionRule{age: time.Duration(number) * 7 * 24 * time.Hour}, nil
		default:
			return retentionRule{months: number}, nil
		}
	}
	count, err := strconv.Atoi(value)
	if err != nil || count < 1 {
		return retentionRule{}, errors.New("invalid security log retention")
	}
	return retentionRule{count: count}, nil
}

func periodChanged(previous, current time.Time, period string) bool {
	previous, current = previous.UTC(), current.UTC()
	switch period {
	case "daily":
		return previous.YearDay() != current.YearDay() || previous.Year() != current.Year()
	case "weekly":
		previousYear, previousWeek := previous.ISOWeek()
		currentYear, currentWeek := current.ISOWeek()
		return previousYear != currentYear || previousWeek != currentWeek
	case "monthly":
		return previous.Year() != current.Year() || previous.Month() != current.Month()
	case "yearly":
		return previous.Year() != current.Year()
	default:
		return false
	}
}

func compressFile(path string) error {
	input, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open security log archive for compression: %w", err)
	}
	defer func() { _ = input.Close() }()
	output, err := os.OpenFile(path+".gz", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return fmt.Errorf("create compressed security log archive: %w", err)
	}
	writer := gzip.NewWriter(output)
	_, copyErr := io.Copy(writer, input)
	closeGzipErr := writer.Close()
	closeFileErr := output.Close()
	if copyErr != nil {
		return fmt.Errorf("compress security log archive: %w", copyErr)
	}
	if closeGzipErr != nil {
		return fmt.Errorf("finish compressed security log archive: %w", closeGzipErr)
	}
	if closeFileErr != nil {
		return fmt.Errorf("close compressed security log archive: %w", closeFileErr)
	}
	if err := os.Remove(path); err != nil {
		return fmt.Errorf("remove uncompressed security log archive: %w", err)
	}
	return nil
}

func cleanDetails(details map[string]any) map[string]any {
	if len(details) == 0 {
		return nil
	}
	cleaned := make(map[string]any, len(details))
	for key, value := range details {
		cleanKey := safeText(key)
		if cleanKey == "" {
			continue
		}
		if text, ok := value.(string); ok {
			cleaned[cleanKey] = safeText(text)
		} else {
			cleaned[cleanKey] = value
		}
	}
	return cleaned
}

func safeText(value string) string {
	var builder strings.Builder
	for _, character := range value {
		if character == '\n' || character == '\r' || unicode.IsControl(character) {
			builder.WriteByte(' ')
		} else {
			builder.WriteRune(character)
		}
	}
	return strings.TrimSpace(builder.String())
}

func formatDetails(details map[string]any) string {
	keys := make([]string, 0, len(details))
	for key := range details {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var builder strings.Builder
	for _, key := range keys {
		builder.WriteByte(' ')
		builder.WriteString(safeText(key))
		builder.WriteByte('=')
		builder.WriteString(quoteValue(fmt.Sprint(details[key])))
	}
	return builder.String()
}

func quoteValue(value string) string {
	value = safeText(value)
	if strings.ContainsAny(value, " =\t") {
		return strconv.Quote(value)
	}
	return value
}

func cefEscape(value string) string {
	value = safeText(value)
	value = strings.ReplaceAll(value, "\\", "\\\\")
	value = strings.ReplaceAll(value, "|", "\\|")
	value = strings.ReplaceAll(value, "=", "\\=")
	return value
}

func cefSeverity(level string) int {
	switch strings.ToUpper(level) {
	case "EMERGENCY", "ALERT", "CRITICAL":
		return 10
	case "ERROR":
		return 8
	case "WARN", "WARNING":
		return 5
	case "DEBUG", "TRACE":
		return 1
	default:
		return 3
	}
}

func syslogSeverity(level string) int {
	switch strings.ToUpper(level) {
	case "EMERGENCY":
		return 0
	case "ALERT":
		return 1
	case "CRITICAL":
		return 2
	case "ERROR":
		return 3
	case "WARN", "WARNING":
		return 4
	case "NOTICE":
		return 5
	case "DEBUG", "TRACE":
		return 7
	default:
		return 6
	}
}

func fallback(value, defaultValue string) string {
	if value == "" {
		return defaultValue
	}
	return value
}
