package audit

import (
	"bufio"
	"compress/gzip"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/gofrs/flock"
)

const zeroHash = "0000000000000000000000000000000000000000000000000000000000000000"

var ulidAlphabet = []byte("0123456789ABCDEFGHJKMNPQRSTVWXYZ")

type Actor struct {
	Type      string `json:"type"`
	ID        string `json:"id,omitempty"`
	IP        string `json:"ip,omitempty"`
	UserAgent string `json:"user_agent,omitempty"`
}

type Event struct {
	Name     string         `json:"-"`
	Category string         `json:"-"`
	Severity string         `json:"-"`
	Actor    Actor          `json:"-"`
	Source   string         `json:"-"`
	Result   string         `json:"-"`
	Target   map[string]any `json:"-"`
	Details  map[string]any `json:"-"`
	Reason   string         `json:"-"`
}

type Entry struct {
	ID       string         `json:"id"`
	Time     string         `json:"time"`
	Event    string         `json:"event"`
	Category string         `json:"category"`
	Severity string         `json:"severity"`
	Actor    Actor          `json:"actor"`
	Source   string         `json:"source,omitempty"`
	Target   map[string]any `json:"target,omitempty"`
	Details  map[string]any `json:"details,omitempty"`
	Reason   string         `json:"reason,omitempty"`
	Result   string         `json:"result"`
	Prev     string         `json:"prev"`
}

type Options struct {
	Rotate           string
	Keep             string
	Compress         bool
	IncludeUserAgent bool
}

type rotationTrigger struct {
	period string
	bytes  int64
}

type retentionPolicy struct {
	count    int
	maxAge   time.Duration
	forever  bool
	noRetain bool
}

type Logger struct {
	path             string
	mu               sync.Mutex
	flock            *flock.Flock
	rotate           []rotationTrigger
	keep             retentionPolicy
	compress         bool
	includeUserAgent bool
	remote           io.Writer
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

func Open(path string) (*Logger, error) {
	return OpenWithOptions(path, Options{Rotate: "daily", Keep: "none", IncludeUserAgent: true})
}

func OpenWithOptions(path string, options Options) (*Logger, error) {
	path = filepath.Clean(path)
	if path == "." || strings.TrimSpace(path) == "" {
		return nil, errors.New("audit log path is required")
	}
	if !validFilename(filepath.Base(path)) {
		return nil, errors.New("audit log filename is invalid")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, fmt.Errorf("create audit log directory: %w", err)
	}
	info, err := os.Lstat(path)
	if err == nil && (!info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0) {
		return nil, errors.New("audit log must be a regular file")
	}
	if err == nil && info.Mode().Perm() != 0600 {
		if err := os.Chmod(path, 0600); err != nil {
			return nil, fmt.Errorf("set audit log permissions: %w", err)
		}
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("inspect audit log: %w", err)
	}
	lockPath := path + ".lock"
	lockInfo, lockErr := os.Lstat(lockPath)
	if lockErr == nil && (!lockInfo.Mode().IsRegular() || lockInfo.Mode()&os.ModeSymlink != 0) {
		return nil, errors.New("audit lock must be a regular file")
	}
	if lockErr != nil && !errors.Is(lockErr, os.ErrNotExist) {
		return nil, fmt.Errorf("inspect audit lock: %w", lockErr)
	}
	if err := ValidateOptions(options); err != nil {
		return nil, err
	}
	rotate, _ := parseRotation(options.Rotate)
	keep, err := parseRetention(options.Keep)
	if err != nil {
		return nil, err
	}
	logger := &Logger{
		path: path, flock: flock.New(path + ".lock"), rotate: rotate, keep: keep,
		compress: options.Compress, includeUserAgent: options.IncludeUserAgent,
	}
	if err := logger.flock.Lock(); err != nil {
		return nil, fmt.Errorf("lock audit log: %w", err)
	}
	recoverErr := logger.recoverMissingCurrent()
	unlockErr := logger.flock.Unlock()
	if recoverErr != nil {
		return nil, recoverErr
	}
	if unlockErr != nil {
		return nil, fmt.Errorf("unlock audit log: %w", unlockErr)
	}
	return logger, nil
}

func ValidateOptions(options Options) error {
	if _, err := parseRotation(options.Rotate); err != nil {
		return err
	}
	if _, err := parseRetention(options.Keep); err != nil {
		return err
	}
	return nil
}

func validFilename(name string) bool {
	if len(name) < 1 || len(name) > 64 || strings.HasSuffix(name, ".anchor") {
		return false
	}
	for _, character := range name {
		valid := character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z' || character >= '0' && character <= '9' || character == '.' || character == '_' || character == '-'
		if !valid {
			return false
		}
	}
	switch name {
	case "server.log", "access.log", "error.log", "security.log", "debug.log":
		return false
	default:
		return true
	}
}

func ValidFilename(name string) bool {
	return validFilename(name)
}

func parseRotation(value string) ([]rotationTrigger, error) {
	if strings.TrimSpace(value) == "" {
		value = "daily"
	}
	if strings.EqualFold(strings.TrimSpace(value), "never") {
		return nil, nil
	}
	var triggers []rotationTrigger
	for _, raw := range strings.Split(value, ",") {
		part := strings.ToLower(strings.TrimSpace(raw))
		switch part {
		case "daily", "weekly", "monthly", "yearly":
			triggers = append(triggers, rotationTrigger{period: part})
		default:
			size, err := parseRotationSize(part)
			if err != nil {
				return nil, err
			}
			triggers = append(triggers, rotationTrigger{bytes: size})
		}
	}
	if len(triggers) == 0 {
		return nil, errors.New("audit rotation schedule is empty")
	}
	return triggers, nil
}

func parseRotationSize(value string) (int64, error) {
	unit := int64(0)
	if strings.HasSuffix(value, "mb") {
		unit = 1024 * 1024
		value = strings.TrimSuffix(value, "mb")
	} else if strings.HasSuffix(value, "gb") {
		unit = 1024 * 1024 * 1024
		value = strings.TrimSuffix(value, "gb")
	}
	if unit == 0 || value == "" {
		return 0, fmt.Errorf("invalid audit rotation trigger %q", value)
	}
	count, err := strconv.ParseInt(value, 10, 64)
	if err != nil || count <= 0 || count > int64(^uint64(0)>>1)/unit {
		return 0, fmt.Errorf("invalid audit rotation trigger %q", value)
	}
	return count * unit, nil
}

func parseRetention(value string) (retentionPolicy, error) {
	value = strings.ToLower(strings.TrimSpace(value))
	switch value {
	case "", "none":
		return retentionPolicy{noRetain: true}, nil
	case "forever":
		return retentionPolicy{forever: true}, nil
	}
	if count, err := strconv.Atoi(value); err == nil && count >= 0 {
		return retentionPolicy{count: count}, nil
	}
	if len(value) < 2 {
		return retentionPolicy{}, fmt.Errorf("invalid audit retention %q", value)
	}
	count, err := strconv.Atoi(value[:len(value)-1])
	if err != nil || count < 1 {
		return retentionPolicy{}, fmt.Errorf("invalid audit retention %q", value)
	}
	var unit time.Duration
	switch value[len(value)-1] {
	case 'd':
		unit = 24 * time.Hour
	case 'w':
		unit = 7 * 24 * time.Hour
	case 'm':
		unit = 30 * 24 * time.Hour
	default:
		return retentionPolicy{}, fmt.Errorf("invalid audit retention %q", value)
	}
	if int64(count) > int64(^uint64(0)>>1)/int64(unit) {
		return retentionPolicy{}, fmt.Errorf("invalid audit retention %q", value)
	}
	return retentionPolicy{maxAge: time.Duration(count) * unit}, nil
}

func (logger *Logger) Verify() error {
	logger.mu.Lock()
	defer logger.mu.Unlock()
	if err := logger.flock.Lock(); err != nil {
		return fmt.Errorf("lock audit log: %w", err)
	}
	defer func() { _ = logger.flock.Unlock() }()
	_, err := logger.readTail(true)
	return err
}

func (logger *Logger) EntryCount() (int64, error) {
	logger.mu.Lock()
	defer logger.mu.Unlock()
	if err := logger.flock.Lock(); err != nil {
		return 0, fmt.Errorf("lock audit log: %w", err)
	}
	defer func() { _ = logger.flock.Unlock() }()
	archives, err := logger.archives()
	if err != nil {
		return 0, fmt.Errorf("list audit archives: %w", err)
	}
	paths := make([]string, 0, len(archives)+1)
	for _, archive := range archives {
		paths = append(paths, archive.path)
	}
	paths = append(paths, logger.path)
	var total int64
	for _, path := range paths {
		info, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return 0, fmt.Errorf("inspect audit entry file: %w", err)
		}
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return 0, errors.New("audit entry file is not a regular file")
		}
		file, err := os.Open(path)
		if err != nil {
			return 0, fmt.Errorf("open audit entry file: %w", err)
		}
		var reader io.Reader = file
		var compressed *gzip.Reader
		if strings.HasSuffix(path, ".gz") {
			compressed, err = gzip.NewReader(file)
			if err != nil {
				_ = file.Close()
				return 0, fmt.Errorf("open compressed audit archive: %w", err)
			}
			reader = compressed
		}
		scanner := bufio.NewScanner(reader)
		scanner.Buffer(make([]byte, 4096), 4*1024*1024)
		for scanner.Scan() {
			if strings.TrimSpace(scanner.Text()) != "" {
				total++
			}
		}
		scanErr := scanner.Err()
		if compressed != nil {
			if err := compressed.Close(); scanErr == nil {
				scanErr = err
			}
		}
		if err := file.Close(); scanErr == nil {
			scanErr = err
		}
		if scanErr != nil {
			return 0, fmt.Errorf("count audit entries: %w", scanErr)
		}
	}
	return total, nil
}

// RotateIfNeeded applies configured rotation and retention rules without
// appending a synthetic audit entry.
func (logger *Logger) RotateIfNeeded(now time.Time) error {
	if logger == nil {
		return nil
	}
	logger.mu.Lock()
	defer logger.mu.Unlock()
	if err := logger.flock.Lock(); err != nil {
		return fmt.Errorf("lock audit log: %w", err)
	}
	defer func() { _ = logger.flock.Unlock() }()
	now = now.UTC()
	if !logger.shouldRotate(now, 0) {
		return nil
	}
	return logger.rotateFile(now)
}

func (logger *Logger) HasEventDetails(name string, details map[string]any) (bool, error) {
	logger.mu.Lock()
	defer logger.mu.Unlock()
	if err := logger.flock.Lock(); err != nil {
		return false, fmt.Errorf("lock audit log: %w", err)
	}
	defer func() { _ = logger.flock.Unlock() }()
	wanted, err := json.Marshal(details)
	if err != nil {
		return false, fmt.Errorf("encode audit details: %w", err)
	}
	archives, err := logger.archives()
	if err != nil {
		return false, fmt.Errorf("list retained audit logs: %w", err)
	}
	if err := logger.verifyRetainedArchives(archives); err != nil {
		return false, err
	}
	paths := make([]string, 0, len(archives)+1)
	for _, archive := range archives {
		paths = append(paths, archive.path)
	}
	paths = append(paths, logger.path)
	for _, path := range paths {
		found, err := eventDetailsInAuditFile(path, name, wanted)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return false, err
		}
		if found {
			return true, nil
		}
	}
	return false, nil
}

func (logger *Logger) verifyRetainedArchives(archives []archivedLog) error {
	var previous string
	havePrevious := false
	for _, archive := range archives {
		var expected *string
		if havePrevious {
			expected = &previous
		}
		_, tail, empty, err := scanAuditFile(archive.path, true, expected)
		if err != nil {
			return fmt.Errorf("verify retained audit log %s: %w", filepath.Base(archive.path), err)
		}
		if !empty {
			previous = tail
			havePrevious = true
		}
	}
	anchor, err := logger.readAnchor()
	if err != nil {
		return err
	}
	if len(archives) > 0 {
		if anchor == "" {
			return errors.New("audit chain anchor missing for retained archives")
		}
		if havePrevious && anchor != previous {
			return errors.New("audit chain anchor does not match retained archives")
		}
	}
	return nil
}

func eventDetailsInAuditFile(path, name string, wanted json.RawMessage) (bool, error) {
	reader, closeReader, err := openAuditReader(path)
	if err != nil {
		return false, err
	}
	defer closeReader()
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 4096), 4*1024*1024)
	for scanner.Scan() {
		var entry Entry
		if err := json.Unmarshal(scanner.Bytes(), &entry); err != nil || entry.Event != name {
			continue
		}
		encoded, err := json.Marshal(entry.Details)
		if err == nil && string(encoded) == string(wanted) {
			return true, nil
		}
	}
	if err := scanner.Err(); err != nil {
		return false, fmt.Errorf("scan audit log: %w", err)
	}
	return false, nil
}

func (logger *Logger) Append(event Event) (Entry, error) {
	if strings.TrimSpace(event.Name) == "" || strings.TrimSpace(event.Category) == "" || strings.TrimSpace(event.Severity) == "" {
		return Entry{}, errors.New("audit event name, category, and severity are required")
	}
	if event.Actor.Type != "owner" && event.Actor.Type != "operator" && event.Actor.Type != "anonymous" && event.Actor.Type != "system" {
		return Entry{}, errors.New("audit actor type is invalid")
	}
	if event.Result != "success" && event.Result != "failure" {
		return Entry{}, errors.New("audit result is invalid")
	}
	if event.Actor.Type == "system" || !logger.includeUserAgent {
		event.Actor.UserAgent = ""
	} else {
		event.Actor.UserAgent = sanitizeUserAgent(event.Actor.UserAgent)
	}
	logger.mu.Lock()
	defer logger.mu.Unlock()
	if err := logger.flock.Lock(); err != nil {
		return Entry{}, fmt.Errorf("lock audit log: %w", err)
	}
	defer func() { _ = logger.flock.Unlock() }()
	previous, err := logger.readTail(false)
	if err != nil {
		return Entry{}, err
	}
	now := time.Now().UTC()
	id, err := newULID(now)
	if err != nil {
		return Entry{}, err
	}
	entry := Entry{
		ID: id, Time: now.Format("2006-01-02T15:04:05.000Z"),
		Event: event.Name, Category: event.Category, Severity: event.Severity, Actor: event.Actor,
		Source: event.Source, Target: event.Target, Details: event.Details, Reason: event.Reason,
		Result: event.Result, Prev: previous,
	}
	encoded, err := json.Marshal(entry)
	if err != nil {
		return Entry{}, fmt.Errorf("encode audit entry: %w", err)
	}
	if logger.shouldRotate(now, int64(len(encoded)+1)) {
		if err := logger.rotateFile(now); err != nil {
			return Entry{}, err
		}
		entry.Prev, err = logger.readTail(false)
		if err != nil {
			return Entry{}, err
		}
		encoded, err = json.Marshal(entry)
		if err != nil {
			return Entry{}, fmt.Errorf("encode audit entry after rotation: %w", err)
		}
	}
	info, err := os.Lstat(logger.path)
	if err == nil && (!info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0) {
		return Entry{}, errors.New("audit log must be a regular file")
	}
	file, err := os.OpenFile(logger.path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0600)
	if err != nil {
		return Entry{}, fmt.Errorf("open audit log: %w", err)
	}
	defer func() { _ = file.Close() }()
	if err := file.Chmod(0600); err != nil {
		return Entry{}, fmt.Errorf("set audit log permissions: %w", err)
	}
	line := append(encoded, '\n')
	written, err := file.Write(line)
	if err != nil {
		return Entry{}, fmt.Errorf("append audit entry: %w", err)
	}
	if written != len(line) {
		return Entry{}, errors.New("append audit entry: short write")
	}
	if err := file.Sync(); err != nil {
		return Entry{}, fmt.Errorf("sync audit entry: %w", err)
	}
	if logger.shouldRotate(now, 0) {
		if err := logger.rotateFile(now); err != nil {
			return Entry{}, err
		}
	}
	if logger.remote != nil {
		_, _ = logger.remote.Write(line)
	}
	return entry, nil
}

func sanitizeUserAgent(value string) string {
	value = strings.Map(func(character rune) rune {
		if unicode.IsControl(character) {
			return -1
		}
		return character
	}, value)
	if len(value) <= 256 {
		return value
	}
	value = value[:256]
	for !utf8.ValidString(value) {
		value = value[:len(value)-1]
	}
	return value
}

func (logger *Logger) shouldRotate(now time.Time, incoming int64) bool {
	info, err := os.Stat(logger.path)
	if err != nil || info.Size() == 0 {
		return false
	}
	for _, trigger := range logger.rotate {
		if trigger.bytes > 0 && info.Size()+incoming >= trigger.bytes {
			return true
		}
		if trigger.period != "" && rotationBucket(trigger.period, info.ModTime().UTC()) != rotationBucket(trigger.period, now.UTC()) {
			return true
		}
	}
	return false
}

func rotationBucket(period string, value time.Time) string {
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

func (logger *Logger) rotateFile(now time.Time) error {
	info, err := os.Stat(logger.path)
	if errors.Is(err, os.ErrNotExist) || err == nil && info.Size() == 0 {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect audit log before rotation: %w", err)
	}
	tail, err := logger.readTail(true)
	if err != nil {
		return fmt.Errorf("verify audit log before rotation: %w", err)
	}
	archive := logger.nextArchivePath(now.UTC())
	if err := os.Rename(logger.path, archive); err != nil {
		return fmt.Errorf("archive audit log: %w", err)
	}
	if err := writeAnchor(anchorPath(logger.path), tail); err != nil {
		return fmt.Errorf("write audit chain anchor: %w", err)
	}
	file, err := os.OpenFile(logger.path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return fmt.Errorf("create active audit log: %w", err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return fmt.Errorf("sync active audit log: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close active audit log: %w", err)
	}
	if err := syncDirectory(filepath.Dir(logger.path)); err != nil {
		return fmt.Errorf("sync audit log directory: %w", err)
	}
	if !logger.keep.noRetain && !logger.keep.forever && logger.compress {
		if err := compressArchive(archive); err != nil {
			return fmt.Errorf("compress rotated audit log: %w", err)
		}
	}
	return logger.pruneArchives(now.UTC())
}

func (logger *Logger) nextArchivePath(now time.Time) string {
	base := logger.path + "." + now.Format("2006-01-02")
	suffix := -1
	archives, err := logger.archives()
	if err == nil {
		date := now.Format("2006-01-02")
		for _, archive := range archives {
			if archive.date == date && archive.suffix > suffix {
				suffix = archive.suffix
			}
		}
	}
	suffix++
	candidate := base
	if suffix > 0 {
		candidate += "." + strconv.Itoa(suffix)
	}
	for {
		if _, err := os.Lstat(candidate); errors.Is(err, os.ErrNotExist) {
			return candidate
		}
		suffix++
		candidate = base + "." + strconv.Itoa(suffix)
	}
}

func writeAnchor(path, value string) error {
	temporary, err := os.CreateTemp(filepath.Dir(path), ".audit-anchor-*")
	if err != nil {
		return err
	}
	temporaryPath := temporary.Name()
	defer func() { _ = os.Remove(temporaryPath) }()
	if err := temporary.Chmod(0600); err != nil {
		_ = temporary.Close()
		return err
	}
	if _, err := io.WriteString(temporary, value+"\n"); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	if err := os.Rename(temporaryPath, path); err != nil {
		return err
	}
	return syncDirectory(filepath.Dir(path))
}

func syncDirectory(path string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	directory, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = directory.Close() }()
	return directory.Sync()
}

func compressArchive(path string) error {
	source, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = source.Close() }()
	temporary, err := os.CreateTemp(filepath.Dir(path), ".audit-compress-*")
	if err != nil {
		return err
	}
	temporaryPath := temporary.Name()
	defer func() { _ = os.Remove(temporaryPath) }()
	if err := temporary.Chmod(0600); err != nil {
		_ = temporary.Close()
		return err
	}
	compressor := gzip.NewWriter(temporary)
	if _, err := io.Copy(compressor, source); err != nil {
		_ = compressor.Close()
		_ = temporary.Close()
		return err
	}
	if err := compressor.Close(); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	if err := source.Close(); err != nil {
		return err
	}
	compressedPath := path + ".gz"
	if err := os.Rename(temporaryPath, compressedPath); err != nil {
		return err
	}
	if err := os.Remove(path); err != nil {
		return err
	}
	return syncDirectory(filepath.Dir(path))
}

type archivedLog struct {
	path   string
	date   string
	suffix int
}

func (logger *Logger) archives() ([]archivedLog, error) {
	entries, err := os.ReadDir(filepath.Dir(logger.path))
	if err != nil {
		return nil, err
	}
	prefix := filepath.Base(logger.path) + "."
	archives := make([]archivedLog, 0, len(entries))
	for _, entry := range entries {
		date, suffix, ok := parseArchiveName(entry.Name(), prefix)
		if ok && !entry.IsDir() {
			archives = append(archives, archivedLog{path: filepath.Join(filepath.Dir(logger.path), entry.Name()), date: date, suffix: suffix})
		}
	}
	sort.Slice(archives, func(left, right int) bool {
		if archives[left].date == archives[right].date {
			return archives[left].suffix < archives[right].suffix
		}
		return archives[left].date < archives[right].date
	})
	return archives, nil
}

func parseArchiveName(name, prefix string) (string, int, bool) {
	if !strings.HasPrefix(name, prefix) {
		return "", 0, false
	}
	value := strings.TrimPrefix(name, prefix)
	value = strings.TrimSuffix(value, ".gz")
	if len(value) < len("2006-01-02") {
		return "", 0, false
	}
	date := value[:len("2006-01-02")]
	if _, err := time.Parse("2006-01-02", date); err != nil {
		return "", 0, false
	}
	suffix := 0
	if len(value) > len(date) {
		rest := value[len(date):]
		if !strings.HasPrefix(rest, ".") {
			return "", 0, false
		}
		parsed, err := strconv.Atoi(strings.TrimPrefix(rest, "."))
		if err != nil || parsed < 1 {
			return "", 0, false
		}
		suffix = parsed
	}
	return date, suffix, true
}

func (logger *Logger) pruneArchives(now time.Time) error {
	archives, err := logger.archives()
	if err != nil {
		return fmt.Errorf("list rotated audit logs: %w", err)
	}
	if logger.keep.noRetain {
		for _, archive := range archives {
			if err := os.Remove(archive.path); err != nil && !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("delete rotated audit log: %w", err)
			}
		}
		return syncDirectory(filepath.Dir(logger.path))
	}
	if logger.compress {
		for _, archive := range archives {
			if strings.HasSuffix(archive.path, ".gz") {
				continue
			}
			if _, err := os.Lstat(archive.path + ".gz"); err == nil {
				if err := os.Remove(archive.path); err != nil {
					return fmt.Errorf("remove already-compressed audit log: %w", err)
				}
				continue
			}
			if err := compressArchive(archive.path); err != nil {
				return fmt.Errorf("compress rotated audit log: %w", err)
			}
		}
		archives, err = logger.archives()
		if err != nil {
			return fmt.Errorf("list compressed audit logs: %w", err)
		}
	}
	if logger.keep.forever {
		return nil
	}
	if logger.keep.maxAge > 0 {
		cutoff := now.Add(-logger.keep.maxAge)
		for _, archive := range archives {
			date, err := time.Parse("2006-01-02", archive.date)
			if err == nil && date.UTC().Add(24*time.Hour).Before(cutoff) {
				if err := os.Remove(archive.path); err != nil && !errors.Is(err, os.ErrNotExist) {
					return fmt.Errorf("expire rotated audit log: %w", err)
				}
			}
		}
		return syncDirectory(filepath.Dir(logger.path))
	}
	if logger.keep.count < len(archives) {
		for _, archive := range archives[:len(archives)-logger.keep.count] {
			if err := os.Remove(archive.path); err != nil && !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("prune rotated audit log: %w", err)
			}
		}
		return syncDirectory(filepath.Dir(logger.path))
	}
	return nil
}

func (logger *Logger) recoverMissingCurrent() error {
	if _, err := os.Lstat(logger.path); err == nil {
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect active audit log: %w", err)
	}
	anchor, err := logger.readAnchor()
	if err != nil {
		return err
	}
	archives, err := logger.archives()
	if err != nil {
		return fmt.Errorf("list audit archives during recovery: %w", err)
	}
	if len(archives) > 0 {
		latest := archives[len(archives)-1]
		if strings.HasSuffix(latest.path, ".gz") {
			return errors.New("active audit log is missing and latest archive is compressed")
		}
		first, tail, empty, err := scanAuditFile(latest.path, true, nil)
		if err != nil {
			return fmt.Errorf("verify latest audit archive during recovery: %w", err)
		}
		if !empty && anchor != tail {
			if anchor != first && (anchor != "" || first != zeroHash) {
				return errors.New("audit archive does not continue the chain anchor")
			}
			if err := writeAnchor(anchorPath(logger.path), tail); err != nil {
				return fmt.Errorf("recover audit chain anchor: %w", err)
			}
		}
	}
	file, err := os.OpenFile(logger.path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return fmt.Errorf("recover active audit log: %w", err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return fmt.Errorf("sync recovered audit log: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close recovered audit log: %w", err)
	}
	return syncDirectory(filepath.Dir(logger.path))
}

func (logger *Logger) readTail(verify bool) (string, error) {
	anchor, err := logger.readAnchor()
	if err != nil {
		return "", err
	}
	if _, err := os.Lstat(logger.path); errors.Is(err, os.ErrNotExist) {
		if anchor != "" {
			return anchor, nil
		}
		return zeroHash, nil
	} else if err != nil {
		return "", fmt.Errorf("inspect audit log: %w", err)
	}
	expected := zeroHash
	if anchor != "" {
		expected = anchor
	}
	_, tail, empty, err := scanAuditFile(logger.path, verify, &expected)
	if err != nil {
		return "", err
	}
	if empty && anchor != "" {
		return anchor, nil
	}
	return tail, nil
}

func scanAuditFile(path string, verify bool, expectedPrevious *string) (string, string, bool, error) {
	reader, closeReader, err := openAuditReader(path)
	if err != nil {
		return "", "", false, fmt.Errorf("read audit log: %w", err)
	}
	defer closeReader()
	previous := zeroHash
	firstPrevious := ""
	first := true
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 4096), 4*1024*1024)
	for line := 1; scanner.Scan(); line++ {
		data := append([]byte(nil), scanner.Bytes()...)
		var entry Entry
		if err := json.Unmarshal(data, &entry); err != nil {
			if verify {
				return "", "", false, fmt.Errorf("audit chain invalid at line %d", line)
			}
			previous = hashLine(data)
			continue
		}
		if first {
			firstPrevious = entry.Prev
			if verify && expectedPrevious != nil && entry.Prev != *expectedPrevious {
				if *expectedPrevious == zeroHash {
					return "", "", false, errors.New("audit chain anchor missing")
				}
				return "", "", false, errors.New("audit chain anchor mismatch")
			}
			first = false
		} else if entry.Prev != previous && verify {
			return "", "", false, fmt.Errorf("audit chain invalid at line %d", line)
		}
		previous = hashLine(data)
	}
	if err := scanner.Err(); err != nil {
		return "", "", false, fmt.Errorf("scan audit log: %w", err)
	}
	return firstPrevious, previous, first, nil
}

func openAuditReader(path string) (io.Reader, func(), error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, nil, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, nil, errors.New("audit log must be a regular file")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	if !strings.HasSuffix(path, ".gz") {
		return file, func() { _ = file.Close() }, nil
	}
	compressed, err := gzip.NewReader(file)
	if err != nil {
		_ = file.Close()
		return nil, nil, fmt.Errorf("open compressed audit archive: %w", err)
	}
	return compressed, func() {
		_ = compressed.Close()
		_ = file.Close()
	}, nil
}

func (logger *Logger) readAnchor() (string, error) {
	path := anchorPath(logger.path)
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("inspect audit anchor: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("audit anchor must be a regular file")
	}
	if info.Mode().Perm() != 0600 {
		if err := os.Chmod(path, 0600); err != nil {
			return "", fmt.Errorf("set audit anchor permissions: %w", err)
		}
	}
	value, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read audit anchor: %w", err)
	}
	value = []byte(strings.TrimSpace(string(value)))
	if len(value) != sha256.Size*2 {
		return "", errors.New("audit anchor is invalid")
	}
	if strings.ToLower(string(value)) != string(value) {
		return "", errors.New("audit anchor is invalid")
	}
	if _, err := hex.DecodeString(string(value)); err != nil {
		return "", errors.New("audit anchor is invalid")
	}
	return string(value), nil
}

func anchorPath(path string) string {
	extension := filepath.Ext(path)
	return strings.TrimSuffix(path, extension) + ".anchor"
}

func hashLine(line []byte) string {
	digest := sha256.Sum256(line)
	return hex.EncodeToString(digest[:])
}

func newULID(now time.Time) (string, error) {
	var raw [16]byte
	millis := uint64(now.UnixMilli())
	raw[0] = byte(millis >> 40)
	raw[1] = byte(millis >> 32)
	raw[2] = byte(millis >> 24)
	raw[3] = byte(millis >> 16)
	raw[4] = byte(millis >> 8)
	raw[5] = byte(millis)
	if _, err := rand.Read(raw[6:]); err != nil {
		return "", fmt.Errorf("generate audit entry ID: %w", err)
	}
	number := new(big.Int).SetBytes(raw[:])
	base := big.NewInt(32)
	encoded := make([]byte, 26)
	for index := len(encoded) - 1; index >= 0; index-- {
		quotient, remainder := new(big.Int), new(big.Int)
		quotient.QuoRem(number, base, remainder)
		encoded[index] = ulidAlphabet[remainder.Int64()]
		number = quotient
	}
	return string(encoded), nil
}
