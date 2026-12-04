// Package config loads the server's file-backed YAML configuration.
package config

import (
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"unicode"

	"github.com/apimgr/dict/src/pid"
	"gopkg.in/yaml.v3"
)

// Values is a recursively merged configuration map.
type Values map[string]any

type invalidValue struct{}

var errUnsafeConfigPermissions = errors.New("unsafe configuration file permissions")

var warnedConfigurationPaths sync.Map

// Defaults returns the built-in listener and interface defaults.
func Defaults() Values {
	i2pEnabled := pid.IsContainer()
	return Values{
		"server": map[string]any{
			"address": "[::]", "port": 64580, "pidfile": true, "mode": "production",
			"i2p":      map[string]any{"enabled": i2pEnabled},
			"i18n":     map[string]any{"default_language": "en", "available_languages": []any{"en", "es", "fr", "de", "it", "ar"}},
			"branding": map[string]any{"title": "dict", "tagline": "Self-hosted lexical reference", "content": map[string]any{"privacy": "", "terms": ""}},
			"database": map[string]any{"driver": "sqlite", "url": ""},
			"cache":    map[string]any{"url": ""},
			"notifications": map[string]any{"email": map[string]any{
				"smtp": map[string]any{"host": "", "port": 587, "username": "", "password": "", "tls": "auto"},
				"from": map[string]any{"name": "dict", "email": ""},
			}},
			"privacy": map[string]any{
				"data":        map[string]any{"sold": false, "sharing": []any{}, "stored_on_server": false},
				"retention":   map[string]any{"period": "", "export_available": false, "deletion_available": false},
				"cookies":     map[string]any{"essential": "language preference", "preferences": "none", "analytics": "none"},
				"third_party": map[string]any{"services": []any{}},
				"consent":     map[string]any{"enabled": false},
			},
			"contact": map[string]any{"general": map[string]any{"name": "", "email": ""}},
			"pages":   map[string]any{"contact": map[string]any{"enabled": true, "captcha": false, "success_message": "Your message has been sent."}},
		},
		"dictd": map[string]any{"address": "[::]", "port": 2628},
	}
}

// Directory resolves the configuration directory using the documented defaults.
func Directory() (string, error) {
	paths, err := ResolvePaths(PathOptions{})
	return paths.Config, err
}

// Load reads server.yml, byte-sorted server.d drop-ins, and secrets.yml in precedence order.
func Load(directory string, defaults Values) (Values, error) {
	manager, err := NewManager(directory, defaults)
	if err != nil {
		return nil, err
	}
	return manager.Load()
}

// Manager keeps the last successfully parsed copy of each configuration file.
type Manager struct {
	directory string
	defaults  Values
	mu        sync.Mutex
	lastGood  map[string]Values
}

// NewManager creates a reusable configuration loader for startup and reloads.
func NewManager(directory string, defaults Values) (*Manager, error) {
	dir, err := safeDirectory(directory)
	if err != nil {
		return nil, err
	}
	return &Manager{directory: dir, defaults: Values(cloneMap(map[string]any(defaults))), lastGood: make(map[string]Values)}, nil
}

// Load merges the current files using the required precedence order.
func (m *Manager) Load() (Values, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	dir := m.directory
	defaults := m.defaults
	if err := ensurePrivateDirectory(dir); err != nil {
		return nil, err
	}
	dropDir, err := resolveDropinDirectory(dir)
	if err != nil {
		return nil, err
	}
	if info, statErr := os.Stat(dropDir); statErr == nil && info.IsDir() {
		if err := ensurePrivateDirectory(dropDir); err != nil {
			return nil, err
		}
	}
	if err := writeInitialConfigFiles(dir); err != nil {
		return nil, fmt.Errorf("initialize server configuration: %w", err)
	}

	result := cloneMap(defaults)
	paths := []string{filepath.Join(dir, "server.yml")}
	entries, err := os.ReadDir(dropDir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("read configuration drop-ins: %w", err)
	}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".bak") || strings.HasSuffix(name, "~") || strings.HasSuffix(name, ".orig") {
			continue
		}
		if strings.HasSuffix(name, ".yml") || strings.HasSuffix(name, ".yaml") {
			path := filepath.Join(dropDir, name)
			if entry.Type()&os.ModeSymlink != 0 {
				resolved, resolveErr := filepath.EvalSymlinks(path)
				if resolveErr != nil {
					log.Printf("ERROR: ignoring configuration drop-in %s: %v", path, resolveErr)
					continue
				}
				relative, relErr := filepath.Rel(dropDir, resolved)
				if relErr != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
					log.Printf("ERROR: ignoring configuration drop-in %s: symlink target is outside %s", path, dropDir)
					continue
				}
				path = resolved
			}
			paths = append(paths, path)
		}
	}
	paths = append(paths, filepath.Join(dir, "secrets.yml"))
	active := make(map[string]bool, len(paths))
	for _, path := range paths {
		active[path] = true
		values, err := loadFile(path, map[string]any(defaults))
		if errors.Is(err, fs.ErrNotExist) {
			delete(m.lastGood, path)
			continue
		}
		if err != nil {
			log.Printf("ERROR: ignoring invalid configuration file %s: %v", path, err)
			if errors.Is(err, errUnsafeConfigPermissions) && (path == filepath.Join(dir, "server.yml") || path == filepath.Join(dir, "secrets.yml")) {
				return nil, fmt.Errorf("unusable configuration file %s: %w", path, err)
			}
			if previous, exists := m.lastGood[path]; exists {
				values = cloneMap(map[string]any(previous))
			} else {
				continue
			}
		} else {
			m.lastGood[path] = cloneMap(map[string]any(values))
		}
		merge(result, values, map[string]any(defaults))
	}
	for path := range m.lastGood {
		if !active[path] {
			delete(m.lastGood, path)
		}
	}
	return result, nil
}

func resolveDropinDirectory(configDirectory string) (string, error) {
	current := filepath.Join(configDirectory, "server.d")
	legacy := filepath.Join(configDirectory, "yaml.d")
	currentExists, currentErr := isConfigDirectory(current)
	legacyExists, legacyErr := isConfigDirectory(legacy)
	if currentErr != nil {
		return "", currentErr
	}
	if legacyErr != nil {
		return "", legacyErr
	}
	if currentExists && legacyExists {
		warnConfigurationPath("both:"+legacy, "WARN: ignoring legacy configuration directory %s because %s exists", legacy, current)
		return current, nil
	}
	if currentExists || !legacyExists {
		return current, nil
	}
	if err := os.Rename(legacy, current); err == nil {
		return current, nil
	} else {
		warnConfigurationPath("migration:"+legacy, "WARN: cannot migrate legacy configuration directory %s; reading it as %s: %v", legacy, current, err)
		return legacy, nil
	}
}

func warnConfigurationPath(key, message string, arguments ...any) {
	if _, loaded := warnedConfigurationPaths.LoadOrStore(key, struct{}{}); !loaded {
		log.Printf(message, arguments...)
	}
}

func isConfigDirectory(path string) (bool, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return false, fmt.Errorf("configuration drop-in path %s is not a real directory", path)
	}
	return true, nil
}

func writeInitialConfigFiles(directory string) error {
	serverPath := filepath.Join(directory, "server.yml")
	if _, err := os.Lstat(serverPath); err == nil {
		return nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	serverValues := map[string]any{"server": map[string]any{"address": "[::]", "port": 64580}}
	secretValues := make(map[string]any)
	seedInitOnlyValues(serverValues, secretValues)
	secretContents := []byte("# Credentials. Keep this file private.\n")
	if len(secretValues) > 0 {
		serialized, err := yaml.Marshal(secretValues)
		if err != nil {
			return err
		}
		secretContents = append(secretContents, serialized...)
	} else {
		secretContents = append(secretContents, []byte("{}\n")...)
	}
	if err := writeInitialFile(filepath.Join(directory, "secrets.yml"), string(secretContents)); err != nil {
		return fmt.Errorf("initialize secrets configuration: %w", err)
	}
	serialized, err := yaml.Marshal(serverValues)
	if err != nil {
		return err
	}
	content := append([]byte("# Base configuration. Files in server.d/ override it, credentials are in secrets.yml; see docs/configuration.md.\n"), serialized...)
	return writeInitialFile(serverPath, string(content))
}

func seedInitOnlyValues(serverValues, secretValues map[string]any) {
	setIfNonempty(serverValues, "server.branding.title", os.Getenv("APPLICATION_NAME"))
	setIfNonempty(serverValues, "server.branding.tagline", os.Getenv("APPLICATION_TAGLINE"))
	if databaseURL := os.Getenv("DATABASE_URL"); databaseURL != "" {
		seedURL(serverValues, secretValues, "server.database.url", databaseURL)
		if parsed, err := url.Parse(databaseURL); err == nil {
			switch strings.ToLower(parsed.Scheme) {
			case "libsql", "https", "http":
				setNested(serverValues, "server.database.driver", "libsql")
			case "", "file":
				setNested(serverValues, "server.database.driver", "sqlite")
			}
		}
	} else {
		setIfNonempty(serverValues, "server.database.driver", os.Getenv("DATABASE_DRIVER"))
	}
	if cacheURL := os.Getenv("CACHE_URL"); cacheURL != "" {
		seedURL(serverValues, secretValues, "server.cache.url", cacheURL)
	}
	if value := os.Getenv("I2P_ENABLED"); value != "" {
		defaultValue := pid.IsContainer()
		if enabled, err := ParseBool(value, defaultValue); err == nil {
			setNested(serverValues, "server.i2p.enabled", enabled)
		} else {
			ParseBoolOrDefault("I2P_ENABLED", value, defaultValue)
		}
	}
	for _, variable := range []struct{ env, path string }{
		{"SMTP_HOST", "server.notifications.email.smtp.host"},
		{"SMTP_USERNAME", "server.notifications.email.smtp.username"},
		{"SMTP_TLS", "server.notifications.email.smtp.tls"},
		{"SMTP_FROM_NAME", "server.notifications.email.from.name"},
		{"SMTP_FROM_EMAIL", "server.notifications.email.from.email"},
	} {
		setIfNonempty(serverValues, variable.path, os.Getenv(variable.env))
	}
	if value := os.Getenv("SMTP_PORT"); value != "" {
		if port, err := strconv.Atoi(value); err == nil && port > 0 && port <= 65535 {
			setNested(serverValues, "server.notifications.email.smtp.port", port)
		} else {
			log.Printf("WARN: invalid init-only environment value SMTP_PORT ignored")
		}
	}
	if password := os.Getenv("SMTP_PASSWORD"); password != "" {
		setNested(secretValues, "server.notifications.email.smtp.password", password)
	}
}

func seedURL(serverValues, secretValues map[string]any, key, value string) {
	if connectionHasCredential(value) {
		setNested(secretValues, key, value)
		return
	}
	setNested(serverValues, key, value)
}

func connectionHasCredential(value string) bool {
	parsed, err := url.Parse(value)
	if err != nil {
		return false
	}
	if parsed.User != nil && parsed.User.Username() != "" {
		return true
	}
	query := parsed.Query()
	for key, values := range query {
		switch strings.ToLower(key) {
		case "password", "pwd", "token", "authtoken", "auth_token", "jwt":
			for _, value := range values {
				if value != "" {
					return true
				}
			}
		}
	}
	return false
}

func setIfNonempty(values map[string]any, path, value string) {
	if value != "" {
		setNested(values, path, value)
	}
}

func setNested(values map[string]any, path string, value any) {
	parts := strings.Split(path, ".")
	current := values
	for _, part := range parts[:len(parts)-1] {
		next, ok := current[part].(map[string]any)
		if !ok {
			next = make(map[string]any)
			current[part] = next
		}
		current = next
	}
	current[parts[len(parts)-1]] = value
}

func writeInitialFile(path, content string) error {
	directory := filepath.Dir(path)
	file, err := os.CreateTemp(directory, ".config-*")
	if err != nil {
		return err
	}
	tempPath := file.Name()
	defer func() { _ = os.Remove(tempPath) }()
	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		return err
	}
	if _, err := file.WriteString(content); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Link(tempPath, path); errors.Is(err, fs.ErrExist) {
		return nil
	} else if err != nil {
		return err
	}
	directoryHandle, err := os.Open(directory)
	if err != nil {
		return err
	}
	defer func() { _ = directoryHandle.Close() }()
	if runtime.GOOS == "windows" {
		return nil
	}
	return directoryHandle.Sync()
}

func safeDirectory(value string) (string, error) {
	if value == "" {
		return "", errors.New("configuration directory is empty or invalid")
	}
	for _, character := range value {
		if unicode.IsControl(character) {
			return "", errors.New("configuration directory contains control characters")
		}
	}
	for _, part := range strings.Split(filepath.ToSlash(value), "/") {
		if part == ".." {
			return "", errors.New("configuration directory contains path traversal")
		}
	}
	return filepath.Abs(filepath.Clean(value))
}

func loadFile(path string, defaults map[string]any) (Values, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular file")
	}
	if err := os.Chmod(path, 0600); err != nil {
		if info.Mode().Perm()&0022 != 0 {
			return nil, fmt.Errorf("%w %04o and cannot fix: %v", errUnsafeConfigPermissions, info.Mode().Perm(), err)
		}
		log.Printf("WARN: cannot set private configuration file mode on %s: %v", path, err)
	}
	data, err := os.ReadFile(path)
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
	value, err := decodeNode(root.Content[0], path, "", defaults, defaults)
	if err != nil {
		return nil, err
	}
	values, ok := value.(map[string]any)
	if !ok {
		return nil, errors.New("configuration root must be a YAML mapping")
	}
	return values, nil
}

func decodeNode(node *yaml.Node, file, prefix string, expected any, rootDefaults map[string]any) (any, error) {
	switch node.Kind {
	case yaml.MappingNode:
		result := make(map[string]any)
		expectedMap, _ := expected.(map[string]any)
		seen := make(map[string]bool)
		for i := 0; i+1 < len(node.Content); i += 2 {
			keyNode, valueNode := node.Content[i], node.Content[i+1]
			if keyNode.Kind != yaml.ScalarNode || keyNode.Tag != "!!str" {
				return nil, fmt.Errorf("%s:%d: configuration keys must be strings", file, keyNode.Line)
			}
			key := keyNode.Value
			fullKey := key
			if prefix != "" {
				fullKey = prefix + "." + key
			}
			if seen[key] {
				log.Printf("WARN: %s:%d: duplicate configuration key %s ignored", file, keyNode.Line, fullKey)
				result[key] = invalidValue{}
				continue
			}
			seen[key] = true
			if valueNode.Tag == "!!null" {
				result[key] = invalidValue{}
				continue
			}
			value, err := decodeNode(valueNode, file, fullKey, expectedMap[key], rootDefaults)
			if err != nil {
				return nil, err
			}
			defaultValue, known := rootDefaultsAt(rootDefaults, fullKey)
			if isEmptyValue(value) && !emptyValueIsMeaningful(fullKey) {
				result[key] = invalidValue{}
				continue
			}
			if known && (!compatibleValue(value, defaultValue) || !validConfigValue(fullKey, value, rootDefaults)) {
				log.Printf("WARN: %s:%d: invalid configuration value %s; falling through to the next lower layer", file, valueNode.Line, fullKey)
				value = invalidValue{}
			}
			result[key] = value
		}
		return result, nil
	case yaml.SequenceNode:
		result := make([]any, 0, len(node.Content))
		for _, child := range node.Content {
			value, err := decodeNode(child, file, prefix, nil, rootDefaults)
			if err != nil {
				return nil, err
			}
			result = append(result, value)
		}
		return result, nil
	case yaml.ScalarNode:
		var value any
		if err := node.Decode(&value); err != nil {
			return nil, fmt.Errorf("%s:%d: %w", file, node.Line, err)
		}
		return value, nil
	default:
		return nil, fmt.Errorf("%s:%d: unsupported YAML node", file, node.Line)
	}
}

func emptyValueIsMeaningful(path string) bool {
	switch path {
	case "server.branding.content.privacy", "server.branding.content.terms",
		"server.privacy.retention.period", "server.privacy.data.sharing",
		"server.privacy.third_party.services", "server.contact.general.name",
		"server.contact.general.email":
		return true
	default:
		return false
	}
}

func validConfigValue(path string, value any, defaults map[string]any) bool {
	switch path {
	case "server.port", "dictd.port", "server.notifications.email.smtp.port":
		port, ok := value.(int)
		return ok && port >= 1 && port <= 65535
	case "server.mode":
		mode, ok := value.(string)
		if !ok {
			return false
		}
		switch strings.ToLower(strings.TrimSpace(mode)) {
		case "production", "prod", "development", "dev", "devel", "debug":
			return true
		default:
			return false
		}
	case "server.database.driver":
		driver, ok := value.(string)
		if !ok {
			return false
		}
		switch strings.ToLower(strings.TrimSpace(driver)) {
		case "sqlite", "sqlite2", "sqlite3", "libsql", "turso":
			return true
		default:
			return false
		}
	case "server.notifications.email.smtp.tls":
		tls, ok := value.(string)
		if !ok {
			return false
		}
		switch strings.ToLower(strings.TrimSpace(tls)) {
		case "auto", "starttls", "tls", "none":
			return true
		default:
			return false
		}
	case "server.i18n.default_language":
		language, ok := value.(string)
		if !ok {
			return false
		}
		available, ok := rootDefaultsAt(defaults, "server.i18n.available_languages")
		if !ok {
			return false
		}
		languages, ok := available.([]any)
		if !ok {
			return false
		}
		for _, item := range languages {
			if item == language {
				return true
			}
		}
		return false
	default:
		return true
	}
}

func isEmptyValue(value any) bool {
	switch item := value.(type) {
	case string:
		return item == ""
	case []any:
		return len(item) == 0
	case map[string]any:
		return len(item) == 0
	default:
		return false
	}
}

func rootDefaultsAt(defaults map[string]any, path string) (any, bool) {
	var current any = defaults
	for _, part := range strings.Split(path, ".") {
		mapping, ok := current.(map[string]any)
		if !ok {
			return nil, false
		}
		current, ok = mapping[part]
		if !ok {
			return nil, false
		}
	}
	return current, true
}

func compatibleValue(value, expected any) bool {
	switch expected.(type) {
	case string:
		_, ok := value.(string)
		return ok
	case int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64:
		switch value.(type) {
		case int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64:
			return true
		default:
			return false
		}
	case bool:
		_, ok := value.(bool)
		return ok
	case []any:
		_, ok := value.([]any)
		return ok
	case map[string]any:
		_, ok := value.(map[string]any)
		return ok
	default:
		return true
	}
}

func merge(dst, src, defaults map[string]any) {
	for key, value := range src {
		if _, invalid := value.(invalidValue); invalid {
			continue
		}
		if incoming, ok := value.(map[string]any); ok {
			if len(incoming) == 0 {
				dst[key] = incoming
				continue
			}
			if current, ok := dst[key].(map[string]any); ok {
				fallback, _ := defaults[key].(map[string]any)
				merge(current, incoming, fallback)
				continue
			}
			copy := make(map[string]any, len(incoming))
			fallback, _ := defaults[key].(map[string]any)
			merge(copy, incoming, fallback)
			dst[key] = copy
			continue
		}
		dst[key] = value
	}
}

func cloneMap(src map[string]any) map[string]any {
	dst := make(map[string]any, len(src))
	merge(dst, src, nil)
	return dst
}

// String returns a string value at a dotted path or the fallback.
func (v Values) String(path, fallback string) string {
	value, ok := v.value(path)
	if !ok {
		return fallback
	}
	text, ok := value.(string)
	if !ok {
		return fallback
	}
	return text
}

// Int returns an integer value at a dotted path or the fallback.
func (v Values) Int(path string, fallback int) int {
	value, ok := v.value(path)
	if !ok {
		return fallback
	}
	switch n := value.(type) {
	case int:
		return n
	case int64:
		return int(n)
	case uint64:
		return int(n)
	default:
		return fallback
	}
}

// Bool returns a boolean value at a dotted path or the fallback.
func (v Values) Bool(path string, fallback bool) bool {
	value, ok := v.value(path)
	if !ok {
		return fallback
	}
	result, ok := value.(bool)
	if !ok {
		return fallback
	}
	return result
}

func (v Values) value(path string) (any, bool) {
	var current any = map[string]any(v)
	for _, part := range strings.Split(path, ".") {
		values, ok := current.(map[string]any)
		if !ok {
			return nil, false
		}
		current, ok = values[part]
		if !ok {
			return nil, false
		}
	}
	return current, true
}
