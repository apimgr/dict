// Package config loads the server's file-backed YAML configuration.
package config

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"math/big"
	"net"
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
	i2pEnabled := pid.IsApplicationContainer()
	return Values{
		"server": map[string]any{
			"address": "[::]", "port": defaultHTTPPort(), "pidfile": true, "mode": "production",
			"i2p":      map[string]any{"enabled": i2pEnabled},
			"i18n":     map[string]any{"default_language": "en", "available_languages": []any{"en", "es", "fr", "de", "it", "ar"}},
			"branding": map[string]any{"title": "dict", "tagline": "Self-hosted lexical reference", "content": map[string]any{"privacy": "", "terms": ""}},
			"database": map[string]any{
				"driver": "sqlite", "url": "", "token": "",
			},
			"cache": map[string]any{
				"url": "", "type": "memory", "host": "", "port": 6379,
				"db": 0, "username": "", "password": "", "tls": false,
			},
			"notifications": map[string]any{"email": map[string]any{
				"webui": map[string]any{"duration": 3, "warning_duration": 5},
				"smtp":  map[string]any{"host": "", "port": 587, "username": "", "password": "", "tls": "auto"},
				"from":  map[string]any{"name": "dict", "email": ""},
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
			"forms":   map[string]any{"submit_cache_limit": 10000},
		},
		"web":    map[string]any{"ui": map[string]any{"theme": "dark", "accent": ""}},
		"dictd":  map[string]any{"address": "[::]", "port": 2628},
		"data":   map[string]any{"dir": ""},
		"cache":  map[string]any{"dir": ""},
		"log":    map[string]any{"dir": ""},
		"backup": map[string]any{"dir": ""},
	}
}

func defaultHTTPPort() int {
	if pid.IsApplicationContainer() {
		return 80
	}
	return randomUnusedHTTPPort()
}

func randomUnusedHTTPPort() int {
	start, err := rand.Int(rand.Reader, big.NewInt(1000))
	if err != nil {
		start = big.NewInt(580)
	}
	for offset := int64(0); offset < 1000; offset++ {
		port := 64000 + int((start.Int64()+offset)%1000)
		listener, err := net.Listen("tcp", net.JoinHostPort("", strconv.Itoa(port)))
		if err != nil {
			continue
		}
		if err := listener.Close(); err == nil {
			return port
		}
	}
	log.Printf("WARN: no unused port found in 64000-64999; using 64580")
	return 64580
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
	directory            string
	defaults             Values
	initialPort          int
	mu                   sync.Mutex
	lastGood             map[string]Values
	loadedOnce           bool
	serverTokenGenerated bool
	serverTokenValid     bool
	secretsUnavailable   bool
	secretsUnreadable    bool
}

// NewManager creates a reusable configuration loader for startup and reloads.
func NewManager(directory string, defaults Values) (*Manager, error) {
	dir, err := safeDirectory(directory)
	if err != nil {
		return nil, err
	}
	initialPort := defaults.Int("server.port", 0)
	if initialPort < 1 || initialPort > 65535 {
		initialPort = defaultHTTPPort()
	}
	return &Manager{directory: dir, defaults: Values(cloneMap(map[string]any(defaults))), initialPort: initialPort, lastGood: make(map[string]Values)}, nil
}

// SetInitialPort chooses the port written when this manager creates server.yml.
func (m *Manager) SetInitialPort(port int) {
	if port < 1 || port > 65535 {
		return
	}
	m.mu.Lock()
	m.initialPort = port
	m.mu.Unlock()
}

// Load merges the current files using the required precedence order.
func (m *Manager) Load() (Values, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.serverTokenGenerated = false
	m.serverTokenValid = false
	m.secretsUnavailable = false
	m.secretsUnreadable = false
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
	if err := writeInitialConfigFiles(dir, m.initialPort); err != nil {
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
				logConfigurationSymlink(path, resolved)
			}
			paths = append(paths, path)
		}
	}
	secretsPath := filepath.Join(dir, "secrets.yml")
	paths = append(paths, secretsPath)
	active := make(map[string]bool, len(paths))
	var legacyTokenSources []string
	secretTokenFound := false
	for _, path := range paths {
		active[path] = true
		values, err := loadFile(path, map[string]any(defaults))
		if errors.Is(err, fs.ErrNotExist) {
			delete(m.lastGood, path)
			continue
		}
		if err != nil {
			log.Printf("ERROR: ignoring invalid configuration file %s: %v", path, err)
			if path == secretsPath {
				m.secretsUnreadable = true
			}
			if errors.Is(err, errUnsafeConfigPermissions) && path == filepath.Join(dir, "server.yml") {
				return nil, fmt.Errorf("unusable configuration file %s: %w", path, err)
			}
			if previous, exists := m.lastGood[path]; exists {
				values = cloneMap(map[string]any(previous))
			} else {
				if path == secretsPath {
					m.secretsUnavailable = true
				}
				continue
			}
		} else {
			m.lastGood[path] = cloneMap(map[string]any(values))
		}
		if path == filepath.Join(dir, "secrets.yml") {
			values = filterSecretValues(values, "")
			secretTokenFound = Values(values).String("server.token", "") != ""
		} else if Values(values).String("server.token", "") != "" {
			legacyTokenSources = append(legacyTokenSources, path)
		}
		merge(result, values, map[string]any(defaults))
	}
	for path := range m.lastGood {
		if !active[path] {
			delete(m.lastGood, path)
		}
	}
	if m.secretsUnavailable {
		deleteNested(result, "server.token")
	} else {
		token := Values(result).String("server.token", "")
		if token != "" && len(legacyTokenSources) > 0 {
			previousSecrets, readErr := os.ReadFile(secretsPath)
			secretsExisted := readErr == nil
			if readErr != nil && !errors.Is(readErr, fs.ErrNotExist) {
				return nil, fmt.Errorf("read secrets file for token migration: %w", readErr)
			}
			if !secretTokenFound {
				if writeErr := writeSecretToken(secretsPath, token); writeErr != nil {
					log.Printf("ERROR: cannot migrate server.token to secrets.yml: %v", writeErr)
					legacyTokenSources = nil
				}
			}
			if len(legacyTokenSources) > 0 {
				originalSources := make(map[string][]byte, len(legacyTokenSources))
				var migrationErr error
				for _, source := range legacyTokenSources {
					original, sourceErr := os.ReadFile(source)
					if sourceErr != nil {
						migrationErr = sourceErr
						break
					}
					originalSources[source] = original
					if sourceErr = removeYAMLKey(source, "server.token"); sourceErr != nil {
						migrationErr = sourceErr
						break
					}
				}
				if migrationErr != nil {
					var rollbackErr error
					for source, original := range originalSources {
						if restoreErr := writeConfigAtomic(source, original); restoreErr != nil {
							rollbackErr = errors.Join(rollbackErr, fmt.Errorf("restore %s: %w", source, restoreErr))
						}
					}
					if !secretTokenFound {
						if secretsExisted {
							if restoreErr := writeConfigAtomic(secretsPath, previousSecrets); restoreErr != nil {
								rollbackErr = errors.Join(rollbackErr, fmt.Errorf("restore %s: %w", secretsPath, restoreErr))
							}
						} else {
							if removeErr := os.Remove(secretsPath); removeErr != nil && !errors.Is(removeErr, fs.ErrNotExist) {
								rollbackErr = errors.Join(rollbackErr, fmt.Errorf("remove new %s: %w", secretsPath, removeErr))
							}
						}
					}
					if rollbackErr != nil {
						return nil, fmt.Errorf("token migration failed and rollback was incomplete: %w", rollbackErr)
					}
					log.Printf("ERROR: cannot migrate legacy server.token: %v", migrationErr)
				} else if previous, exists := m.lastGood[secretsPath]; exists {
					setNested(map[string]any(previous), "server.token", token)
				}
			}
		}
		if token == "" && !m.loadedOnce {
			generated, generateErr := generateServerToken()
			if generateErr != nil {
				log.Printf("ERROR: cannot generate server.token")
			} else if writeErr := writeSecretToken(secretsPath, generated); writeErr != nil {
				log.Printf("ERROR: cannot persist generated server.token: %v", writeErr)
			} else {
				setNested(result, "server.token", generated)
				if previous, exists := m.lastGood[secretsPath]; exists {
					setNested(map[string]any(previous), "server.token", generated)
				}
				m.serverTokenGenerated = true
				m.serverTokenValid = true
			}
		} else if validServerToken(token) {
			m.serverTokenValid = true
		} else if token != "" {
			warnConfigurationPath("invalid-server-token:"+dir, "ERROR: invalid server.token; operator authentication is unavailable")
		}
	}
	m.loadedOnce = true
	return result, nil
}

func (m *Manager) ServerTokenGenerated() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.serverTokenGenerated
}

func (m *Manager) ServerTokenValid() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.serverTokenValid
}

// HealthDegradedReasons returns configuration conditions that affect health.
func (m *Manager) HealthDegradedReasons() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var reasons []string
	if m.secretsUnreadable {
		reasons = append(reasons, "secrets_unreadable")
	} else if !m.serverTokenValid {
		reasons = append(reasons, "server_token_invalid")
	}
	return reasons
}

func generateServerToken() (string, error) {
	const alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	token := strings.Builder{}
	token.Grow(36)
	token.WriteString("adm_")
	for range 32 {
		index, err := rand.Int(rand.Reader, big.NewInt(int64(len(alphabet))))
		if err != nil {
			return "", err
		}
		token.WriteByte(alphabet[index.Int64()])
	}
	return token.String(), nil
}

func validServerToken(token string) bool {
	if len(token) != 36 || !strings.HasPrefix(token, "adm_") {
		return false
	}
	for _, character := range token[4:] {
		if !strings.ContainsRune("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz", character) {
			return false
		}
	}
	return true
}

func writeSecretToken(path, token string) error {
	resolved, err := resolvePathForCreate(path)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(resolved)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	var root yaml.Node
	if len(data) > 0 {
		if err := yaml.Unmarshal(data, &root); err != nil {
			return err
		}
	}
	if len(root.Content) > 0 && root.Content[0].Kind != yaml.MappingNode {
		return errors.New("secrets configuration root must be a YAML mapping")
	}
	var serverMap *yaml.Node
	if len(root.Content) > 0 {
		serverMap, err = mappingValue(root.Content[0], "server")
	}
	if err != nil {
		return err
	}
	if serverMap != nil && serverMap.Kind != yaml.MappingNode {
		return errors.New("secrets server setting must be a YAML mapping")
	}
	var tokenNode *yaml.Node
	if serverMap != nil {
		tokenNode, err = mappingValue(serverMap, "token")
		if err != nil {
			return err
		}
	}
	lines := strings.SplitAfter(string(data), "\n")
	if tokenNode != nil {
		lineIndex := tokenNode.Line - 1
		if lineIndex < 0 || lineIndex >= len(lines) {
			return errors.New("server.token has invalid YAML location")
		}
		line := strings.TrimSuffix(lines[lineIndex], "\n")
		if serverMap != nil && serverMap.Style&yaml.FlowStyle != 0 {
			updated, replaceErr := replaceFlowScalar(line, tokenNode, token)
			if replaceErr != nil {
				return replaceErr
			}
			lines[lineIndex] = updated + "\n"
			return writeConfigAtomic(resolved, []byte(strings.Join(lines, "")))
		}
		indent := line[:len(line)-len(strings.TrimLeft(line, " "))]
		comment := ""
		if commentIndex := strings.Index(line, " #"); commentIndex >= 0 {
			comment = line[commentIndex:]
		}
		lines[lineIndex] = indent + "token: " + strconv.Quote(token) + comment + "\n"
	} else if serverMap != nil && serverMap.Style&yaml.FlowStyle != 0 {
		lineIndex := serverMap.Line - 1
		if lineIndex < 0 || lineIndex >= len(lines) {
			return errors.New("server mapping has invalid YAML location")
		}
		line := strings.TrimSuffix(lines[lineIndex], "\n")
		closing := strings.LastIndex(line, "}")
		if closing < 0 {
			return errors.New("server flow mapping has no closing brace")
		}
		insertion := "token: " + strconv.Quote(token)
		if len(serverMap.Content) > 0 {
			insertion = ", " + insertion
		}
		lines[lineIndex] = line[:closing] + insertion + line[closing:] + "\n"
	} else if serverMap != nil {
		lineIndex := serverMap.Line
		for lineIndex < len(lines) && strings.HasPrefix(lines[lineIndex], "  ") {
			lineIndex++
		}
		lines = append(lines[:lineIndex], append([]string{"  token: " + strconv.Quote(token) + "\n"}, lines[lineIndex:]...)...)
	} else {
		if len(data) > 0 && !strings.HasSuffix(string(data), "\n") {
			lines[len(lines)-1] += "\n"
		}
		lines = append(lines, "server:\n", "  token: "+strconv.Quote(token)+"\n")
	}
	return writeConfigAtomic(resolved, []byte(strings.Join(lines, "")))
}

func removeYAMLKey(path, dottedKey string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var root yaml.Node
	if err := yaml.Unmarshal(data, &root); err != nil {
		return err
	}
	if len(root.Content) == 0 || root.Content[0].Kind != yaml.MappingNode {
		return errors.New("configuration root must be a YAML mapping")
	}
	current := root.Content[0]
	parts := strings.Split(dottedKey, ".")
	var target *yaml.Node
	var parent *yaml.Node
	var keyNode *yaml.Node
	for index, part := range parts {
		parent = current
		keyNode = nil
		for pair := 0; pair+1 < len(current.Content); pair += 2 {
			if current.Content[pair].Value == part {
				keyNode = current.Content[pair]
				break
			}
		}
		target, err = mappingValue(current, part)
		if err != nil || target == nil {
			return err
		}
		if index < len(parts)-1 {
			current = target
		}
	}
	lineIndex := target.Line - 1
	lines := strings.SplitAfter(string(data), "\n")
	if lineIndex < 0 || lineIndex >= len(lines) {
		return errors.New("configuration key has invalid YAML location")
	}
	if parent.Style&yaml.FlowStyle != 0 {
		line := strings.TrimSuffix(lines[lineIndex], "\n")
		updated, removeErr := removeFlowEntry(line, keyNode, target)
		if removeErr != nil {
			return removeErr
		}
		lines[lineIndex] = updated + "\n"
	} else {
		lines = append(lines[:lineIndex], lines[lineIndex+1:]...)
	}
	backup := path + ".bak"
	if err := writeConfigAtomic(backup, data); err != nil {
		return fmt.Errorf("backup configuration file: %w", err)
	}
	return writeConfigAtomic(path, []byte(strings.Join(lines, "")))
}

func replaceFlowScalar(line string, node *yaml.Node, value string) (string, error) {
	start := node.Column - 1
	if start < 0 || start >= len(line) {
		return "", errors.New("flow scalar has invalid YAML location")
	}
	end, err := flowScalarEnd(line, start)
	if err != nil {
		return "", err
	}
	return line[:start] + strconv.Quote(value) + line[end:], nil
}

func removeFlowEntry(line string, key, value *yaml.Node) (string, error) {
	start := key.Column - 1
	valueEnd, err := flowScalarEnd(line, value.Column-1)
	if err != nil || start < 0 || valueEnd < start {
		return "", errors.New("flow mapping entry has invalid YAML location")
	}
	end := valueEnd
	for end < len(line) && line[end] == ' ' {
		end++
	}
	if end < len(line) && line[end] == ',' {
		end++
		for end < len(line) && line[end] == ' ' {
			end++
		}
	} else {
		for start > 0 && line[start-1] == ' ' {
			start--
		}
		if start > 0 && line[start-1] == ',' {
			start--
		}
	}
	return line[:start] + line[end:], nil
}

func flowScalarEnd(line string, start int) (int, error) {
	if start < 0 || start >= len(line) {
		return 0, errors.New("flow scalar has invalid YAML location")
	}
	quote := byte(0)
	if line[start] == '\'' || line[start] == '"' {
		quote = line[start]
		for index := start + 1; index < len(line); index++ {
			if line[index] == quote {
				if quote == '\'' && index+1 < len(line) && line[index+1] == quote {
					index++
					continue
				}
				return index + 1, nil
			}
			if quote == '"' && line[index] == '\\' {
				index++
			}
		}
		return 0, errors.New("unterminated quoted flow scalar")
	}
	for index := start; index < len(line); index++ {
		if line[index] == ',' || line[index] == '}' || line[index] == ' ' || line[index] == '#' {
			return index, nil
		}
	}
	return len(line), nil
}

func mappingValue(mapping *yaml.Node, key string) (*yaml.Node, error) {
	var result *yaml.Node
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		if mapping.Content[i].Value != key {
			continue
		}
		if result != nil {
			return nil, fmt.Errorf("duplicate YAML key %s", key)
		}
		result = mapping.Content[i+1]
	}
	return result, nil
}

func writeConfigAtomic(path string, data []byte) error {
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
	if _, err := file.Write(data); err != nil {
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
	if err := os.Rename(tempPath, path); err != nil {
		return err
	}
	if runtime.GOOS == "windows" {
		return nil
	}
	dirHandle, err := os.Open(directory)
	if err != nil {
		return err
	}
	defer func() { _ = dirHandle.Close() }()
	return dirHandle.Sync()
}

func deleteNested(values map[string]any, path string) {
	parts := strings.Split(path, ".")
	current := values
	for _, part := range parts[:len(parts)-1] {
		next, ok := current[part].(map[string]any)
		if !ok {
			return
		}
		current = next
	}
	delete(current, parts[len(parts)-1])
}

func filterSecretValues(values map[string]any, prefix string) map[string]any {
	filtered := make(map[string]any)
	for key, value := range values {
		path := key
		if prefix != "" {
			path = prefix + "." + key
		}
		if nested, ok := value.(map[string]any); ok {
			child := filterSecretValues(nested, path)
			if len(child) > 0 {
				filtered[key] = child
			}
			continue
		}
		if isSecretConfigKey(path, value) {
			filtered[key] = value
			continue
		}
		warnConfigurationPath("non-secret:"+path, "WARN: ignoring non-credential key %s in secrets.yml", path)
	}
	return filtered
}

func isSecretConfigKey(path string, value any) bool {
	switch path {
	case "server.token", "server.security.encryption_key", "server.security.encryption_key_version",
		"server.notifications.email.smtp.password", "server.cache.password", "server.database.token",
		"server.pages.contact.captcha_secret_key", "server.ssl.letsencrypt.dns_credentials",
		"data.cve.api_key", "server.backup.encryption_password",
		"server.metrics.auth.tokens.prometheus", "server.metrics.auth.tokens.grafana", "server.metrics.auth.tokens.loki",
		"server.logs.remote.loki.auth.bearer_token", "server.logs.remote.loki.auth.username", "server.logs.remote.loki.auth.password":
		return true
	case "server.database.url", "server.cache.url":
		text, ok := value.(string)
		return ok && connectionHasCredential(text)
	}
	parts := strings.Split(path, ".")
	if len(parts) != 5 || parts[0] != "server" || parts[1] != "contact" || parts[3] != "webhooks" {
		return false
	}
	text, ok := value.(string)
	if !ok {
		return false
	}
	if strings.HasSuffix(parts[4], "_secret") {
		return true
	}
	parsed, err := url.ParseRequestURI(text)
	return err == nil && (parsed.Scheme == "http" || parsed.Scheme == "https") && parsed.Host != ""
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
	linkInfo, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if linkInfo.Mode()&os.ModeSymlink != 0 {
		resolved, err := resolvePathForCreate(path)
		if err != nil {
			return false, err
		}
		if err := os.MkdirAll(resolved, 0700); err != nil {
			return false, err
		}
		logConfigurationSymlink(path, resolved)
	}
	info, err := os.Stat(path)
	if err != nil {
		return false, fmt.Errorf("resolve configuration drop-in path %s: %w", path, err)
	}
	if !info.IsDir() {
		return false, fmt.Errorf("configuration drop-in path %s is not a directory", path)
	}
	return true, nil
}

func resolvePathForCreate(path string) (string, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	return resolvePathForCreateAt(absolute, make(map[string]bool))
}

func resolvePathForCreateAt(path string, seen map[string]bool) (string, error) {
	path = filepath.Clean(path)
	if seen[path] {
		return "", fmt.Errorf("symlink loop while resolving %s", path)
	}
	seen[path] = true
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		return resolved, nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	info, err := os.Lstat(path)
	if err == nil && info.Mode()&os.ModeSymlink != 0 {
		target, readErr := os.Readlink(path)
		if readErr != nil {
			return "", readErr
		}
		if !filepath.IsAbs(target) {
			target = filepath.Join(filepath.Dir(path), target)
		}
		return resolvePathForCreateAt(target, seen)
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	parent, err := resolvePathForCreateAt(filepath.Dir(path), seen)
	if err != nil {
		return "", err
	}
	return filepath.Join(parent, filepath.Base(path)), nil
}

func logConfigurationSymlink(path, resolved string) {
	warnConfigurationPath("symlink:"+path, "INFO: resolved app path %s -> %s", path, resolved)
}

func writeInitialConfigFiles(directory string, initialPort int) error {
	serverPath := filepath.Join(directory, "server.yml")
	serverExists, err := initialFileExists(serverPath)
	if err != nil {
		return err
	}
	secretsPath := filepath.Join(directory, "secrets.yml")
	secretsExist, err := initialFileExists(secretsPath)
	if err != nil {
		return err
	}
	if serverExists && secretsExist {
		return nil
	}
	if initialPort < 1 || initialPort > 65535 {
		initialPort = defaultHTTPPort()
	}
	serverValues := map[string]any{"server": map[string]any{"address": "[::]", "port": initialPort}}
	secretValues := make(map[string]any)
	if !serverExists {
		seedInitOnlyValues(serverValues, secretValues)
	}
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
	if !secretsExist {
		if err := writeInitialFile(secretsPath, string(secretContents)); err != nil {
			return fmt.Errorf("initialize secrets configuration: %w", err)
		}
	}
	if serverExists {
		return nil
	}
	serialized, err := yaml.Marshal(serverValues)
	if err != nil {
		return err
	}
	content := append([]byte("# Base configuration. Files in server.d/ override it, credentials are in secrets.yml; see docs/configuration.md.\n"), serialized...)
	return writeInitialFile(serverPath, string(content))
}

func initialFileExists(path string) (bool, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if info.Mode()&os.ModeSymlink == 0 {
		return true, nil
	}
	_, err = filepath.EvalSymlinks(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

func seedInitOnlyValues(serverValues, secretValues map[string]any) {
	setIfNonempty(serverValues, "server.branding.title", os.Getenv("APPLICATION_NAME"))
	setIfNonempty(serverValues, "server.branding.tagline", os.Getenv("APPLICATION_TAGLINE"))
	seedDatabaseEnvironment(serverValues, secretValues)
	seedCacheEnvironment(serverValues, secretValues)
	if value := os.Getenv("I2P_ENABLED"); value != "" {
		defaultValue := pid.IsApplicationContainer()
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

func seedDatabaseEnvironment(serverValues, secretValues map[string]any) {
	databaseURL := os.Getenv("DATABASE_URL")
	databaseVariables := []string{"DB_TYPE", "DB_HOST", "DB_TOKEN", "DB_PORT", "DB_NAME", "DB_USER", "DB_PASSWORD", "DATABASE_DRIVER"}
	setVariables := nonemptyEnvironmentVariables(databaseVariables...)
	if databaseURL != "" {
		if len(setVariables) > 0 {
			warnInitVariables("DATABASE_URL overrides database variables", setVariables)
		}
		seedURL(serverValues, secretValues, "server.database.url", databaseURL)
		if parsed, err := url.Parse(databaseURL); err == nil {
			switch strings.ToLower(parsed.Scheme) {
			case "libsql", "https", "http":
				setNested(serverValues, "server.database.driver", "libsql")
			case "", "file":
				setNested(serverValues, "server.database.driver", "sqlite")
			default:
				log.Printf("ERROR: unsupported DATABASE_URL scheme; retaining rejected database configuration")
				setNested(serverValues, "server.database.driver", "unsupported")
			}
		} else {
			log.Printf("ERROR: invalid DATABASE_URL; retaining rejected database configuration")
			setNested(serverValues, "server.database.driver", "unsupported")
		}
		return
	}

	driver := strings.ToLower(strings.TrimSpace(os.Getenv("DB_TYPE")))
	legacyDriver := strings.ToLower(strings.TrimSpace(os.Getenv("DATABASE_DRIVER")))
	if legacyDriver != "" {
		if driver != "" && normalizeDatabaseDriver(driver) != normalizeDatabaseDriver(legacyDriver) {
			warnInitVariables("DB_TYPE overrides DATABASE_DRIVER", []string{"DB_TYPE", "DATABASE_DRIVER"})
		} else {
			warnInitVariables("DATABASE_DRIVER is deprecated; use DB_TYPE", []string{"DATABASE_DRIVER"})
		}
	}
	if driver == "" {
		driver = legacyDriver
	}
	driver = normalizeDatabaseDriver(driver)
	host := strings.TrimSpace(os.Getenv("DB_HOST"))
	if driver == "" && host != "" {
		if isSQLiteHost(host) {
			driver = "sqlite"
		} else {
			log.Printf("ERROR: DB_TYPE is required for DB_HOST; use a supported database type")
			setNested(serverValues, "server.database.driver", "unsupported")
			return
		}
	}
	if driver == "" {
		driver = "sqlite"
	}
	if driver != "" && driver != "sqlite" && driver != "libsql" {
		log.Printf("ERROR: unsupported DB_TYPE; use sqlite or libsql")
		setNested(serverValues, "server.database.driver", "unsupported")
		return
	}
	if driver != "" {
		setNested(serverValues, "server.database.driver", driver)
	}
	if host != "" {
		switch driver {
		case "sqlite":
			if !isSQLiteHost(host) {
				log.Printf("WARN: DB_HOST must be a file URL or absolute path for sqlite")
			} else {
				setNested(serverValues, "server.database.url", sqliteURL(host))
			}
		case "libsql":
			setNested(serverValues, "server.database.url", libSQLURL(host))
		}
	}
	ignored := nonemptyEnvironmentVariables("DB_PORT", "DB_NAME", "DB_USER", "DB_PASSWORD")
	if len(ignored) > 0 {
		warnInitVariables("unsupported database environment variables ignored", ignored)
	}
	if token := os.Getenv("DB_TOKEN"); token != "" {
		if driver == "libsql" {
			setNested(secretValues, "server.database.token", token)
		} else {
			warnInitVariables("DB_TOKEN is unused by the selected type", []string{"DB_TOKEN"})
		}
	}
}

func libSQLURL(host string) string {
	host = strings.TrimSpace(host)
	host = strings.TrimPrefix(strings.TrimPrefix(strings.TrimPrefix(host, "libsql://"), "https://"), "http://")
	return "libsql://" + host
}

func seedCacheEnvironment(serverValues, secretValues map[string]any) {
	cacheURL := os.Getenv("CACHE_URL")
	cacheVariables := []string{"CACHE_TYPE", "CACHE_HOST", "CACHE_PORT", "CACHE_DB", "CACHE_USER", "CACHE_PASSWORD"}
	setVariables := nonemptyEnvironmentVariables(cacheVariables...)
	if cacheURL != "" {
		if len(setVariables) > 0 {
			warnInitVariables("CACHE_URL overrides cache variables", setVariables)
		}
		seedURL(serverValues, secretValues, "server.cache.url", cacheURL)
		if parsed, err := url.Parse(cacheURL); err == nil {
			scheme := strings.ToLower(parsed.Scheme)
			switch scheme {
			case "redis", "rediss":
				setNested(serverValues, "server.cache.type", "redis")
			case "valkey", "valkeys":
				setNested(serverValues, "server.cache.type", "valkey")
			case "unix":
				setNested(serverValues, "server.cache.type", "valkey")
			}
		}
		return
	}

	typ := strings.ToLower(strings.TrimSpace(os.Getenv("CACHE_TYPE")))
	host := strings.TrimSpace(os.Getenv("CACHE_HOST"))
	if typ == "" {
		typ = "memory"
		if host != "" {
			typ = "valkey"
		}
	}
	switch typ {
	case "valkey", "redis", "memory", "none":
		setNested(serverValues, "server.cache.type", typ)
	default:
		log.Printf("WARN: invalid CACHE_TYPE ignored")
		return
	}
	setIfNonempty(serverValues, "server.cache.host", host)
	socketHost := strings.HasPrefix(host, "unix://")
	if value := os.Getenv("CACHE_PORT"); value != "" && !socketHost {
		if port, err := strconv.Atoi(value); err == nil && port > 0 && port <= 65535 {
			setNested(serverValues, "server.cache.port", port)
		} else {
			log.Printf("WARN: invalid CACHE_PORT ignored")
		}
	}
	if value := os.Getenv("CACHE_DB"); value != "" {
		if database, err := strconv.Atoi(value); err == nil && database >= 0 {
			setNested(serverValues, "server.cache.db", database)
		} else {
			log.Printf("WARN: invalid CACHE_DB ignored")
		}
	}
	setIfNonempty(serverValues, "server.cache.username", os.Getenv("CACHE_USER"))
	if password := os.Getenv("CACHE_PASSWORD"); password != "" {
		setNested(secretValues, "server.cache.password", password)
	}
}

func normalizeDatabaseDriver(driver string) string {
	switch driver {
	case "sqlite2", "sqlite3":
		return "sqlite"
	case "turso":
		return "libsql"
	default:
		return driver
	}
}

func isSQLiteHost(host string) bool {
	if filepath.IsAbs(host) {
		return true
	}
	parsed, err := url.Parse(host)
	return err == nil && strings.EqualFold(parsed.Scheme, "file") && parsed.Path != ""
}

func sqliteURL(host string) string {
	if strings.HasPrefix(strings.ToLower(host), "file:") {
		return host
	}
	return (&url.URL{Scheme: "file", Path: filepath.Clean(host)}).String()
}

func nonemptyEnvironmentVariables(names ...string) []string {
	var set []string
	for _, name := range names {
		if os.Getenv(name) != "" {
			set = append(set, name)
		}
	}
	return set
}

func warnInitVariables(message string, names []string) {
	warnConfigurationPath("init-env:"+strings.Join(names, ","), "WARN: %s: %s", message, strings.Join(names, ", "))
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
	if parsed.User != nil {
		username := parsed.User.Username()
		password, hasPassword := parsed.User.Password()
		if username != "" || (hasPassword && password != "") {
			return true
		}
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
	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
		resolved, resolveErr := resolvePathForCreate(path)
		if resolveErr != nil {
			return resolveErr
		}
		path = resolved
	} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0700); err != nil {
		return err
	}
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
	readPath := path
	readOnlySymlink := info.Mode()&os.ModeSymlink != 0 && (filepath.Base(filepath.Dir(path)) == "server.d" || filepath.Base(filepath.Dir(path)) == "yaml.d")
	if info.Mode()&os.ModeSymlink != 0 {
		resolved, resolveErr := filepath.EvalSymlinks(path)
		if resolveErr != nil {
			return nil, resolveErr
		}
		logConfigurationSymlink(path, resolved)
		readPath = resolved
		info, err = os.Stat(resolved)
		if err != nil {
			return nil, err
		}
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular file")
	}
	if !readOnlySymlink {
		if err := os.Chmod(path, 0600); err != nil {
			if info.Mode().Perm()&0022 != 0 {
				return nil, fmt.Errorf("%w %04o and cannot fix: %v", errUnsafeConfigPermissions, info.Mode().Perm(), err)
			}
			log.Printf("WARN: cannot set private configuration file mode on %s: %v", path, err)
		}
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
	case "server.port", "dictd.port", "server.notifications.email.smtp.port", "server.cache.port":
		port, ok := value.(int)
		return ok && port >= 1 && port <= 65535
	case "server.cache.db":
		database, ok := value.(int)
		return ok && database >= 0
	case "server.forms.submit_cache_limit":
		limit, ok := value.(int)
		return ok && limit >= 0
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
		case "sqlite", "sqlite2", "sqlite3", "libsql", "turso", "unsupported":
			return true
		default:
			return false
		}
	case "server.cache.type":
		cacheType, ok := value.(string)
		if !ok {
			return false
		}
		switch strings.ToLower(strings.TrimSpace(cacheType)) {
		case "valkey", "redis", "memory", "none":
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

// OptionalBool returns a configured boolean and whether the key exists.
func (v Values) OptionalBool(path string) (bool, bool) {
	value, ok := v.value(path)
	if !ok {
		return false, false
	}
	result, ok := value.(bool)
	return result, ok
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
