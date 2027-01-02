// Package config loads the server's file-backed YAML configuration.
package config

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"math/big"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/apimgr/dict/src/common/i18n"
	"github.com/apimgr/dict/src/pid"
	"gopkg.in/yaml.v3"
)

// Values is a recursively merged configuration map.
type Values map[string]any

// SecurityIPEntry is a normalized config-only allowlist or permanent block.
type SecurityIPEntry struct {
	Prefix      netip.Prefix
	Description string
}

// BlocklistSource is an operator configured remote security list.
type BlocklistSource struct {
	ID      string
	Type    string
	URL     string
	Format  string
	Enabled bool
}

// BlocklistSources reads configured extra security list sources.
func (v Values) BlocklistSources() []BlocklistSource {
	value, ok := v.value("security.blocklists.sources")
	if !ok {
		return nil
	}
	items, ok := value.([]any)
	if !ok {
		return nil
	}
	sources := make([]BlocklistSource, 0, len(items))
	for _, item := range items {
		fields, ok := item.(map[string]any)
		if !ok {
			continue
		}
		text := func(key string) string { value, _ := fields[key].(string); return value }
		enabled, exists := fields["enabled"].(bool)
		if !exists {
			enabled = true
		}
		sources = append(sources, BlocklistSource{ID: text("id"), Type: text("type"), URL: text("url"), Format: text("format"), Enabled: enabled})
	}
	return sources
}

// SecurityIPEntries reads security.allowlist or security.blocked_ips, skipping
// invalid entries and overly broad allowlist ranges with one warning each.
func (v Values) SecurityIPEntries(path string) []SecurityIPEntry {
	value, ok := v.value(path)
	if !ok {
		return nil
	}
	items, ok := value.([]any)
	if !ok {
		log.Printf("WARN: invalid %s entry 0 field entries ignored", path)
		return nil
	}
	entries := make([]SecurityIPEntry, 0, len(items))
	for index, item := range items {
		fields, ok := item.(map[string]any)
		if !ok {
			log.Printf("WARN: invalid %s entry %d field cidr ignored", path, index)
			continue
		}
		value, ok := fields["cidr"].(string)
		if !ok || strings.TrimSpace(value) == "" {
			log.Printf("WARN: invalid %s entry %d field cidr ignored", path, index)
			continue
		}
		prefix, err := parseSecurityPrefix(value)
		if err != nil {
			log.Printf("WARN: invalid %s entry %d field cidr ignored", path, index)
			continue
		}
		if path == "security.allowlist" && ((prefix.Addr().Is4() && prefix.Bits() < 8) || (prefix.Addr().Is6() && prefix.Bits() < 16)) {
			log.Printf("WARN: invalid %s entry %d field cidr ignored", path, index)
			continue
		}
		description, ok := fields["description"].(string)
		if _, exists := fields["description"]; exists && (!ok || strings.ContainsAny(description, "\x00\r\n")) {
			log.Printf("WARN: invalid %s entry %d field description ignored", path, index)
			continue
		}
		entries = append(entries, SecurityIPEntry{Prefix: prefix, Description: strings.TrimSpace(description)})
	}
	return entries
}

func parseSecurityPrefix(value string) (netip.Prefix, error) {
	value = strings.TrimSpace(value)
	if prefix, err := netip.ParsePrefix(value); err == nil && prefix.Addr().Zone() == "" {
		return prefix.Masked(), nil
	}
	address, err := netip.ParseAddr(value)
	if err != nil || address.Zone() != "" {
		return netip.Prefix{}, errors.New("invalid IP address or CIDR")
	}
	address = address.Unmap()
	return netip.PrefixFrom(address, address.BitLen()), nil
}

// ListenerPorts parses the configured single or dual web listener port value.
func ListenerPorts(value any) (int, int, error) {
	text := strings.TrimSpace(fmt.Sprint(value))
	parts := strings.Split(text, ",")
	if len(parts) < 1 || len(parts) > 2 {
		return 0, 0, errors.New("server.port must be one port or an HTTP,HTTPS pair")
	}
	ports := make([]int, len(parts))
	for index, part := range parts {
		port, err := strconv.Atoi(strings.TrimSpace(part))
		if err != nil || port < 1 || port > 65535 {
			return 0, 0, errors.New("server.port contains an invalid listener port")
		}
		ports[index] = port
	}
	if len(ports) == 2 && ports[0] == ports[1] {
		return 0, 0, errors.New("HTTP and HTTPS listener ports must differ")
	}
	if len(ports) == 1 {
		return ports[0], 0, nil
	}
	return ports[0], ports[1], nil
}

// Sanitized returns a detached copy with secret and webhook values replaced by xxxxx.
func (v Values) Sanitized() map[string]any {
	return sanitizeConfigMap(map[string]any(v), "")
}

func sanitizeConfigMap(values map[string]any, prefix string) map[string]any {
	result := make(map[string]any, len(values))
	for key, value := range values {
		path := key
		if prefix != "" {
			path = prefix + "." + key
		}
		if isSensitiveConfigValue(path, value) {
			result[key] = "xxxxx"
			continue
		}
		switch nested := value.(type) {
		case map[string]any:
			result[key] = sanitizeConfigMap(nested, path)
		case []any:
			items := make([]any, len(nested))
			for index, item := range nested {
				if object, ok := item.(map[string]any); ok {
					items[index] = sanitizeConfigMap(object, path)
				} else {
					items[index] = item
				}
			}
			result[key] = items
		case []string:
			result[key] = append([]string(nil), nested...)
		default:
			result[key] = value
		}
	}
	return result
}

type invalidValue struct{}

var errUnsafeConfigPermissions = errors.New("unsafe configuration file permissions")

var warnedConfigurationPaths sync.Map

// configurationReferenceDefaults mirrors the canonical Part 5 key defaults.
const configurationReferenceDefaults = "\"server\":\n  \"address\": \"[::]\"\n  \"mode\": \"production\"\n  \"api_version\": \"v1\"\n  \"base_path\": \"/\"\n  \"operator_token\": \"(generated)\"\n  \"pid_file\": true\n  \"daemonize\": false\n\"data\":\n  \"dir\": \"{data_dir}\"\n  \"nvd\":\n    \"url\": \"https://nvd.nist.gov/feeds/json/cve/2.0\"\n  \"trivy\":\n    \"enabled\": false\n    \"url\": \"ghcr.io/aquasecurity/trivy-db:2\"\n\"cache\":\n  \"dir\": \"{cache_dir}\"\n\"db\":\n  \"driver\": \"sqlite\"\n  \"url\": \"\"\n  \"host\": \"localhost\"\n  \"port\": \"\"\n  \"name\": \"{project_name}\"\n  \"user\": \"{project_name}\"\n  \"password\": \"\"\n  \"token\": \"\"\n  \"tls\":\n    \"mode\": \"\"\n    \"ca\": \"\"\n    \"cert\": \"\"\n    \"key\": \"\"\n  \"pool\":\n    \"max_open\": 25\n    \"max_idle\": 5\n    \"max_lifetime\": \"5m\"\n    \"max_idle_time\": \"1m\"\n  \"cache\":\n    \"type\": \"memory\"\n    \"url\": \"\"\n    \"host\": \"localhost\"\n    \"port\": 6379\n    \"user\": \"\"\n    \"password\": \"\"\n    \"db\": 0\n    \"tls\":\n      \"mode\": \"\"\n      \"ca\": \"\"\n      \"cert\": \"\"\n      \"key\": \"\"\n    \"pool_size\": 10\n    \"timeout\": \"5s\"\n    \"key_prefix\": \"{project_name}:\"\n\"logging\":\n  \"dir\": \"{log_dir}\"\n  \"level\": \"\"\n  \"rotate\": \"weekly,50MB\"\n  \"retention\": 0\n  \"compress\": true\n  \"access_log\":\n    \"file\": \"access.log\"\n    \"format\": \"apache\"\n    \"pattern\": \"\"\n    \"rotate\": \"monthly\"\n  \"server_log\":\n    \"file\": \"server.log\"\n  \"error_log\":\n    \"file\": \"error.log\"\n  \"debug_log\":\n    \"file\": \"debug.log\"\n  \"security_log\":\n    \"file\": \"security.log\"\n    \"format\": \"fail2ban\"\n  \"audit_log\":\n    \"file\": \"audit.log\"\n    \"format\": \"ocsf\"\n    \"rotate\": \"daily\"\n    \"retention\": 0\n    \"group\": \"\"\n    \"include_user_agent\": true\n  \"syslog\":\n    \"address\": \"\"\n    \"transport\": \"udp\"\n    \"facility\": \"user\"\n    \"debug\": false\n    \"tls\":\n      \"verify\": true\n      \"ca\": \"\"\n      \"cert\": \"\"\n      \"key\": \"\"\n\"terminal\":\n  \"color\": \"auto\"\n  \"emoji\": null\n\"metric\":\n  \"enabled\": true\n  \"root_alias\": true\n  \"allow_unauthenticated\": false\n  \"prometheus\":\n    \"token\": \"\"\n  \"grafana\":\n    \"token\": \"\"\n  \"loki\":\n    \"url\": \"\"\n    \"user\": \"\"\n    \"password\": \"\"\n    \"push_token\": \"\"\n    \"status_token\": \"\"\n    \"tenant\": \"\"\n    \"environment\": \"\"\n    \"debug\": false\n\"ssl\":\n  \"enabled\": \"auto\"\n  \"cert\": \"\"\n  \"key\": \"\"\n  \"min_version\": \"TLS1.2\"\n  \"letsencrypt\":\n    \"enabled\": false\n    \"email\": \"\"\n    \"challenge\": \"http-01\"\n    \"domains\": []\n    \"staging\": false\n    \"dns\":\n      \"provider\": \"\"\n      \"credentials\": {}\n\"limit\":\n  \"rate\":\n    \"read\":\n      \"requests\": 120\n    \"write\":\n      \"requests\": 10\n    \"health\":\n      \"requests\": 120\n    \"token_ops\":\n      \"requests\": 10\n    \"auth_failures\":\n      \"per_ip\": 5\n    \"per_client_max\": 240\n  \"max_body_size\": \"10MB\"\n  \"max_active_requests\": null\n  \"timeout\":\n    \"read\": \"30s\"\n    \"write\": \"30s\"\n\"compression\":\n  \"level\": 5\n\"web\":\n  \"cors\": \"*\"\n  \"hsts\":\n    \"max_age\": \"2y\"\n    \"include_subdomains\": true\n    \"preload\": true\n  \"csp\":\n    \"mode\": \"enforce\"\n  \"headers\":\n    \"honor_gpc\": true\n    \"honor_dnt\": false\n  \"robots\":\n    \"allow\": [\"/\", \"/api\"]\n    \"deny\": []\n  \"security_txt\":\n    \"report_url\": \"https://github.com/{project_org}/{project_name}/security/advisories/new\"\n    \"policy\": \"\"\n    \"keyservers\": [\"keys.openpgp.org\"]\n\"branding\":\n  \"title\": \"{app_name}\"\n  \"tagline\": \"\"\n  \"description\": \"\"\n  \"favicon\": \"\"\n  \"logo\": \"\"\n  \"theme\": \"dark\"\n  \"accent\": \"\"\n  \"content\":\n    \"{name}\":\n      \"format\": \"md\"\n      \"body\": \"(empty)\"\n\"announcements\":\n  \"messages\": []\n\"security\":\n  \"blocklists\":\n    \"enabled\": true\n    \"sources\": []\n    \"message\": \"\"\n  \"ip_block\":\n    \"addresses\": []\n  \"allowlist\": []\n  \"encryption_key\": \"\"\n  \"reports\":\n    \"retention\": \"365d\"\n\"restore\":\n  \"max_archive_size\": \"20GB\"\n  \"max_expanded_size\": \"50GB\"\n\"proxy\":\n  \"trusted\": []\n  \"ip_header\": \"auto\"\n\"token\":\n  \"cookie_expiry\": \"1y\"\n  \"idle_retention\": 0\n  \"max_linked\": 25\n\"notify\":\n  \"email\":\n    \"smtp\":\n      \"host\": \"\"\n      \"port\": 587\n      \"user\": \"\"\n      \"password\": \"\"\n      \"tls\":\n        \"mode\": \"auto\"\n    \"from\":\n      \"name\": \"\"\n      \"address\": \"\"\n    \"reply_to\": \"\"\n    \"events\": [\"backup_failed\", \"ssl_expiring\", \"ssl_renewal_failed\", \"security_alert\", \"scheduler_error\", \"update_installed\", \"update_failed\", \"update_staged\", \"maintenance_entered\", \"maintenance_recovered\"]\n  \"disk_low\":\n    \"threshold\": 85\n\"contact\":\n  \"admin\":\n    \"email\": \"webmaster@{fqdn}\"\n  \"security\":\n    \"email\": \"security@{fqdn}\"\n  \"abuse\":\n    \"email\": \"abuse@{fqdn}\"\n  \"general\":\n    \"email\": \"\"\n  \"postmaster\":\n    \"email\": \"postmaster@{fqdn}\"\n  \"dpo\":\n    \"name\": \"\"\n    \"email\": \"\"\n  \"{role}\":\n    \"webhooks\":\n      \"{transport}\": \"\"\n\"scheduler\":\n  \"timezone\": \"America/New_York\"\n  \"geoip_update\":\n    \"enabled\": true\n    \"schedule\": \"random minute on Sunday from 03:00 to 05:59\"\n  \"blocklist_update\":\n    \"enabled\": true\n    \"schedule\": \"random minute from 03:00 to 05:59\"\n  \"cve_update\":\n    \"enabled\": true\n    \"schedule\": \"random minute from 03:00 to 05:59\"\n  \"update_check\":\n    \"enabled\": true\n    \"schedule\": \"random minute from 03:00 to 05:59\"\n  \"public_ip_refresh\":\n    \"enabled\": true\n  \"backup_daily\":\n    \"enabled\": true\n    \"schedule\": \"0 2 * * *\"\n  \"backup_hourly\":\n    \"enabled\": false\n    \"schedule\": \"@hourly\"\n\"backup\":\n  \"dir\": \"{backup_dir}\"\n  \"retention\":\n    \"daily\": 1\n    \"weekly\": 0\n    \"monthly\": 0\n    \"yearly\": 0\n    \"max_size\": \"10%\"\n  \"encryption\":\n    \"password\": \"\"\n\"update\":\n  \"branch\": \"stable\"\n  \"auto_install\": false\n  \"defer\": 0\n  \"min_version\":\n    \"cli\": \"\"\n\"cli\":\n  \"binary_download\":\n    \"require_auth\": false\n\"tor\":\n  \"enabled\": true\n  \"binary\": \"\"\n  \"contact_email\": \"\"\n  \"publish_address\": false\n  \"outbound\": false\n\"i2p\":\n  \"enabled\": false\n  \"binary\": \"\"\n  \"sam_address\": \"\"\n  \"publish_address\": false\n\"geoip\":\n  \"deny_countries\": []\n  \"allow_countries\": []\n  \"unknown\": \"allow\"\n  \"tor\": \"allow\"\n  \"content_restrictions\": {}\n  \"presets\": {}\n\"privacy\":\n  \"data\":\n    \"sold\": false\n    \"stored_on_server\": true\n    \"sharing\":\n      - \"condition\": \"analytics\"\n        \"when\": \"Tracking configured (analytics.provider set) AND user consents\"\n        \"data\": \"Page views, browser type, country\"\n      - \"condition\": \"email\"\n        \"when\": \"SMTP configured for sending emails\"\n        \"data\": \"Email address, message content\"\n      - \"condition\": \"user_initiated\"\n        \"when\": \"User explicitly shares content (social buttons, exports)\"\n        \"data\": \"Whatever user chooses to share\"\n  \"retention\":\n    \"period\": \"the retention text of \\\"Privacy & Consent\\\"\"\n  \"consent\":\n    \"message\": \"the banner text of \\\"Privacy & Consent\\\"\"\n    \"message_sold\": \"the sale banner text of \\\"Privacy & Consent\\\"\"\n    \"policy_url\": \"/server/privacy\"\n    \"policy_version\": \"1\"\n  \"cookies\":\n    \"preferences_enabled\": true\n    \"analytics_enabled\": true\n  \"third_party\":\n    \"services\": []\n\"compliance\":\n  \"standards\": []\n\"analytics\":\n  \"provider\": \"\"\n  \"id\": \"\"\n  \"url\": \"\"\n\"maps\":\n  \"provider\": \"openstreetmap\"\n  \"tile_url\": \"https://tile.openstreetmap.org/{z}/{x}/{y}.png\"\n  \"attribution\": \"\u00a9 OpenStreetMap contributors\"\n  \"proxy\": false\n  \"geocoder_url\": \"https://nominatim.openstreetmap.org\"\n\"seo\":\n  \"keywords\": []\n  \"author\": \"\"\n  \"title_separator\": \" - \"\n  \"meta_tags\": {}\n  \"canonical_url\": \"\"\n  \"noindex\": false\n  \"opengraph\":\n    \"enabled\": true\n    \"image\": \"\"\n    \"site_name\": \"\"\n  \"twitter\":\n    \"enabled\": true\n    \"card\": \"summary_large_image\"\n    \"site\": \"\"\n    \"creator\": \"\"\n  \"verification\":\n    \"google\": \"\"\n    \"bing\": \"\"\n    \"yandex\": \"\"\n    \"baidu\": \"\"\n    \"pinterest\": \"\"\n    \"facebook\": \"\"\n    \"custom\": []\n  \"feed\":\n    \"title\": \"\"\n\"page\":\n  \"contact\":\n    \"enabled\": true\n    \"captcha\":\n      \"provider\": \"simple\"\n      \"site_key\": \"\"\n      \"secret_key\": \"\"\n    \"success_message\": \"Thank you for your message. We'll respond soon.\"\n  \"help\":\n    \"content\": \"\"\n\"i18n\":\n  \"default_language\": \"en\"\n  \"available_languages\": [\"en\", \"es\", \"fr\", \"de\", \"it\", \"ar\"]\n\"domains\":\n  \"enabled\": true\n  \"max\": 50\n\"healthz\":\n  \"root_alias\": false"

// Defaults returns the built-in listener and interface defaults.
func Defaults() Values {
	var referenceDefaults map[string]any
	if err := yaml.Unmarshal([]byte(configurationReferenceDefaults), &referenceDefaults); err != nil {
		panic(fmt.Sprintf("invalid embedded configuration reference defaults: %v", err))
	}
	setNested(referenceDefaults, "server.port", defaultHTTPPort())
	setNested(referenceDefaults, "limit.max_active_requests", nil)
	setNested(referenceDefaults, "i2p.enabled", pid.IsApplicationContainer())
	setNested(referenceDefaults, "server.operator_token", "")
	setNested(referenceDefaults, "builds.egress_proxy", "")
	setNested(referenceDefaults, "builds.egress_proxy_token", "")
	setNested(referenceDefaults, "branding.title", "dict")
	setNested(referenceDefaults, "web.security_txt.report_url", "https://github.com/apimgr/dict/security/advisories/new")
	setNested(referenceDefaults, "branding.tagline", "Self-hosted lexical reference")
	setNested(referenceDefaults, "data.dir", "")
	setNested(referenceDefaults, "cache.dir", "")
	setNested(referenceDefaults, "logging.dir", "")
	setNested(referenceDefaults, "backup.dir", "")
	setNested(referenceDefaults, "db.name", "dict")
	setNested(referenceDefaults, "db.user", "dict")
	setNested(referenceDefaults, "db.cache.key_prefix", "dict:")
	setNested(referenceDefaults, "logging.protocol.dict.access.file", "dict-access.log")
	setNested(referenceDefaults, "logging.protocol.dict.access.format", "json")
	setNested(referenceDefaults, "logging.protocol.dict.error.file", "dict-error.log")
	setNested(referenceDefaults, "logging.protocol.dict.error.format", "json")
	setNested(referenceDefaults, "dictd.enabled", true)
	setNested(referenceDefaults, "dictd.address", "[::]")
	setNested(referenceDefaults, "dictd.port", 2628)
	setNested(referenceDefaults, "security.encryption_key_version", 1)
	content := referenceDefaults["branding"].(map[string]any)["content"].(map[string]any)
	delete(content, "{name}")
	for name, format := range map[string]string{"header": "html", "about": "md", "privacy": "md", "terms": "md", "footer": "html"} {
		content[name] = map[string]any{"format": format, "body": ""}
	}
	return Values(referenceDefaults)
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

// LoadFiles reads server.yml, byte-sorted server.d drop-ins, and secrets.yml in precedence order.
func LoadFiles(directory string, defaults Values) (Values, error) {
	manager, err := NewManager(directory, defaults)
	if err != nil {
		return nil, err
	}
	return manager.Load()
}

// SeedInitialValues applies init-only environment values without writing files.
func SeedInitialValues(defaults Values) Values {
	serverValues := make(map[string]any)
	secretValues := make(map[string]any)
	seedInitOnlyValues(serverValues, secretValues)
	result := cloneMap(map[string]any(defaults))
	merge(result, serverValues, map[string]any(defaults))
	merge(result, secretValues, map[string]any(defaults))
	return Values(result)
}

// ExpandReferences replaces supported environment references in all string values.
func ExpandReferences(values Values) Values {
	return Values(expandEnvironmentReferences(map[string]any(values)).(map[string]any))
}

var environmentReferencePattern = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}`)

func expandEnvironmentReferences(value any) any {
	switch typed := value.(type) {
	case map[string]any:
		result := make(map[string]any, len(typed))
		for key, child := range typed {
			result[key] = expandEnvironmentReferences(child)
		}
		return result
	case []any:
		result := make([]any, len(typed))
		for index, child := range typed {
			result[index] = expandEnvironmentReferences(child)
		}
		return result
	case string:
		return environmentReferencePattern.ReplaceAllStringFunc(typed, func(reference string) string {
			parts := environmentReferencePattern.FindStringSubmatch(reference)
			value, set := os.LookupEnv(parts[1])
			if (!set || value == "") && strings.Contains(reference, ":-") {
				return parts[2]
			}
			if !set {
				return ""
			}
			return value
		})
	default:
		return value
	}
}

// Manager keeps the last successfully parsed copy of each configuration file.
type Manager struct {
	directory            string
	defaults             Values
	initialPort          int
	initialPortSpec      string
	shadowedKeys         map[string]struct{}
	mu                   sync.Mutex
	lastGood             map[string]Values
	lastGoodLines        map[string]map[string]int
	sources              map[string]string
	loadedOnce           bool
	serverTokenGenerated bool
	generatedSecretKeys  []string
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
	return &Manager{directory: dir, defaults: Values(cloneMap(map[string]any(defaults))), initialPort: initialPort, initialPortSpec: strconv.Itoa(initialPort), lastGood: make(map[string]Values), lastGoodLines: make(map[string]map[string]int), sources: make(map[string]string)}, nil
}

// Directory returns this manager's resolved configuration directory.
func (m *Manager) Directory() string {
	return m.directory
}

// SetInitialPort chooses the port written when this manager creates server.yml.
func (m *Manager) SetInitialPort(port int) {
	if port < 1 || port > 65535 {
		return
	}
	m.mu.Lock()
	m.initialPort = port
	m.initialPortSpec = strconv.Itoa(port)
	m.mu.Unlock()
}

// SetInitialPortSpec chooses the listener value written when server.yml is created.
func (m *Manager) SetInitialPortSpec(spec string) {
	httpPort, _, err := ListenerPorts(spec)
	if err != nil {
		return
	}
	m.mu.Lock()
	m.initialPort = httpPort
	m.initialPortSpec = strings.TrimSpace(spec)
	m.mu.Unlock()
}

// SetShadowedKeys excludes file values overridden by valid per-start inputs.
func (m *Manager) SetShadowedKeys(keys ...string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.shadowedKeys = make(map[string]struct{}, len(keys))
	for _, key := range keys {
		if validConfigKeyPath(key) {
			m.shadowedKeys[key] = struct{}{}
		}
	}
}

func (m *Manager) SetSchedulerEnabled(taskID string, enabled bool) error {
	if !validSchedulerTaskID(taskID) {
		return errors.New("invalid scheduler task id")
	}
	return m.Set("scheduler."+taskID+".enabled", enabled)
}

// SetDNSCredentialValues persists imported DNS credentials without moving the key file path.
func (m *Manager) SetDNSCredentialValues(values map[string]string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for name, value := range values {
		if name == "DNSUPDATE_TSIG_FILE" || !validConfigEnvironmentName(name) {
			return errors.New("invalid DNS credential name")
		}
		if strings.ContainsRune(value, '\x00') {
			return errors.New("invalid DNS credential value")
		}
	}
	path := filepath.Join(m.directory, "secrets.yml")
	for name, value := range values {
		if err := writeSecretConfigValue(path, "ssl.letsencrypt.dns.credentials."+name, value); err != nil {
			return fmt.Errorf("write DNS credential %s: %w", name, err)
		}
	}
	return nil
}

// Set updates one key in the file supplying its effective value.
func (m *Manager) Set(dottedKey string, newValue any) error {
	if !validConfigKeyPath(dottedKey) {
		return errors.New("invalid configuration key")
	}
	if dottedKey == "security.encryption_key_version" {
		return errors.New("recorded configuration state cannot be set directly")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, overridden := m.shadowedKeys[dottedKey]; overridden {
		return fmt.Errorf("configuration key %s is overridden by a per-start value", dottedKey)
	}
	expected, known := rootDefaultsAt(map[string]any(m.defaults), dottedKey)
	recordedSpecVersion := dottedKey == "server.spec_version"
	if !known && !recordedSpecVersion {
		return fmt.Errorf("unknown configuration key %s", dottedKey)
	}
	validValue := compatibleConfigValue(dottedKey, newValue, expected) && validConfigValue(dottedKey, newValue, map[string]any(m.defaults))
	if recordedSpecVersion {
		version, ok := newValue.(string)
		validValue = ok && regexp.MustCompile(`^[0-9]{12}$`).MatchString(version)
	}
	if !validValue || (isEmptyValue(newValue) && !emptyValueIsMeaningful(dottedKey) && !recordedSpecVersion) {
		return fmt.Errorf("invalid configuration value for %s", dottedKey)
	}
	target := m.sources[dottedKey]
	if isSecretConfigKey(dottedKey, newValue) {
		target = filepath.Join(m.directory, "secrets.yml")
	} else if target == "" || target == "default" {
		target = filepath.Join(m.directory, "server.yml")
	}
	if !filepath.IsAbs(target) {
		return fmt.Errorf("configuration source for %s is invalid", dottedKey)
	}
	info, err := os.Lstat(target)
	if err == nil && info.Mode()&os.ModeSymlink != 0 {
		if filepath.Base(filepath.Dir(target)) == "server.d" {
			return fmt.Errorf("configuration source %s is read-only through a symlink", target)
		}
		resolved, resolveErr := filepath.EvalSymlinks(target)
		if resolveErr != nil {
			return fmt.Errorf("resolve configuration source %s: %w", target, resolveErr)
		}
		target = resolved
		info, err = os.Stat(target)
		if err != nil {
			return fmt.Errorf("inspect configuration source %s: %w", target, err)
		}
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err == nil && info.Mode().Perm()&0222 == 0 {
		return fmt.Errorf("configuration source %s is read-only", target)
	}
	data, err := os.ReadFile(target)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("read configuration %s: %w", target, err)
	}
	var document yaml.Node
	if len(data) > 0 {
		if err := yaml.Unmarshal(data, &document); err != nil {
			return fmt.Errorf("parse configuration %s: %w", target, err)
		}
	}
	if len(document.Content) == 0 {
		document.Kind = yaml.DocumentNode
		document.Content = []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}
	}
	root := document.Content[0]
	if root.Kind != yaml.MappingNode {
		return fmt.Errorf("configuration source %s must contain a YAML mapping", target)
	}
	parts := strings.Split(dottedKey, ".")
	parent := root
	for _, part := range parts[:len(parts)-1] {
		parent, err = ensureYAMLMapping(parent, part)
		if err != nil {
			return fmt.Errorf("update %s in %s: %w", dottedKey, target, err)
		}
	}
	existing, err := mappingValue(parent, parts[len(parts)-1])
	if err != nil {
		return err
	}
	serialized, err := yaml.Marshal(newValue)
	if err != nil {
		return fmt.Errorf("encode configuration value for %s: %w", dottedKey, err)
	}
	var replacement yaml.Node
	if err := yaml.Unmarshal(serialized, &replacement); err != nil || len(replacement.Content) == 0 {
		return fmt.Errorf("encode configuration value for %s", dottedKey)
	}
	if existing == nil {
		parent.Content = append(parent.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: parts[len(parts)-1]},
			replacement.Content[0],
		)
	} else {
		replacementNode := replacement.Content[0]
		replacementNode.HeadComment = existing.HeadComment
		replacementNode.LineComment = existing.LineComment
		replacementNode.FootComment = existing.FootComment
		*existing = *replacementNode
	}
	var output bytes.Buffer
	encoder := yaml.NewEncoder(&output)
	encoder.SetIndent(2)
	if err := encoder.Encode(&document); err != nil {
		return err
	}
	if err := encoder.Close(); err != nil {
		return err
	}
	if err := writeConfigAtomic(target, output.Bytes()); err != nil {
		return fmt.Errorf("write configuration %s: %w", target, err)
	}
	m.sources[dottedKey] = target
	return nil
}

func validConfigKeyPath(path string) bool {
	if path == "" {
		return false
	}
	for _, part := range strings.Split(path, ".") {
		if part == "" {
			return false
		}
		for _, character := range part {
			if !isASCIIAlphaNumeric(character) && character != '_' && character != '-' {
				return false
			}
		}
	}
	return true
}

func validSchedulerTaskID(taskID string) bool {
	return regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`).MatchString(taskID)
}

func isASCIIAlphaNumeric(character rune) bool {
	return character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z' || character >= '0' && character <= '9'
}

// Load merges the current files using the required precedence order.
func (m *Manager) Load() (Values, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.serverTokenGenerated = false
	m.generatedSecretKeys = nil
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
	if err := writeInitialConfigFiles(dir, m.initialPortSpec); err != nil {
		return nil, fmt.Errorf("initialize server configuration: %w", err)
	}

	result := cloneMap(defaults)
	sources := make(map[string]string)
	collectConfigSources(map[string]any(defaults), "", "default", sources)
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
	for _, path := range paths {
		if path != secretsPath {
			_ = removeUnknownConfigKeys(path, map[string]any(defaults))
		}
	}
	active := make(map[string]bool, len(paths))
	secretValues, secretLoadErr := loadFile(secretsPath, map[string]any(defaults))
	secretCredentialPaths := make(map[string]bool)
	if secretLoadErr == nil {
		collectCredentialPaths(map[string]any(secretValues), "", secretCredentialPaths)
	}
	for _, path := range paths {
		active[path] = true
		values, sourceLines, err := loadFileWithShadowedKeys(path, map[string]any(defaults), m.shadowedKeys)
		if errors.Is(err, fs.ErrNotExist) {
			delete(m.lastGood, path)
			delete(m.lastGoodLines, path)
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
				sourceLines = cloneConfigLines(m.lastGoodLines[path])
			} else {
				if path == secretsPath {
					m.secretsUnavailable = true
				}
				continue
			}
		} else {
			m.lastGood[path] = cloneMap(map[string]any(values))
			m.lastGoodLines[path] = cloneConfigLines(sourceLines)
		}
		if path == secretsPath {
			values = filterSecretValues(values, "")
		}
		if path != secretsPath && secretLoadErr == nil {
			if moveErr := m.moveCredentialValuesToSecrets(path, secretsPath, values, secretCredentialPaths); moveErr != nil {
				log.Printf("WARN: cannot move credentials from %s to secrets.yml: %v", path, moveErr)
			}
		}
		if _, ok := values["analytics"].(map[string]any); ok {
			candidate := cloneMap(result)
			merge(candidate, values, map[string]any(defaults))
			if !validAnalyticsValues(candidate) {
				key := invalidAnalyticsLayerKey(values, candidate)
				logInvalidLayerValue(path, sourceLines, key)
				delete(values, "analytics")
			}
		}
		if _, ok := values["web"].(map[string]any); ok {
			candidate := cloneMap(result)
			merge(candidate, values, map[string]any(defaults))
			if !validHSTSValues(candidate) {
				key := invalidHSTSLayerKey(values)
				logInvalidLayerValue(path, sourceLines, key)
				if web, ok := values["web"].(map[string]any); ok {
					delete(web, "hsts")
					if len(web) == 0 {
						delete(values, "web")
					}
				}
			}
		}
		collectConfigSources(map[string]any(values), "", path, sources)
		merge(result, values, map[string]any(defaults))
	}
	m.rejectLibSQLURLQuery(result)
	for path := range m.lastGood {
		if !active[path] {
			delete(m.lastGood, path)
			delete(m.lastGoodLines, path)
		}
	}
	if m.secretsUnavailable {
		deleteNested(result, "server.operator_token")
	}
	token := Values(result).String("server.operator_token", "")
	if token == "" && !m.loadedOnce && !m.secretsUnavailable {
		generated, generateErr := generateServerToken()
		if generateErr != nil {
			log.Printf("ERROR: cannot generate server.operator_token")
		} else if writeErr := writeSecretToken(secretsPath, generated); writeErr != nil {
			log.Printf("ERROR: cannot persist generated server.operator_token: %v", writeErr)
		} else {
			setNested(result, "server.operator_token", generated)
			if previous, exists := m.lastGood[secretsPath]; exists {
				setNested(map[string]any(previous), "server.operator_token", generated)
			}
			m.serverTokenGenerated = true
			m.serverTokenValid = true
			m.generatedSecretKeys = append(m.generatedSecretKeys, "server.operator_token")
			token = generated
		}
	} else if validServerToken(token) {
		m.serverTokenValid = true
	} else if token != "" {
		warnConfigurationPath("invalid-server-token:"+dir, "ERROR: invalid server.operator_token; operator authentication is unavailable")
	}
	if !m.secretsUnavailable {
		if !m.loadedOnce {
			for _, key := range []string{"metric.prometheus.token", "metric.grafana.token", "metric.loki.status_token"} {
				if Values(result).String(key, "") != "" {
					continue
				}
				generated, generateErr := generatePrefixedToken("mtr_")
				if generateErr != nil {
					return nil, fmt.Errorf("cannot generate %s", key)
				}
				if writeErr := writeSecretConfigValue(secretsPath, key, generated); writeErr != nil {
					return nil, fmt.Errorf("cannot persist %s in secrets.yml", key)
				}
				setNested(result, key, generated)
				if previous, exists := m.lastGood[secretsPath]; exists {
					setNested(map[string]any(previous), key, generated)
				}
				m.generatedSecretKeys = append(m.generatedSecretKeys, key)
			}
		}
		if key := Values(result).String("security.encryption_key", ""); key == "" && !m.loadedOnce {
			secret := make([]byte, 32)
			if _, generateErr := rand.Read(secret); generateErr != nil {
				log.Printf("ERROR: cannot generate security.encryption_key")
			} else {
				encoded := base64.StdEncoding.EncodeToString(secret)
				if writeErr := writeSecretEncryptionKey(secretsPath, encoded); writeErr != nil {
					log.Printf("ERROR: cannot persist security.encryption_key")
				} else {
					setNested(result, "security.encryption_key", encoded)
					setNested(result, "security.encryption_key_version", 1)
					m.generatedSecretKeys = append(m.generatedSecretKeys, "security.encryption_key")
					if previous, exists := m.lastGood[secretsPath]; exists {
						setNested(map[string]any(previous), "security.encryption_key", encoded)
						setNested(map[string]any(previous), "security.encryption_key_version", 1)
					}
				}
			}
		}
		if !m.loadedOnce {
			if err := m.generateContactWebhookSecrets(result, secretsPath); err != nil {
				return nil, err
			}
		}
	}
	if err := m.protectDNSCredentials(result, secretsPath); err != nil {
		return nil, fmt.Errorf("protect Let's Encrypt DNS credentials: %w", err)
	}
	if err := m.protectBackupPassword(result, secretsPath); err != nil {
		return nil, fmt.Errorf("protect backup encryption password: %w", err)
	}
	if Values(result).String("backup.encryption.password", "") != "" {
		sources["backup.encryption.password"] = "secrets.yml"
	}
	m.loadedOnce = true
	if _, exists := sources["security.encryption_key"]; !exists && Values(result).String("security.encryption_key", "") != "" {
		sources["security.encryption_key"] = "secrets.yml"
		sources["security.encryption_key_version"] = "secrets.yml"
	}
	for _, key := range m.generatedSecretKeys {
		sources[key] = "secrets.yml"
	}
	result = expandEnvironmentReferences(result).(map[string]any)
	m.sources = sources
	return result, nil
}

func (m *Manager) rejectLibSQLURLQuery(values map[string]any) {
	urlValue := Values(values).String("db.url", "")
	if urlValue == "" {
		return
	}
	parsed, err := url.Parse(urlValue)
	if err != nil {
		return
	}
	switch strings.ToLower(parsed.Scheme) {
	case "libsql", "https", "http":
	default:
		return
	}
	if parsed.RawQuery == "" && !parsed.ForceQuery {
		return
	}
	warnConfigurationPath("libsql-url-query:"+m.directory,
		"ERROR: db.url contains a libSQL query; reconfigure db.url without a query and set db.token in secrets.yml")
	setNested(values, "db.driver", "unsupported")
}

func (m *Manager) protectBackupPassword(values map[string]any, secretsPath string) error {
	password := Values(values).String("backup.encryption.password", "")
	if password == "" {
		return nil
	}
	key, err := base64.StdEncoding.DecodeString(Values(values).String("security.encryption_key", ""))
	if err != nil || len(key) != 32 {
		return errors.New("security.encryption_key must decode to 32 bytes")
	}
	plaintext := password
	var ciphertext string
	if strings.HasPrefix(password, "enc:v1:") {
		plaintext, err = decryptConfigCredential(key, password)
		if err != nil {
			return errors.New("backup encryption password cannot be decrypted")
		}
	} else {
		ciphertext, err = encryptConfigCredential(key, password)
		if err != nil {
			return errors.New("backup encryption password cannot be encrypted")
		}
		if err := writeSecretConfigValue(secretsPath, "backup.encryption.password", ciphertext); err != nil {
			return err
		}
		if previous, exists := m.lastGood[secretsPath]; exists {
			setNested(map[string]any(previous), "backup.encryption.password", ciphertext)
		}
	}
	setNested(values, "backup.encryption.password", plaintext)
	return nil
}

// Sources returns the layer that supplied each effective configuration key.
func (m *Manager) Sources() map[string]string {
	m.mu.Lock()
	defer m.mu.Unlock()
	result := make(map[string]string, len(m.sources))
	for key, source := range m.sources {
		result[key] = source
	}
	return result
}

// ReportEntry describes one merged configuration value without revealing credentials.
type ReportEntry struct {
	Key    string
	Value  string
	Source string
}

// Report returns flattened effective settings with their source layer.
func (m *Manager) Report(values Values) []ReportEntry {
	sources := m.Sources()
	entries := make([]ReportEntry, 0)
	var visit func(map[string]any, string)
	visit = func(current map[string]any, prefix string) {
		keys := make([]string, 0, len(current))
		for key := range current {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			path := key
			if prefix != "" {
				path = prefix + "." + key
			}
			value := current[key]
			if nested, ok := value.(map[string]any); ok && len(nested) > 0 {
				visit(nested, path)
				continue
			}
			formatted := fmt.Sprint(value)
			if isSensitiveConfigValue(path, value) {
				formatted = "********"
			} else if text, ok := value.(string); ok {
				formatted = strconv.Quote(text)
			}
			source := sources[path]
			if source == "" {
				source = "default"
			} else if source != "default" {
				source = filepath.Base(source)
			}
			entries = append(entries, ReportEntry{Key: path, Value: formatted, Source: source})
		}
	}
	visit(map[string]any(values), "")
	return entries
}

func collectConfigSources(values map[string]any, prefix, source string, sources map[string]string) {
	for key, value := range values {
		path := key
		if prefix != "" {
			path = prefix + "." + key
		}
		if nested, ok := value.(map[string]any); ok && len(nested) > 0 {
			collectConfigSources(nested, path, source, sources)
			continue
		}
		if _, invalid := value.(invalidValue); invalid {
			continue
		}
		sources[path] = source
	}
}

func validAnalyticsValues(values map[string]any) bool {
	analytics, ok := values["analytics"].(map[string]any)
	if !ok {
		return true
	}
	kind, _ := analytics["provider"].(string)
	id, _ := analytics["id"].(string)
	trackerURL, _ := analytics["url"].(string)
	if kind == "" || kind == "none" {
		return true
	}
	if trackerURL != "" {
		parsed, err := url.Parse(trackerURL)
		if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
			return false
		}
	}
	switch kind {
	case "google":
		return regexp.MustCompile(`^(UA-[0-9]+-[0-9]+|G-[A-Z0-9]+)$`).MatchString(id)
	case "matomo", "piwik":
		value, err := strconv.Atoi(id)
		return err == nil && value > 0 && trackerURL != ""
	case "owa":
		return id != "" && trackerURL != ""
	case "fathom", "cloudflare":
		return id != ""
	case "plausible":
		return regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$`).MatchString(id)
	case "umami":
		return regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$`).MatchString(id) && trackerURL != ""
	case "simple":
		return true
	default:
		return false
	}
}

func invalidAnalyticsLayerKey(layer, candidate map[string]any) string {
	path := invalidAnalyticsValueKey(candidate)
	if path != "" && hasNestedConfigPath(layer, path) {
		return path
	}
	for _, key := range []string{"analytics.provider", "analytics.id", "analytics.url"} {
		if hasNestedConfigPath(layer, key) {
			return key
		}
	}
	return "analytics.provider"
}

func invalidAnalyticsValueKey(values map[string]any) string {
	analytics, ok := values["analytics"].(map[string]any)
	if !ok {
		return ""
	}
	kind, _ := analytics["provider"].(string)
	id, _ := analytics["id"].(string)
	trackerURL, _ := analytics["url"].(string)
	if kind == "" || kind == "none" {
		return ""
	}
	if trackerURL != "" {
		parsed, err := url.Parse(trackerURL)
		if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
			return "analytics.url"
		}
	}
	switch kind {
	case "google":
		if !regexp.MustCompile(`^(UA-[0-9]+-[0-9]+|G-[A-Z0-9]+)$`).MatchString(id) {
			return "analytics.id"
		}
	case "matomo", "piwik":
		value, err := strconv.Atoi(id)
		if err != nil || value <= 0 {
			return "analytics.id"
		}
		if trackerURL == "" {
			return "analytics.url"
		}
	case "owa":
		if id == "" {
			return "analytics.id"
		}
		if trackerURL == "" {
			return "analytics.url"
		}
	case "fathom", "cloudflare":
		if id == "" {
			return "analytics.id"
		}
	case "plausible":
		if !regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$`).MatchString(id) {
			return "analytics.id"
		}
	case "umami":
		if !regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$`).MatchString(id) {
			return "analytics.id"
		}
		if trackerURL == "" {
			return "analytics.url"
		}
	case "simple":
		return ""
	default:
		return "analytics.provider"
	}
	return ""
}

func invalidHSTSLayerKey(layer map[string]any) string {
	for _, key := range []string{"web.hsts.preload", "web.hsts.max_age", "web.hsts.include_subdomains"} {
		if hasNestedConfigPath(layer, key) {
			return key
		}
	}
	return "web.hsts.preload"
}

func hasNestedConfigPath(values map[string]any, path string) bool {
	var current any = values
	for _, part := range strings.Split(path, ".") {
		mapping, ok := current.(map[string]any)
		if !ok {
			return false
		}
		current, ok = mapping[part]
		if !ok {
			return false
		}
	}
	return true
}

func logInvalidLayerValue(file string, sourceLines map[string]int, key string) {
	line := sourceLines[key]
	if line <= 0 {
		log.Printf("ERROR: cannot report invalid configuration value %s from %s because its source line was not preserved", key, file)
		return
	}
	log.Printf("WARN: %s:%d: invalid configuration value %s; falling through to the next lower layer", file, line, key)
}

func (m *Manager) ServerTokenGenerated() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.serverTokenGenerated
}

func (m *Manager) GeneratedSecretKeys() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.generatedSecretKeys...)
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
	return generatePrefixedToken("adm_")
}

func generatePrefixedToken(prefix string) (string, error) {
	const alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	token := strings.Builder{}
	token.Grow(len(prefix) + 32)
	token.WriteString(prefix)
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

func writeSecretEncryptionKey(path, key string) error {
	resolved, err := resolvePathForCreate(path)
	if err != nil {
		return err
	}
	if err := ensureConfigFileWritable(resolved); err != nil {
		return err
	}
	data, err := os.ReadFile(resolved)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	document := yaml.Node{Kind: yaml.DocumentNode}
	if len(data) > 0 {
		if err := yaml.Unmarshal(data, &document); err != nil {
			return err
		}
	}
	if len(document.Content) == 0 {
		document.Content = append(document.Content, &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"})
	}
	root := document.Content[0]
	if root.Kind != yaml.MappingNode {
		return errors.New("secrets configuration root must be a YAML mapping")
	}
	security, err := ensureYAMLMapping(root, "security")
	if err != nil {
		return err
	}
	for _, item := range []struct{ name, value, tag string }{
		{name: "encryption_key", value: key, tag: "!!str"},
		{name: "encryption_key_version", value: "1", tag: "!!int"},
	} {
		node, err := mappingValue(security, item.name)
		if err != nil {
			return err
		}
		if node == nil {
			security.Content = append(security.Content,
				&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: item.name},
				&yaml.Node{Kind: yaml.ScalarNode, Tag: item.tag, Value: item.value},
			)
		} else {
			node.Kind = yaml.ScalarNode
			node.Tag = item.tag
			node.Value = item.value
			node.Content = nil
		}
	}
	serialized, err := yaml.Marshal(&document)
	if err != nil {
		return err
	}
	return writeConfigAtomic(resolved, serialized)
}

func ensureYAMLMapping(parent *yaml.Node, key string) (*yaml.Node, error) {
	node, err := mappingValue(parent, key)
	if err != nil {
		return nil, err
	}
	if node == nil {
		node = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		parent.Content = append(parent.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, node,
		)
	} else if node.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("secrets %s setting must be a YAML mapping", key)
	}
	return node, nil
}

func writeSecretToken(path, token string) error {
	resolved, err := resolvePathForCreate(path)
	if err != nil {
		return err
	}
	if err := ensureConfigFileWritable(resolved); err != nil {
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
		tokenNode, err = mappingValue(serverMap, "operator_token")
		if err != nil {
			return err
		}
	}
	lines := strings.SplitAfter(string(data), "\n")
	if tokenNode != nil {
		lineIndex := tokenNode.Line - 1
		if lineIndex < 0 || lineIndex >= len(lines) {
			return errors.New("server.operator_token has invalid YAML location")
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
		lines[lineIndex] = indent + "operator_token: " + strconv.Quote(token) + comment + "\n"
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
		insertion := "operator_token: " + strconv.Quote(token)
		if len(serverMap.Content) > 0 {
			insertion = ", " + insertion
		}
		lines[lineIndex] = line[:closing] + insertion + line[closing:] + "\n"
	} else if serverMap != nil {
		lineIndex := serverMap.Line
		for lineIndex < len(lines) && strings.HasPrefix(lines[lineIndex], "  ") {
			lineIndex++
		}
		lines = append(lines[:lineIndex], append([]string{"  operator_token: " + strconv.Quote(token) + "\n"}, lines[lineIndex:]...)...)
	} else {
		if len(root.Content) == 0 {
			root.Content = []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}
		}
		tokenValue := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: token}
		if err := setYAMLPath(root.Content[0], []string{"server", "operator_token"}, tokenValue); err != nil {
			return err
		}
		serialized, err := yaml.Marshal(&root)
		if err != nil {
			return err
		}
		return writeConfigAtomic(resolved, serialized)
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
	if runtime.GOOS != "windows" {
		if err := file.Chmod(0600); err != nil {
			_ = file.Close()
			return err
		}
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
			if path == "ssl.letsencrypt.dns.credentials" {
				credentials := make(map[string]any)
				for name, credential := range nested {
					if name != "DNSUPDATE_TSIG_FILE" {
						credentials[name] = credential
					}
				}
				if len(credentials) > 0 {
					filtered[key] = credentials
				}
				continue
			}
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

func collectCredentialPaths(values map[string]any, prefix string, paths map[string]bool) {
	for key, value := range values {
		path := key
		if prefix != "" {
			path = prefix + "." + key
		}
		if nested, ok := value.(map[string]any); ok {
			if path == "ssl.letsencrypt.dns.credentials" {
				for name := range nested {
					if name != "DNSUPDATE_TSIG_FILE" {
						paths[path+"."+name] = true
					}
				}
				continue
			}
			collectCredentialPaths(nested, path, paths)
			continue
		}
		if path != "server.operator_token" && isSecretConfigKey(path, value) {
			paths[path] = true
		}
	}
}

func (m *Manager) moveCredentialValuesToSecrets(sourcePath, secretsPath string, values map[string]any, knownSecrets map[string]bool) error {
	credentials := make(map[string]any)
	collectCredentialValues(values, "", credentials)
	if len(credentials) == 0 {
		return nil
	}
	info, err := os.Lstat(sourcePath)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		if filepath.Base(filepath.Dir(sourcePath)) == "server.d" {
			warnUnwritableCredentialSource(sourcePath, credentials, "source is a symlink")
			return nil
		}
		sourcePath, err = filepath.EvalSymlinks(sourcePath)
		if err != nil {
			return err
		}
		info, err = os.Stat(sourcePath)
		if err != nil {
			return err
		}
	}
	if !info.Mode().IsRegular() {
		warnUnwritableCredentialSource(sourcePath, credentials, "source is not a regular file")
		return nil
	}
	if info.Mode().Perm()&0200 == 0 {
		warnUnwritableCredentialSource(sourcePath, credentials, "source is read-only")
		return nil
	}
	probe, err := os.CreateTemp(filepath.Dir(sourcePath), ".config-write-check-*")
	if err != nil {
		warnUnwritableCredentialSource(sourcePath, credentials, "source directory cannot be rewritten")
		return nil
	}
	probePath := probe.Name()
	closeErr := probe.Close()
	removeErr := os.Remove(probePath)
	if closeErr != nil || removeErr != nil {
		return errors.Join(closeErr, removeErr)
	}
	var movedPaths []string
	for path, value := range credentials {
		if !knownSecrets[path] {
			if err := writeSecretConfigValue(secretsPath, path, value); err != nil {
				return err
			}
		}
		movedPaths = append(movedPaths, path)
	}
	original, err := os.ReadFile(sourcePath)
	if err != nil {
		return err
	}
	if err := writeConfigAtomic(sourcePath+".bak", original); err != nil {
		return fmt.Errorf("backup configuration file: %w", err)
	}
	for _, path := range movedPaths {
		if err := removeYAMLKey(sourcePath, path); err != nil {
			_ = writeConfigAtomic(sourcePath, original)
			_ = writeConfigAtomic(sourcePath+".bak", original)
			return err
		}
	}
	return writeConfigAtomic(sourcePath+".bak", original)
}

func warnUnwritableCredentialSource(sourcePath string, credentials map[string]any, reason string) {
	for path := range credentials {
		warnConfigurationPath("credential-source:"+sourcePath+":"+path,
			"WARN: keeping credential %s in %s because the source cannot be rewritten (%s)", path, sourcePath, reason)
	}
}

func (m *Manager) protectDNSCredentials(values map[string]any, secretsPath string) error {
	rawCredentials, exists := Values(values).value("ssl.letsencrypt.dns.credentials")
	credentials, ok := rawCredentials.(map[string]any)
	if !exists || !ok || len(credentials) == 0 {
		return nil
	}
	keyText := Values(values).String("security.encryption_key", "")
	key, err := base64.StdEncoding.DecodeString(keyText)
	if err != nil || len(key) != 32 {
		return errors.New("security.encryption_key must decode to 32 bytes")
	}
	plaintext := make(map[string]any, len(credentials))
	encrypted := make(map[string]any, len(credentials))
	for name, raw := range credentials {
		text, valid := raw.(string)
		if !valid {
			return fmt.Errorf("credential %s must be a string", name)
		}
		if name == "DNSUPDATE_TSIG_FILE" {
			plaintext[name] = text
			continue
		}
		ciphertext := text
		if strings.HasPrefix(text, "enc:v1:") {
			text, err = decryptConfigCredential(key, text)
			if err != nil {
				return fmt.Errorf("credential %s cannot be decrypted", name)
			}
		} else {
			ciphertext, err = encryptConfigCredential(key, text)
			if err != nil {
				return fmt.Errorf("credential %s cannot be encrypted", name)
			}
		}
		plaintext[name] = text
		encrypted[name] = ciphertext
	}
	if len(encrypted) > 0 {
		if err := writeSecretConfigValue(secretsPath, "ssl.letsencrypt.dns.credentials", encrypted); err != nil {
			return err
		}
		if previous, exists := m.lastGood[secretsPath]; exists {
			setNested(map[string]any(previous), "ssl.letsencrypt.dns.credentials", encrypted)
		}
	}
	setNested(values, "ssl.letsencrypt.dns.credentials", plaintext)
	return nil
}

func encryptConfigCredential(key []byte, value string) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := aead.Seal(nonce, nonce, []byte(value), nil)
	return "enc:v1:" + base64.StdEncoding.EncodeToString(sealed), nil
}

func decryptConfigCredential(key []byte, value string) (string, error) {
	if !strings.HasPrefix(value, "enc:v1:") {
		return "", errors.New("unsupported credential encoding")
	}
	sealed, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(value, "enc:v1:"))
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil || len(sealed) < aead.NonceSize()+aead.Overhead() {
		return "", errors.New("invalid credential ciphertext")
	}
	valueBytes, err := aead.Open(nil, sealed[:aead.NonceSize()], sealed[aead.NonceSize():], nil)
	if err != nil {
		return "", err
	}
	return string(valueBytes), nil
}

func collectCredentialValues(values map[string]any, prefix string, credentials map[string]any) {
	for key, value := range values {
		path := key
		if prefix != "" {
			path = prefix + "." + key
		}
		if nested, ok := value.(map[string]any); ok {
			if path == "ssl.letsencrypt.dns.credentials" {
				for name, credential := range nested {
					if name != "DNSUPDATE_TSIG_FILE" {
						credentials[path+"."+name] = credential
					}
				}
				continue
			}
			collectCredentialValues(nested, path, credentials)
			continue
		}
		if path != "server.operator_token" && isSecretConfigKey(path, value) {
			credentials[path] = value
		}
	}
}

func ensureYAMLMappingAt(root *yaml.Node, path []string) (*yaml.Node, error) {
	current := root
	for _, part := range path {
		if current.Kind != yaml.MappingNode {
			return nil, errors.New("configuration path contains a non-mapping value")
		}
		child, err := mappingValue(current, part)
		if err != nil {
			return nil, err
		}
		if child == nil {
			child = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
			current.Content = append(current.Content,
				&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: part}, child,
			)
		} else if child.Kind != yaml.MappingNode {
			return nil, fmt.Errorf("configuration path %s is not a mapping", part)
		}
		current = child
	}
	return current, nil
}

func setYAMLPath(root *yaml.Node, path []string, value *yaml.Node) error {
	if len(path) == 0 {
		return errors.New("configuration path is empty")
	}
	parent, err := ensureYAMLMappingAt(root, path[:len(path)-1])
	if err != nil {
		return err
	}
	child, err := mappingValue(parent, path[len(path)-1])
	if err != nil {
		return err
	}
	if child == nil {
		parent.Content = append(parent.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: path[len(path)-1]}, value,
		)
		return nil
	}
	*child = *value
	return nil
}

func writeSecretConfigValue(path, dottedKey string, value any) error {
	resolved, err := resolvePathForCreate(path)
	if err != nil {
		return err
	}
	if err := ensureConfigFileWritable(resolved); err != nil {
		return err
	}
	data, err := os.ReadFile(resolved)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	var document yaml.Node
	if len(data) > 0 {
		if err := yaml.Unmarshal(data, &document); err != nil {
			return err
		}
	}
	if len(document.Content) == 0 {
		document = yaml.Node{
			Kind:    yaml.DocumentNode,
			Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}},
		}
	}
	root := document.Content[0]
	if root.Kind != yaml.MappingNode {
		return errors.New("secrets configuration root must be a YAML mapping")
	}
	parts := strings.Split(dottedKey, ".")
	parent, err := ensureYAMLMappingAt(root, parts[:len(parts)-1])
	if err != nil {
		return err
	}
	serialized, err := yaml.Marshal(value)
	if err != nil {
		return err
	}
	var replacement yaml.Node
	if err := yaml.Unmarshal(serialized, &replacement); err != nil || len(replacement.Content) == 0 {
		return errors.New("cannot encode credential configuration value")
	}
	node, err := mappingValue(parent, parts[len(parts)-1])
	if err != nil {
		return err
	}
	if node == nil {
		parent.Content = append(parent.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: parts[len(parts)-1]}, replacement.Content[0],
		)
	} else {
		*node = *replacement.Content[0]
	}
	var output bytes.Buffer
	encoder := yaml.NewEncoder(&output)
	encoder.SetIndent(2)
	if err := encoder.Encode(&document); err != nil {
		return err
	}
	if err := encoder.Close(); err != nil {
		return err
	}
	return writeConfigAtomic(resolved, output.Bytes())
}

func ensureConfigFileWritable(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return fmt.Errorf("configuration source %s is not a regular file", path)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0222 == 0 {
		return fmt.Errorf("configuration source %s is read-only", path)
	}
	return nil
}

func isSecretConfigKey(path string, value any) bool {
	if strings.HasPrefix(path, "ssl.letsencrypt.dns.credentials.") {
		return strings.TrimPrefix(path, "ssl.letsencrypt.dns.credentials.") != "DNSUPDATE_TSIG_FILE"
	}
	switch path {
	case "server.operator_token", "security.encryption_key", "db.password", "db.token",
		"security.encryption_key_version",
		"db.cache.password", "notify.email.smtp.password", "page.contact.captcha.secret_key",
		"ssl.letsencrypt.dns.credentials", "backup.encryption.password",
		"metric.prometheus.token", "metric.grafana.token", "metric.loki.password",
		"metric.loki.push_token", "metric.loki.status_token", "builds.egress_proxy_token":
		return true
	case "db.url", "db.cache.url":
		text, ok := value.(string)
		return ok && connectionHasCredential(text)
	}
	_, _, secret, webhookField := contactWebhookField(path)
	if webhookField && secret {
		return true
	}
	if webhookField {
		text, ok := value.(string)
		if !ok {
			return false
		}
		parsed, err := url.ParseRequestURI(text)
		return err == nil && (parsed.Scheme == "http" || parsed.Scheme == "https") && parsed.Host != ""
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

func contactWebhookField(path string) (string, string, bool, bool) {
	parts := strings.Split(path, ".")
	if len(parts) != 3 || parts[0] != "contact" {
		return "", "", false, false
	}
	role := parts[1]
	switch role {
	case "admin", "security", "abuse", "general":
	default:
		return "", "", false, false
	}
	field := parts[2]
	secret := strings.HasSuffix(field, "_secret")
	if secret {
		field = strings.TrimSuffix(field, "_secret")
	}
	transport := strings.TrimPrefix(field, "webhooks_")
	if transport == field {
		return "", "", false, false
	}
	switch transport {
	case "telegram", "discord", "slack", "generic":
		return role, transport, secret, true
	default:
		return "", "", false, false
	}
}

func (m *Manager) generateContactWebhookSecrets(values map[string]any, secretsPath string) error {
	for _, role := range []string{"admin", "security", "abuse", "general"} {
		for _, transport := range []string{"telegram", "discord", "slack", "generic"} {
			urlKey := "contact." + role + ".webhooks_" + transport
			if !isSecretConfigKey(urlKey, Values(values).String(urlKey, "")) {
				continue
			}
			secretKey := urlKey + "_secret"
			if Values(values).String(secretKey, "") != "" {
				continue
			}
			secret := make([]byte, 32)
			if _, err := rand.Read(secret); err != nil {
				return fmt.Errorf("cannot generate %s", secretKey)
			}
			generated := base64.RawURLEncoding.EncodeToString(secret)
			if err := writeSecretConfigValue(secretsPath, secretKey, generated); err != nil {
				return fmt.Errorf("cannot persist %s in secrets.yml", secretKey)
			}
			setNested(values, secretKey, generated)
			if previous, exists := m.lastGood[secretsPath]; exists {
				setNested(map[string]any(previous), secretKey, generated)
			}
			m.generatedSecretKeys = append(m.generatedSecretKeys, secretKey)
		}
	}
	return nil
}

func isSensitiveConfigValue(path string, value any) bool {
	if isSecretConfigKey(path, value) {
		return true
	}
	parts := strings.Split(path, ".")
	if len(parts) != 3 || parts[0] != "contact" {
		return false
	}
	switch parts[1] {
	case "admin", "security", "abuse", "general":
	default:
		return false
	}
	return strings.HasPrefix(parts[2], "webhooks_")
}

func resolveDropinDirectory(configDirectory string) (string, error) {
	dropins := filepath.Join(configDirectory, "server.d")
	if _, err := isConfigDirectory(dropins); err != nil {
		return "", err
	}
	return dropins, nil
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

func writeInitialConfigFiles(directory string, initialPort string) error {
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
	if _, _, err := ListenerPorts(initialPort); err != nil {
		initialPort = strconv.Itoa(defaultHTTPPort())
	}
	httpPort, httpsPort, _ := ListenerPorts(initialPort)
	var portValue any = httpPort
	if httpsPort > 0 {
		portValue = initialPort
	}
	serverValues := map[string]any{"server": map[string]any{"address": "[::]", "port": portValue}}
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
	setIfNonempty(serverValues, "branding.title", os.Getenv("APPLICATION_NAME"))
	setIfNonempty(serverValues, "branding.tagline", os.Getenv("APPLICATION_TAGLINE"))
	seedDatabaseEnvironment(serverValues, secretValues)
	seedCacheEnvironment(serverValues, secretValues)
	if value := os.Getenv("I2P_ENABLED"); value != "" {
		defaultValue := pid.IsApplicationContainer()
		if enabled, err := ParseBool(value, defaultValue); err == nil {
			setNested(serverValues, "i2p.enabled", enabled)
		} else {
			ParseBoolOrDefault("I2P_ENABLED", value, defaultValue)
		}
	}
	for _, variable := range []struct{ env, path string }{
		{"SMTP_HOST", "notify.email.smtp.host"},
		{"SMTP_USERNAME", "notify.email.smtp.user"},
		{"SMTP_TLS", "notify.email.smtp.tls.mode"},
		{"SMTP_FROM_NAME", "notify.email.from.name"},
		{"SMTP_FROM_EMAIL", "notify.email.from.address"},
	} {
		setIfNonempty(serverValues, variable.path, os.Getenv(variable.env))
	}
	if value := os.Getenv("SMTP_PORT"); value != "" {
		if port, err := strconv.Atoi(value); err == nil && port > 0 && port <= 65535 {
			setNested(serverValues, "notify.email.smtp.port", port)
		} else {
			log.Printf("WARN: invalid init-only environment value SMTP_PORT ignored")
		}
	}
	if password := os.Getenv("SMTP_PASSWORD"); password != "" {
		setNested(secretValues, "notify.email.smtp.password", password)
	}
}

func seedDatabaseEnvironment(serverValues, secretValues map[string]any) {
	databaseURL := os.Getenv("DATABASE_URL")
	databaseVariables := []string{"DB_TYPE", "DB_HOST", "DB_TOKEN", "DB_PORT", "DB_NAME", "DB_USER", "DB_PASSWORD"}
	setVariables := nonemptyEnvironmentVariables(databaseVariables...)
	if databaseURL != "" {
		if len(setVariables) > 0 {
			warnInitVariables("DATABASE_URL overrides database variables", setVariables)
		}
		seedURL(serverValues, secretValues, "db.url", databaseURL)
		if parsed, err := url.Parse(databaseURL); err == nil {
			switch strings.ToLower(parsed.Scheme) {
			case "libsql", "https", "http":
				setNested(serverValues, "db.driver", "libsql")
			case "", "file":
				setNested(serverValues, "db.driver", "sqlite")
			default:
				log.Printf("ERROR: unsupported DATABASE_URL scheme; retaining rejected database configuration")
				setNested(serverValues, "db.driver", "unsupported")
			}
		} else {
			log.Printf("ERROR: invalid DATABASE_URL; retaining rejected database configuration")
			setNested(serverValues, "db.driver", "unsupported")
		}
		return
	}

	driver := strings.ToLower(strings.TrimSpace(os.Getenv("DB_TYPE")))
	driver = normalizeDatabaseDriver(driver)
	host := strings.TrimSpace(os.Getenv("DB_HOST"))
	if driver == "" && host != "" {
		if isSQLiteHost(host) {
			driver = "sqlite"
		} else {
			log.Printf("ERROR: DB_TYPE is required for DB_HOST; use a supported database type")
			setNested(serverValues, "db.driver", "unsupported")
			return
		}
	}
	if driver == "" {
		driver = "sqlite"
	}
	if driver != "" && driver != "sqlite" && driver != "libsql" {
		log.Printf("ERROR: unsupported DB_TYPE; use sqlite or libsql")
		setNested(serverValues, "db.driver", "unsupported")
		return
	}
	if driver != "" {
		setNested(serverValues, "db.driver", driver)
	}
	if host != "" {
		switch driver {
		case "sqlite":
			if !isSQLiteHost(host) {
				log.Printf("WARN: DB_HOST must be a file URL or absolute path for sqlite")
			} else {
				setNested(serverValues, "db.url", sqliteURL(host))
			}
		case "libsql":
			setNested(serverValues, "db.url", libSQLURL(host))
		}
	}
	ignored := nonemptyEnvironmentVariables("DB_PORT", "DB_NAME", "DB_USER", "DB_PASSWORD")
	if len(ignored) > 0 {
		warnInitVariables("unsupported database environment variables ignored", ignored)
	}
	if token := os.Getenv("DB_TOKEN"); token != "" {
		if driver == "libsql" {
			setNested(secretValues, "db.token", token)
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
		seedURL(serverValues, secretValues, "db.cache.url", cacheURL)
		if parsed, err := url.Parse(cacheURL); err == nil {
			scheme := strings.ToLower(parsed.Scheme)
			switch scheme {
			case "redis", "rediss":
				setNested(serverValues, "db.cache.type", "redis")
			case "valkey", "valkeys":
				setNested(serverValues, "db.cache.type", "valkey")
			case "unix":
				setNested(serverValues, "db.cache.type", "valkey")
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
		setNested(serverValues, "db.cache.type", typ)
	default:
		log.Printf("WARN: invalid CACHE_TYPE ignored")
		return
	}
	setIfNonempty(serverValues, "db.cache.host", host)
	socketHost := strings.HasPrefix(host, "unix://")
	if value := os.Getenv("CACHE_PORT"); value != "" && !socketHost {
		if port, err := strconv.Atoi(value); err == nil && port > 0 && port <= 65535 {
			setNested(serverValues, "db.cache.port", port)
		} else {
			log.Printf("WARN: invalid CACHE_PORT ignored")
		}
	}
	if value := os.Getenv("CACHE_DB"); value != "" {
		if database, err := strconv.Atoi(value); err == nil && database >= 0 {
			setNested(serverValues, "db.cache.db", database)
		} else {
			log.Printf("WARN: invalid CACHE_DB ignored")
		}
	}
	setIfNonempty(serverValues, "db.cache.user", os.Getenv("CACHE_USER"))
	if password := os.Getenv("CACHE_PASSWORD"); password != "" {
		setNested(secretValues, "db.cache.password", password)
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
	if runtime.GOOS != "windows" {
		if err := file.Chmod(0600); err != nil {
			_ = file.Close()
			return err
		}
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
	values, _, err := loadFileWithLines(path, defaults)
	return values, err
}

func loadFileWithLines(path string, defaults map[string]any) (Values, map[string]int, error) {
	return loadFileWithShadowedKeys(path, defaults, nil)
}

func loadFileWithShadowedKeys(path string, defaults map[string]any, shadowed map[string]struct{}) (Values, map[string]int, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, nil, err
	}
	readPath := path
	readOnlySymlink := info.Mode()&os.ModeSymlink != 0 && (filepath.Base(filepath.Dir(path)) == "server.d")
	if info.Mode()&os.ModeSymlink != 0 {
		resolved, resolveErr := filepath.EvalSymlinks(path)
		if resolveErr != nil {
			return nil, nil, resolveErr
		}
		logConfigurationSymlink(path, resolved)
		readPath = resolved
		info, err = os.Stat(resolved)
		if err != nil {
			return nil, nil, err
		}
	}
	if !info.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("not a regular file")
	}
	if runtime.GOOS != "windows" && !readOnlySymlink {
		if err := os.Chmod(path, 0600); err != nil {
			if info.Mode().Perm() != 0600 {
				return nil, nil, fmt.Errorf("%w %04o and cannot fix: %v", errUnsafeConfigPermissions, info.Mode().Perm(), err)
			}
			log.Printf("WARN: cannot set private configuration file mode on %s: %v", path, err)
		}
	}
	data, err := os.ReadFile(readPath)
	if err != nil {
		return nil, nil, err
	}
	var root yaml.Node
	if err := yaml.Unmarshal(data, &root); err != nil {
		return nil, nil, err
	}
	if len(root.Content) == 0 || root.Content[0].Kind != yaml.MappingNode {
		return nil, nil, errors.New("configuration root must be a YAML mapping")
	}
	sourceLines := make(map[string]int)
	collectConfigNodeLines(root.Content[0], "", sourceLines)
	value, err := decodeNode(root.Content[0], path, "", defaults, defaults, shadowed)
	if err != nil {
		return nil, nil, err
	}
	values, ok := value.(map[string]any)
	if !ok {
		return nil, nil, errors.New("configuration root must be a YAML mapping")
	}
	return values, sourceLines, nil
}

func collectConfigNodeLines(node *yaml.Node, prefix string, lines map[string]int) {
	if node == nil || node.Kind != yaml.MappingNode {
		return
	}
	for index := 0; index+1 < len(node.Content); index += 2 {
		key, value := node.Content[index], node.Content[index+1]
		if key.Kind != yaml.ScalarNode || key.Tag != "!!str" {
			continue
		}
		path := key.Value
		if prefix != "" {
			path = prefix + "." + path
		}
		lines[path] = key.Line
		collectConfigNodeLines(value, path, lines)
	}
}

func cloneConfigLines(lines map[string]int) map[string]int {
	copy := make(map[string]int, len(lines))
	for key, line := range lines {
		copy[key] = line
	}
	return copy
}

func decodeNode(node *yaml.Node, file, prefix string, expected any, rootDefaults map[string]any, shadowed map[string]struct{}) (any, error) {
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
				if _, overridden := shadowed[fullKey]; overridden {
					result[key] = invalidValue{}
					continue
				}
				log.Printf("WARN: %s:%d: duplicate configuration key %s ignored", file, keyNode.Line, fullKey)
				result[key] = invalidValue{}
				continue
			}
			seen[key] = true
			if !knownConfigPath(fullKey, file, rootDefaults) {
				continue
			}
			if _, overridden := shadowed[fullKey]; overridden {
				result[key] = invalidValue{}
				continue
			}
			if valueNode.Tag == "!!null" {
				result[key] = invalidValue{}
				continue
			}
			value, err := decodeNode(valueNode, file, fullKey, expectedMap[key], rootDefaults, shadowed)
			if err != nil {
				return nil, err
			}
			if fullKey == "server.spec_version" && valueNode.Kind == yaml.ScalarNode && valueNode.Tag == "!!int" {
				value = valueNode.Value
			}
			defaultValue, known := rootDefaultsAt(rootDefaults, fullKey)
			if isEmptyValue(value) && !emptyValueIsMeaningful(fullKey) {
				result[key] = invalidValue{}
				continue
			}
			compatible := compatibleConfigValue(fullKey, value, defaultValue)
			if fullKey == "server.port" {
				_, _, portErr := ListenerPorts(value)
				compatible = portErr == nil
			}
			if known && (!compatible || !validConfigValue(fullKey, value, rootDefaults)) {
				log.Printf("WARN: %s:%d: invalid configuration value %s; falling through to the next lower layer", file, valueNode.Line, fullKey)
				value = invalidValue{}
			}
			result[key] = value
		}
		return result, nil
	case yaml.SequenceNode:
		result := make([]any, 0, len(node.Content))
		for _, child := range node.Content {
			value, err := decodeNode(child, file, prefix, nil, rootDefaults, shadowed)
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
		if defaultBoolean, ok := expected.(bool); ok {
			if text, isString := value.(string); isString {
				if parsed, parseErr := ParseBool(text, defaultBoolean); parseErr == nil {
					value = parsed
				}
			}
		}
		return value, nil
	default:
		return nil, fmt.Errorf("%s:%d: unsupported YAML node", file, node.Line)
	}
}

func removeUnknownConfigKeys(path string, defaults map[string]any) error {
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm()&0222 == 0 {
		return err
	}
	original, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var document yaml.Node
	if err := yaml.Unmarshal(original, &document); err != nil || len(document.Content) != 1 || document.Content[0].Kind != yaml.MappingNode {
		return err
	}
	if !stripUnknownConfigKeys(document.Content[0], "", path, defaults) {
		return nil
	}
	updated, err := yaml.Marshal(&document)
	if err != nil {
		return err
	}
	if err := writeConfigAtomic(path+".bak", original); err != nil {
		return err
	}
	return writeConfigAtomic(path, updated)
}

func stripUnknownConfigKeys(node *yaml.Node, prefix, file string, defaults map[string]any) bool {
	changed := false
	switch node.Kind {
	case yaml.MappingNode:
		for index := 0; index+1 < len(node.Content); {
			keyNode, valueNode := node.Content[index], node.Content[index+1]
			key := keyNode.Value
			fullKey := key
			if prefix != "" {
				fullKey = prefix + "." + key
			}
			if keyNode.Kind != yaml.ScalarNode || keyNode.Tag != "!!str" || !knownConfigPath(fullKey, file, defaults) {
				comments := joinYAMLComments(yamlNodeComments(keyNode), yamlNodeComments(valueNode))
				if comments != "" {
					if index+2 < len(node.Content) {
						nextKey := node.Content[index+2]
						nextKey.HeadComment = joinYAMLComments(comments, nextKey.HeadComment)
					} else {
						node.FootComment = joinYAMLComments(comments, node.FootComment)
					}
				}
				node.Content = append(node.Content[:index], node.Content[index+2:]...)
				changed = true
				continue
			}
			if stripUnknownConfigKeys(valueNode, fullKey, file, defaults) {
				changed = true
			}
			index += 2
		}
	case yaml.SequenceNode:
		for _, child := range node.Content {
			if stripUnknownConfigKeys(child, prefix, file, defaults) {
				changed = true
			}
		}
	}
	return changed
}

func yamlNodeComments(node *yaml.Node) string {
	comments := []string{node.HeadComment, node.LineComment, node.FootComment}
	for _, child := range node.Content {
		comments = append(comments, yamlNodeComments(child))
	}
	return strings.TrimSpace(strings.Join(comments, "\n"))
}

func joinYAMLComments(first, second string) string {
	first = strings.TrimSpace(first)
	second = strings.TrimSpace(second)
	if first == "" {
		return second
	}
	if second == "" {
		return first
	}
	return first + "\n" + second
}

func emptyValueIsMeaningful(path string) bool {
	switch path {
	case "branding.content.privacy.body", "branding.content.terms.body",
		"privacy.retention.period", "privacy.consent.message",
		"privacy.consent.message_sold", "privacy.consent.policy_text",
		"privacy.consent.buttons_decline", "privacy.consent.buttons_accept",
		"privacy.consent.preferences_text", "privacy.data.sharing",
		"privacy.third_party.services", "contact.general.name",
		"contact.general.email", "server.base_path", "web.cors":
		return true
	default:
		return false
	}
}

func validConfigValue(path string, value any, defaults map[string]any) bool {
	if strings.HasPrefix(path, "scheduler.") && strings.HasSuffix(path, ".schedule") {
		text, ok := value.(string)
		return ok && validSchedulerExpression(text)
	}
	switch path {
	case "security.blocklists.enabled":
		_, ok := value.(bool)
		return ok
	case "security.blocklists.sources":
		return validBlocklistSources(value)
	case "geoip.allow_countries", "geoip.deny_countries":
		return validGeoIPCountryCodes(value)
	case "geoip.unknown", "geoip.tor":
		text, ok := value.(string)
		return ok && oneOfFold(text, "allow", "block")
	case "geoip.presets":
		return validGeoIPPresets(value)
	case "geoip.content_restrictions":
		entries, ok := value.(map[string]any)
		return ok && len(entries) == 0
	case "compression.level":
		level, ok := value.(int)
		return ok && level >= 0 && level <= 9
	case "backup.retention.daily":
		count, ok := value.(int)
		return ok && count >= 1 && count <= 365
	case "backup.retention.weekly":
		count, ok := value.(int)
		return ok && count >= 0 && count <= 52
	case "backup.retention.monthly":
		count, ok := value.(int)
		return ok && count >= 0 && count <= 12
	case "backup.retention.yearly":
		count, ok := value.(int)
		return ok && count >= 0 && count <= 10
	case "backup.retention.max_size":
		text, ok := configValueText(value)
		if !ok {
			return false
		}
		text = strings.TrimSpace(text)
		if text == "0" {
			return true
		}
		if strings.HasSuffix(text, "%") {
			return regexp.MustCompile(`^[0-9]+%$`).MatchString(text)
		}
		size, err := ParseSize(text, "MB")
		return err == nil && size > 0
	case "domains.max":
		maximum, ok := value.(int)
		return ok && maximum >= 0
	case "metric.loki.url":
		text, ok := value.(string)
		if !ok || text == "" {
			return ok
		}
		parsed, err := url.Parse(text)
		return err == nil && (parsed.Scheme == "http" || parsed.Scheme == "https") && parsed.Hostname() != "" && parsed.Path == "/loki/api/v1/push" && parsed.RawQuery == "" && parsed.Fragment == "" && parsed.User == nil
	case "ssl.letsencrypt.dns.credentials":
		credentials, ok := value.(map[string]any)
		if !ok {
			return false
		}
		for name, raw := range credentials {
			if !validConfigEnvironmentName(name) {
				return false
			}
			if _, ok := raw.(string); !ok {
				return false
			}
		}
		return true
	case "logging.level":
		level, ok := value.(string)
		return ok && oneOfFold(level, "", "debug", "info", "warn", "error")
	case "logging.access_log.format":
		format, ok := value.(string)
		return ok && oneOfFold(format, "apache", "apache_common", "nginx", "json", "custom")
	case "logging.audit_log.format":
		format, ok := value.(string)
		return ok && oneOfFold(strings.TrimSpace(format), "ocsf", "cef")
	case "logging.security_log.format":
		format, ok := value.(string)
		return ok && oneOfFold(format, "fail2ban", "syslog", "cef", "json", "text")
	case "logging.access_log.file", "logging.error_log.file":
		name, ok := value.(string)
		return ok && validLogBasename(name)
	case "logging.rotate", "logging.access_log.rotate", "logging.audit_log.rotate":
		policy, ok := configValueText(value)
		return ok && validLogRotation(policy)
	case "logging.retention", "logging.audit_log.retention":
		if retention, ok := value.(string); ok {
			return validLogRetention(retention)
		}
		count, ok := integerConfigValue(value)
		return ok && count >= 0 && count <= 1_000_000
	case "logging.audit_log.file":
		name, ok := value.(string)
		return ok && validLogBasename(name) && !strings.EqualFold(name, "server.log") && !strings.EqualFold(name, "access.log") && !strings.EqualFold(name, "error.log") && !strings.EqualFold(name, "security.log") && !strings.EqualFold(name, "debug.log")
	case "logging.syslog.transport":
		transport, ok := value.(string)
		return ok && oneOfFold(transport, "udp", "tcp", "tls")
	case "logging.syslog.facility":
		facility, ok := value.(string)
		return ok && oneOfFold(facility, "kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news", "uucp", "cron", "authpriv", "ftp", "local0", "local1", "local2", "local3", "local4", "local5", "local6", "local7")
	case "logging.syslog.address":
		address, ok := value.(string)
		return ok && validSyslogAddress(address)
	case "db.cache.tls.mode":
		mode, ok := value.(string)
		return ok && oneOfFold(mode, "", "off", "require", "verify-ca", "verify-full")
	case "web.security_txt.policy":
		text, ok := value.(string)
		return ok && len(text) <= 65536
	case "security.encryption_key":
		text, ok := value.(string)
		if !ok {
			return false
		}
		if text == "" {
			return true
		}
		key, err := base64.StdEncoding.DecodeString(text)
		return err == nil && len(key) == 32
	case "security.encryption_key_version":
		version, ok := integerConfigValue(value)
		return ok && version >= 1
	case "metric.prometheus.token", "metric.grafana.token", "metric.loki.status_token":
		text, ok := value.(string)
		return ok && (text == "" || validPrefixedToken(text, "mtr_"))
	case "logging.protocol.dict.access.format", "logging.protocol.dict.error.format":
		kind, ok := value.(string)
		return ok && strings.EqualFold(strings.TrimSpace(kind), "json")
	case "logging.protocol.dict.access.file", "logging.protocol.dict.error.file":
		name, ok := value.(string)
		return ok && validLogBasename(name)
	case "server.pid_file":
		_, ok := value.(bool)
		return ok
	case "ssl.enabled":
		switch enabled := value.(type) {
		case bool:
			return true
		case string:
			return strings.EqualFold(strings.TrimSpace(enabled), "auto") || strings.EqualFold(strings.TrimSpace(enabled), "true") || strings.EqualFold(strings.TrimSpace(enabled), "false")
		default:
			return false
		}
	case "ssl.cert", "ssl.key", "ssl.letsencrypt.email", "ssl.letsencrypt.dns.provider":
		_, ok := value.(string)
		return ok
	case "ssl.min_version":
		version, ok := value.(string)
		return ok && (strings.EqualFold(strings.TrimSpace(version), "TLS1.2") || strings.EqualFold(strings.TrimSpace(version), "TLS1.3"))
	case "ssl.letsencrypt.enabled", "ssl.letsencrypt.staging":
		_, ok := value.(bool)
		return ok
	case "ssl.letsencrypt.challenge":
		challenge, ok := value.(string)
		return ok && (strings.EqualFold(strings.TrimSpace(challenge), "http-01") || strings.EqualFold(strings.TrimSpace(challenge), "tls-alpn-01") || strings.EqualFold(strings.TrimSpace(challenge), "dns-01"))
	case "ssl.letsencrypt.domains":
		items, ok := value.([]any)
		if !ok {
			return false
		}
		for _, item := range items {
			if domain, ok := item.(string); !ok || strings.TrimSpace(domain) == "" {
				return false
			}
		}
		return true
	case "server.port", "dictd.port", "notify.email.smtp.port", "db.cache.port":
		if path == "server.port" {
			_, _, err := ListenerPorts(value)
			return err == nil
		}
		port, ok := value.(int)
		return ok && port >= 1 && port <= 65535
	case "web.hsts.max_age":
		text, ok := configValueText(value)
		return ok && validHSTSMaxAge(text)
	case "limit.max_body_size", "restore.max_archive_size", "restore.max_expanded_size":
		text, ok := configValueText(value)
		if !ok {
			return false
		}
		size, err := ParseSize(text, "MB")
		return err == nil && size > 0
	case "limit.max_active_requests":
		maximum, ok := integerConfigValue(value)
		return ok && maximum >= 1 && maximum <= 65536
	case "db.cache.timeout":
		text, ok := configValueText(value)
		if !ok {
			return false
		}
		duration, err := ParseDuration(text, "s")
		return err == nil && duration > 0
	case "token.cookie_expiry":
		text, ok := configValueText(value)
		if !ok {
			return false
		}
		duration, err := ParseDuration(text, "d")
		return err == nil && duration > 0
	case "token.idle_retention":
		if days, ok := integerConfigValue(value); ok {
			return days >= 0 && int64(days) <= (int64(^uint64(0)>>1))/(24*60*60)
		}
		text, ok := value.(string)
		if !ok {
			return false
		}
		duration, err := ParseDuration(text, "d")
		return err == nil && duration >= 0
	case "limit.timeout.read", "limit.timeout.write":
		text, ok := configValueText(value)
		if !ok {
			return false
		}
		duration, err := ParseDuration(text, "s")
		return err == nil && duration > 0
	case "web.headers.nel_max_age_seconds":
		seconds, ok := value.(int)
		return ok && seconds >= 0 && seconds <= 31536000
	case "web.reports.rate_limit_per_minute", "web.reports.rate_limit_per_ip_burst":
		limit, ok := value.(int)
		return ok && limit >= 1 && limit <= 100000
	case "security.reports.retention":
		if days, ok := integerConfigValue(value); ok {
			return days >= 1 && days <= 2_900_000
		}
		text, ok := value.(string)
		if !ok {
			return false
		}
		duration, err := ParseDuration(text, "d")
		return err == nil && duration > 0 && duration/(24*time.Hour) <= 2_900_000
	case "update.defer":
		if days, ok := integerConfigValue(value); ok {
			return days >= 0 && days <= 365
		}
		text, ok := value.(string)
		if !ok {
			return false
		}
		duration, err := ParseDuration(text, "d")
		return err == nil && duration >= 0 && duration <= 365*24*time.Hour
	case "update.branch":
		branch, ok := value.(string)
		if !ok {
			return false
		}
		switch strings.ToLower(strings.TrimSpace(branch)) {
		case "stable", "beta", "devel", "daily", "rolling", "dev", "development":
			return true
		default:
			return false
		}
	case "update.auto_install":
		_, ok := value.(bool)
		return ok
	case "limit.rate.read.requests", "limit.rate.write.requests", "limit.rate.health.requests", "limit.rate.token_ops.requests", "limit.rate.auth_failures.per_ip", "limit.rate.per_client_max":
		limit, ok := value.(int)
		return ok && limit >= 1 && limit <= 1000000
	case "web.csp.mode":
		mode, ok := value.(string)
		return ok && (strings.EqualFold(strings.TrimSpace(mode), "enforce") || strings.EqualFold(strings.TrimSpace(mode), "report-only") || strings.EqualFold(strings.TrimSpace(mode), "off"))
	case "analytics.provider":
		kind, ok := value.(string)
		if !ok {
			return false
		}
		switch strings.ToLower(strings.TrimSpace(kind)) {
		case "", "none", "google", "matomo", "piwik", "owa", "fathom", "plausible", "umami", "simple", "cloudflare":
			return true
		default:
			return false
		}
	case "analytics.id":
		text, ok := value.(string)
		return ok && len(text) <= 256 && !strings.ContainsAny(text, "\r\n\x00")
	case "analytics.url":
		text, ok := value.(string)
		if !ok || text == "" {
			return ok
		}
		parsed, err := url.Parse(text)
		return err == nil && parsed.Scheme == "https" && parsed.Host != "" && parsed.User == nil && parsed.RawQuery == "" && parsed.Fragment == ""
	case "privacy.cookies.preferences_enabled", "privacy.cookies.analytics_enabled":
		_, ok := value.(bool)
		return ok
	case "privacy.data.sharing":
		return validPrivacySharing(value)
	case "privacy.third_party.services":
		return validPrivacyThirdPartyServices(value)
	case "privacy.consent.message", "privacy.consent.message_sold":
		text, ok := value.(string)
		return ok && len([]rune(text)) <= 2000
	case "privacy.consent.policy_version":
		text, ok := value.(string)
		if !ok || len(text) < 1 || len(text) > 32 {
			return false
		}
		for _, character := range text {
			if !isASCIIAlphaNumeric(character) && character != '.' && character != '_' && character != '-' {
				return false
			}
		}
		return true
	case "privacy.consent.policy_url":
		text, ok := value.(string)
		if !ok {
			return false
		}
		if strings.HasPrefix(text, "/") {
			return !strings.HasPrefix(text, "//") && !strings.HasPrefix(text, "/\\") && !strings.ContainsAny(text, "\r\n")
		}
		parsed, err := url.Parse(text)
		return err == nil && parsed.Scheme == "https" && parsed.Host != "" && parsed.User == nil
	case "server.api_version":
		segment, ok := value.(string)
		return ok && validPathSegment.MatchString(segment)
	case "db.cache.pool_size":
		poolSize, ok := value.(int)
		return ok && poolSize >= 1 && poolSize <= 10000
	case "db.cache.db":
		database, ok := value.(int)
		return ok && database >= 0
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
	case "server.address":
		address, ok := value.(string)
		if !ok {
			return false
		}
		address = strings.TrimSpace(address)
		if strings.HasPrefix(address, "[") && strings.HasSuffix(address, "]") {
			address = strings.TrimSuffix(strings.TrimPrefix(address, "["), "]")
			if !strings.Contains(address, ":") {
				return false
			}
		} else if strings.HasPrefix(address, "[") || strings.HasSuffix(address, "]") {
			return false
		}
		return net.ParseIP(address) != nil
	case "server.base_path":
		text, ok := value.(string)
		return ok && ValidBaseURL(text)
	case "db.driver":
		driver, ok := value.(string)
		if !ok {
			return false
		}
		switch strings.ToLower(strings.TrimSpace(driver)) {
		case "sqlite", "sqlite2", "sqlite3", "libsql", "turso", "postgres", "pgsql", "postgresql", "mysql", "mariadb", "mssql", "unsupported":
			return true
		default:
			return false
		}
	case "db.host", "db.name", "db.user", "db.password", "db.token", "db.url", "db.tls.ca", "db.tls.cert", "db.tls.key", "db.cache.path":
		text, ok := value.(string)
		return ok && len(text) <= 4096 && !strings.ContainsRune(text, '\x00')
	case "db.port":
		switch port := value.(type) {
		case int:
			return port >= 1 && port <= 65535
		case string:
			return strings.TrimSpace(port) == ""
		default:
			return false
		}
	case "db.tls.mode":
		mode, ok := value.(string)
		if !ok {
			return false
		}
		switch strings.ToLower(strings.TrimSpace(mode)) {
		case "", "disable", "prefer", "require", "verify-ca", "verify-full":
			return true
		default:
			return false
		}
	case "db.pool.max_open":
		maxOpen, ok := value.(int)
		return ok && maxOpen >= 1 && maxOpen <= 10000
	case "db.pool.max_idle":
		maxIdle, ok := value.(int)
		return ok && maxIdle >= 0 && maxIdle <= 10000
	case "db.pool.max_lifetime", "db.pool.max_idle_time":
		text, ok := configValueText(value)
		if !ok {
			return false
		}
		duration, err := ParseDuration(text, "m")
		return err == nil && duration > 0
	case "db.cache.sync_interval", "db.cache.max_age":
		text, ok := configValueText(value)
		if !ok {
			return false
		}
		duration, err := ParseDuration(text, "s")
		return err == nil && duration > 0
	case "db.cache.type":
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
	case "notify.email.smtp.tls.mode":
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
	case "page.contact.captcha":
		_, ok := value.(map[string]any)
		return ok
	case "page.contact.captcha.provider":
		provider, ok := value.(string)
		if !ok {
			return false
		}
		switch strings.ToLower(strings.TrimSpace(provider)) {
		case "simple", "recaptcha", "hcaptcha":
			return true
		default:
			return false
		}
	case "page.contact.captcha.site_key", "page.contact.captcha.secret_key":
		text, ok := value.(string)
		return ok && len(text) <= 1024 && !strings.ContainsAny(text, "\r\n\x00")
	case "page.contact.success_message":
		text, ok := value.(string)
		return ok && len([]rune(text)) <= 2000 && !strings.ContainsAny(text, "\x00")
	case "branding.theme":
		text, ok := value.(string)
		return ok && oneOfFold(text, "dark", "light", "auto")
	case "branding.accent":
		text, ok := value.(string)
		return ok && (text == "" || regexp.MustCompile(`^#[0-9a-fA-F]{6}$`).MatchString(text))
	case "maps.provider":
		text, ok := value.(string)
		return ok && oneOfFold(text, "openstreetmap", "custom", "off")
	case "scheduler.timezone":
		text, ok := value.(string)
		if !ok || text == "Local" {
			return false
		}
		_, err := time.LoadLocation(text)
		return err == nil
	case "notify.disk_low.threshold":
		threshold, ok := integerConfigValue(value)
		return ok && threshold >= 0 && threshold <= 100
	case "notify.email.events":
		return validConfigEnumList(value, "backup_failed", "ssl_expiring", "ssl_renewal_failed", "security_alert", "scheduler_error", "update_installed", "update_failed", "update_staged", "maintenance_entered", "maintenance_recovered", "startup", "shutdown", "backup_complete", "ssl_renewed", "update_available", "ip_blocked")
	case "compliance.standards":
		return validConfigEnumList(value, "gdpr", "ccpa", "hipaa", "soc2", "pci_dss", "iso27001", "fedramp", "lgpd", "pipeda", "appi", "pdpa_th", "pdpa_sg")
	case "seo.title_separator":
		text, ok := value.(string)
		return ok && len([]rune(text)) <= 8
	case "seo.canonical_url":
		text, ok := value.(string)
		if !ok || text == "" {
			return ok
		}
		parsed, err := url.Parse(text)
		return err == nil && strings.EqualFold(parsed.Scheme, "https") && parsed.Hostname() != "" && parsed.User == nil && parsed.RawQuery == "" && parsed.Fragment == "" && parsed.Opaque == "" && (parsed.Path == "" || parsed.Path == "/")
	case "seo.twitter.card":
		text, ok := value.(string)
		return ok && oneOfFold(text, "summary", "summary_large_image")
	case "seo.meta_tags":
		return validSEOMetaTags(value)
	case "seo.verification.google", "seo.verification.bing", "seo.verification.yandex", "seo.verification.baidu", "seo.verification.pinterest", "seo.verification.facebook":
		text, ok := value.(string)
		if !ok || text == "" {
			return ok
		}
		pattern, maximum := seoVerificationPattern(path)
		return pattern != nil && len(text) <= maximum && pattern.MatchString(text)
	case "seo.verification.custom":
		return validSEOVerificationTags(value)
	case "i18n.available_languages":
		return validAvailableLanguages(value, defaults)
	case "i18n.default_language":
		language, ok := value.(string)
		if !ok {
			return false
		}
		available, ok := rootDefaultsAt(defaults, "i18n.available_languages")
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
	case "web.cors":
		text, ok := value.(string)
		return ok && validCORSSetting(text)
	case "proxy.trusted":
		entries, ok := value.([]any)
		if !ok {
			return false
		}
		for _, entry := range entries {
			text, ok := entry.(string)
			if !ok || !validProxyNetwork(text) {
				return false
			}
		}
		return true
	case "proxy.ip_header":
		header, ok := value.(string)
		if !ok {
			return false
		}
		return strings.EqualFold(header, "auto") || validHTTPToken(header)
	default:
		if strings.HasPrefix(path, "branding.content.") && strings.HasSuffix(path, ".format") {
			name := strings.TrimSuffix(strings.TrimPrefix(path, "branding.content."), ".format")
			format, ok := value.(string)
			if !ok {
				return false
			}
			if name == "header" || name == "footer" {
				return strings.EqualFold(strings.TrimSpace(format), "html")
			}
			return (name == "about" || name == "privacy" || name == "terms") && oneOfFold(format, "md", "html", "txt")
		}
		if strings.HasPrefix(path, "ssl.letsencrypt.dns.credentials.") {
			_, ok := value.(string)
			return ok
		}
		if _, _, secret, webhookField := contactWebhookField(path); webhookField {
			text, ok := value.(string)
			if !ok || len(text) > 4096 || strings.ContainsAny(text, "\r\n\x00") {
				return false
			}
			if secret {
				return true
			}
			parsed, err := url.ParseRequestURI(text)
			return err == nil && (parsed.Scheme == "http" || parsed.Scheme == "https") && parsed.Host != ""
		}
		if strings.HasPrefix(path, "web.csp.directives.") {
			directive := strings.TrimPrefix(path, "web.csp.directives.")
			text, ok := value.(string)
			return ok && validCSPDirective(directive, text)
		}
		return true
	}
}

func validSchedulerExpression(expression string) bool {
	expression = strings.TrimSpace(expression)
	switch strings.ToLower(expression) {
	case "@hourly", "@daily", "@midnight", "@weekly", "@monthly":
		return true
	}
	if strings.HasPrefix(strings.ToLower(expression), "@every ") {
		intervalText := strings.TrimSpace(strings.TrimPrefix(strings.ToLower(expression), "@every "))
		if !(strings.HasSuffix(intervalText, "s") || strings.HasSuffix(intervalText, "m") || strings.HasSuffix(intervalText, "h")) {
			return false
		}
		interval, err := ParseDuration(intervalText, "")
		return err == nil && interval >= 10*time.Second
	}
	fields := strings.Fields(expression)
	if len(fields) != 5 {
		return false
	}
	ranges := [][2]int{{0, 59}, {0, 23}, {1, 31}, {1, 12}, {0, 7}}
	for index, value := range fields {
		if !validSchedulerCronField(value, ranges[index][0], ranges[index][1]) {
			return false
		}
	}
	return true
}

func validSchedulerCronField(expression string, minimum, maximum int) bool {
	for _, item := range strings.Split(expression, ",") {
		base, stepText, stepped := strings.Cut(item, "/")
		if item == "" || strings.Contains(stepText, "/") {
			return false
		}
		if stepped {
			parsed, err := strconv.Atoi(stepText)
			if err != nil || parsed < 1 {
				return false
			}
		}
		start, end := minimum, maximum
		if base != "*" {
			left, right, rangeValue := strings.Cut(base, "-")
			parsed, err := strconv.Atoi(left)
			if err != nil {
				return false
			}
			start, end = parsed, parsed
			if rangeValue {
				end, err = strconv.Atoi(right)
				if err != nil {
					return false
				}
			}
		}
		if start < minimum || end > maximum || start > end || stepped && base != "*" && !strings.Contains(base, "-") {
			return false
		}
	}
	return true
}

func validHSTSValues(values map[string]any) bool {
	settings := Values(values)
	if !settings.Bool("web.hsts.preload", false) {
		return true
	}
	if !settings.Bool("web.hsts.include_subdomains", false) {
		return false
	}
	seconds, valid := hstsMaxAgeSeconds(settings.String("web.hsts.max_age", ""))
	return valid && seconds >= 31536000
}

func validHSTSMaxAge(value string) bool {
	_, valid := hstsMaxAgeSeconds(value)
	return valid
}

func hstsMaxAgeSeconds(value string) (int64, bool) {
	duration, err := ParseDuration(value, "s")
	if err != nil || duration%time.Second != 0 {
		return 0, false
	}
	return int64(duration / time.Second), true
}

func validGeoIPCountryCodes(value any) bool {
	var values []any
	switch typed := value.(type) {
	case []any:
		values = typed
	case []string:
		values = make([]any, len(typed))
		for index := range typed {
			values[index] = typed[index]
		}
	default:
		return false
	}
	seen := make(map[string]bool, len(values))
	for _, raw := range values {
		code, ok := raw.(string)
		if !ok || !validISOCountryCode(code) || seen[code] {
			return false
		}
		seen[code] = true
	}
	return true
}

var (
	seoMetaNamePattern         = regexp.MustCompile(`^[a-z0-9:_.-]+$`)
	seoVerificationNamePattern = regexp.MustCompile(`^[A-Za-z0-9_:-]+$`)
	seoGoogleVerification      = regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)
	seoBingVerification        = regexp.MustCompile(`^[A-F0-9]+$`)
	seoLowerHexVerification    = regexp.MustCompile(`^[a-f0-9]+$`)
	seoBaiduVerification       = regexp.MustCompile(`^[a-zA-Z0-9]+$`)
	seoFacebookVerification    = regexp.MustCompile(`^[a-z0-9]+$`)
)

func validSEOMetaTags(value any) bool {
	entries, ok := value.(map[string]any)
	if !ok || len(entries) > 20 {
		return false
	}
	for name, raw := range entries {
		if !seoMetaNamePattern.MatchString(name) {
			return false
		}
		if _, ok := raw.(string); !ok {
			return false
		}
	}
	return true
}

func validConfigEnumList(value any, allowed ...string) bool {
	items, ok := value.([]any)
	if !ok {
		return false
	}
	accepted := make(map[string]bool, len(allowed))
	for _, item := range allowed {
		accepted[item] = true
	}
	for _, item := range items {
		text, ok := item.(string)
		if !ok || !accepted[text] {
			return false
		}
	}
	return true
}

func seoVerificationPattern(path string) (*regexp.Regexp, int) {
	switch path {
	case "seo.verification.google":
		return seoGoogleVerification, 43
	case "seo.verification.bing":
		return seoBingVerification, 32
	case "seo.verification.yandex", "seo.verification.pinterest":
		return seoLowerHexVerification, 32
	case "seo.verification.baidu":
		return seoBaiduVerification, 32
	case "seo.verification.facebook":
		return seoFacebookVerification, 64
	default:
		return nil, 0
	}
}

func validSEOVerificationTags(value any) bool {
	items, ok := value.([]any)
	if !ok {
		return false
	}
	for _, item := range items {
		fields, ok := item.(map[string]any)
		if !ok || len(fields) != 2 {
			return false
		}
		name, hasName := fields["name"].(string)
		property, hasProperty := fields["property"].(string)
		content, hasContent := fields["content"].(string)
		if hasName == hasProperty || !hasContent || content == "" || len(content) > 256 {
			return false
		}
		attribute := name
		if hasProperty {
			attribute = property
		}
		if !seoVerificationNamePattern.MatchString(attribute) {
			return false
		}
	}
	return true
}

func validAvailableLanguages(value any, defaults map[string]any) bool {
	languages, ok := value.([]any)
	if !ok {
		return false
	}
	seen := make(map[string]bool, len(languages))
	for _, raw := range languages {
		language, ok := raw.(string)
		if !ok || !validConfigLanguageTag(language) {
			return false
		}
		if _, supported := i18n.File(language); !supported {
			return false
		}
		base := strings.ToLower(strings.SplitN(strings.TrimSpace(language), "-", 2)[0])
		if seen[base] {
			return false
		}
		seen[base] = true
	}
	for _, required := range []string{"en", "es", "fr", "de", "it", "ar"} {
		if !seen[required] {
			return false
		}
	}
	defaultValue, exists := rootDefaultsAt(defaults, "i18n.available_languages")
	if !exists {
		return false
	}
	defaultLanguages, ok := defaultValue.([]any)
	if !ok {
		return false
	}
	for _, raw := range defaultLanguages {
		language, ok := raw.(string)
		if !ok {
			return false
		}
		base := strings.ToLower(strings.SplitN(strings.TrimSpace(language), "-", 2)[0])
		if !seen[base] {
			return false
		}
	}
	return true
}

func validISOCountryCode(code string) bool {
	if len(code) != 2 || code != strings.ToUpper(code) {
		return false
	}
	const codes = " AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW"
	return strings.Contains(" "+codes+" ", " "+code+" ")
}

func validGeoIPPresets(value any) bool {
	presets, ok := value.(map[string]any)
	if !ok {
		return false
	}
	for name, codes := range presets {
		if !geoIPPresetName.MatchString(name) || !validGeoIPCountryCodes(codes) {
			return false
		}
	}
	return true
}

var geoIPPresetName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

func validBlocklistSources(value any) bool {
	items, ok := value.([]any)
	if !ok {
		return false
	}
	seen := map[string]bool{"firehol_level1": true}
	idPattern := regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	for _, item := range items {
		fields, ok := item.(map[string]any)
		if !ok || len(fields) != 5 {
			return false
		}
		for key := range fields {
			if key != "id" && key != "type" && key != "url" && key != "format" && key != "enabled" {
				return false
			}
		}
		id, idOK := fields["id"].(string)
		kind, typeOK := fields["type"].(string)
		address, urlOK := fields["url"].(string)
		format, formatOK := fields["format"].(string)
		enabled, enabledOK := fields["enabled"].(bool)
		if !idOK || !idPattern.MatchString(id) || seen[id] || !typeOK || (kind != "ip" && kind != "domain") || !urlOK || !formatOK || !enabledOK {
			return false
		}
		if format == "" {
			format = "auto"
		}
		if format != "auto" && format != "plain" && format != "cidr" && format != "hosts" {
			return false
		}
		if (format == "cidr" || format == "hosts") && kind != "ip" {
			return false
		}
		parsed, err := url.Parse(address)
		if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil {
			return false
		}
		seen[id] = true
		_ = enabled
	}
	return true
}

func validPrefixedToken(token, prefix string) bool {
	if len(token) != len(prefix)+32 || !strings.HasPrefix(token, prefix) {
		return false
	}
	for _, character := range token[len(prefix):] {
		if !strings.ContainsRune("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz", character) {
			return false
		}
	}
	return true
}

func validPrivacySharing(value any) bool {
	entries, ok := value.([]any)
	if !ok || len(entries) > 20 {
		return false
	}
	for _, raw := range entries {
		fields, ok := raw.(map[string]any)
		if !ok || len(fields) != 3 {
			return false
		}
		for key, rawValue := range fields {
			if key != "condition" && key != "when" && key != "data" {
				return false
			}
			text, ok := rawValue.(string)
			if !ok || len([]rune(text)) > 500 {
				return false
			}
		}
	}
	return true
}

func validPrivacyThirdPartyServices(value any) bool {
	entries, ok := value.([]any)
	if !ok || len(entries) > 50 {
		return false
	}
	for _, raw := range entries {
		fields, ok := raw.(map[string]any)
		if !ok || len(fields) != 4 {
			return false
		}
		for _, key := range []string{"name", "purpose", "data_sent"} {
			text, exists := fields[key].(string)
			if !exists || strings.TrimSpace(text) == "" || len([]rune(text)) > 200 {
				return false
			}
		}
		policyURL, exists := fields["policy_url"].(string)
		if !exists {
			return false
		}
		parsed, err := url.Parse(policyURL)
		if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil {
			return false
		}
	}
	return true
}

func oneOfFold(value string, allowed ...string) bool {
	value = strings.ToLower(strings.TrimSpace(value))
	for _, candidate := range allowed {
		if value == candidate {
			return true
		}
	}
	return false
}

func validLogRotation(value string) bool {
	value = strings.ToLower(strings.TrimSpace(value))
	for _, interval := range []string{"never", "daily", "weekly", "monthly", "yearly"} {
		if value == interval {
			return true
		}
	}
	validSize := func(size string) bool {
		parsed, err := ParseSize(size, "MB")
		return err == nil && parsed > 0
	}
	if validSize(value) {
		return true
	}
	parts := strings.Split(value, ",")
	if len(parts) != 2 {
		return false
	}
	firstIsInterval := oneOfFold(parts[0], "daily", "weekly", "monthly", "yearly")
	secondIsInterval := oneOfFold(parts[1], "daily", "weekly", "monthly", "yearly")
	return firstIsInterval && validSize(strings.TrimSpace(parts[1])) || validSize(strings.TrimSpace(parts[0])) && secondIsInterval
}

func validLogRetention(value string) bool {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "none" || value == "forever" || value == "0" {
		return true
	}
	if count, err := strconv.ParseUint(value, 10, 32); err == nil {
		return count <= 1_000_000
	}
	duration, err := ParseDuration(value, "d")
	return err == nil && duration > 0
}

func validSyslogAddress(value string) bool {
	value = strings.TrimSpace(value)
	if value == "" {
		return true
	}
	if strings.HasPrefix(value, "/") {
		return !strings.ContainsAny(value, "\x00\r\n")
	}
	host := value
	if strings.HasPrefix(value, "[") && strings.HasSuffix(value, "]") {
		host = strings.TrimSuffix(strings.TrimPrefix(value, "["), "]")
		return net.ParseIP(host) != nil
	}
	if strings.Contains(value, ":") {
		var portText string
		host, portText, _ = net.SplitHostPort(value)
		port, err := strconv.Atoi(portText)
		if err != nil || port < 1 || port > 65535 {
			return false
		}
	}
	if host == "" || strings.ContainsAny(host, " /\\@\x00\r\n") {
		return false
	}
	return true
}

func validLogBasename(name string) bool {
	if name == "" || name == "." || name == ".." || len(name) > 64 || filepath.Base(name) != name || strings.HasSuffix(name, ".anchor") {
		return false
	}
	for _, character := range name {
		if !isASCIIAlphaNumeric(character) && character != '.' && character != '_' && character != '-' {
			return false
		}
	}
	return true
}

func validCSPDirective(name, value string) bool {
	switch name {
	case "default-src", "script-src", "style-src", "img-src", "font-src", "connect-src", "media-src", "worker-src", "manifest-src", "frame-src", "frame-ancestors", "base-uri", "form-action", "object-src":
	default:
		return false
	}
	return !strings.ContainsAny(value, ";\r\n\x00") && strings.TrimSpace(value) == value
}

func ValidBaseURL(value string) bool {
	value = strings.TrimSpace(value)
	if value == "" || value == "/" {
		return true
	}
	if !strings.HasPrefix(value, "/") || strings.HasPrefix(value, "//") || strings.ContainsAny(value, "\\?#\r\n") {
		return false
	}
	for _, segment := range strings.Split(value, "/") {
		decoded, err := url.PathUnescape(segment)
		if err != nil || decoded == "." || decoded == ".." || strings.ContainsAny(decoded, "/\\?#\r\n") {
			return false
		}
	}
	return true
}

func validCORSSetting(value string) bool {
	if value == "" {
		return true
	}
	entries := strings.Split(value, ",")
	for _, entry := range entries {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			return false
		}
		if entry == "*" {
			return len(entries) == 1
		}
		if strings.EqualFold(entry, "fqdn") || strings.EqualFold(entry, "remote") {
			continue
		}
		origin, err := url.Parse(entry)
		if err != nil || (origin.Scheme != "http" && origin.Scheme != "https") || origin.Host == "" || strings.Contains(origin.Host, "*") || origin.User != nil || origin.Path != "" || origin.RawQuery != "" || origin.Fragment != "" {
			return false
		}
	}
	return true
}

func validProxyNetwork(value string) bool {
	value = strings.TrimSpace(value)
	if value == "" {
		return false
	}
	if strings.Contains(value, "/") {
		_, _, err := net.ParseCIDR(value)
		return err == nil
	}
	return net.ParseIP(value) != nil
}

func validHTTPToken(value string) bool {
	if len(value) == 0 || len(value) > 64 {
		return false
	}
	for _, character := range value {
		if character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z' || character >= '0' && character <= '9' {
			continue
		}
		if !strings.ContainsRune("!#$%&'*+-.^_`|~", character) {
			return false
		}
	}
	return true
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

func integerConfigValue(value any) (int, bool) {
	switch number := value.(type) {
	case int:
		return number, true
	case int64:
		return int(number), int64(int(number)) == number
	case uint64:
		return int(number), uint64(int(number)) == number
	default:
		return 0, false
	}
}

func configValueText(value any) (string, bool) {
	if text, ok := value.(string); ok {
		return text, true
	}
	if number, ok := integerConfigValue(value); ok {
		return strconv.Itoa(number), true
	}
	return "", false
}

func rootDefaultsAt(defaults map[string]any, path string) (any, bool) {
	const dnsCredentialsPrefix = "ssl.letsencrypt.dns.credentials."
	if strings.HasPrefix(path, dnsCredentialsPrefix) {
		name := strings.TrimPrefix(path, dnsCredentialsPrefix)
		if validConfigEnvironmentName(name) {
			return "", true
		}
		return nil, false
	}
	const contentPrefix = "branding.content."
	if strings.HasPrefix(path, contentPrefix) {
		parts := strings.Split(strings.TrimPrefix(path, contentPrefix), ".")
		if len(parts) == 3 && parts[1] == "body" && validConfigLanguageTag(parts[2]) && (parts[0] == "header" || parts[0] == "about" || parts[0] == "privacy" || parts[0] == "terms" || parts[0] == "footer") {
			return "", true
		}
	}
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

func knownConfigPath(path, file string, defaults map[string]any) bool {
	if path == "ssl.letsencrypt.dns.credentials.DNSUPDATE_TSIG_FILE" || path == "server.spec_version" || path == "security.encryption_key_version" {
		return true
	}
	if strings.HasPrefix(path, "seo.meta_tags.") {
		return seoMetaNamePattern.MatchString(strings.TrimPrefix(path, "seo.meta_tags."))
	}
	if path == "seo.verification.custom.name" || path == "seo.verification.custom.property" || path == "seo.verification.custom.content" {
		return true
	}
	if _, known := rootDefaultsAt(defaults, path); known || isSecretConfigKey(path, "") {
		return true
	}
	if _, _, _, webhookField := contactWebhookField(path); webhookField {
		return true
	}
	return false
}

func validConfigLanguageTag(value string) bool {
	if value == "default" {
		return true
	}
	if value == "" {
		return false
	}
	for _, part := range strings.Split(value, "-") {
		if len(part) == 0 || len(part) > 8 {
			return false
		}
		for _, character := range part {
			if !isASCIIAlphaNumeric(character) {
				return false
			}
		}
	}
	return true
}

func validConfigEnvironmentName(name string) bool {
	if name == "" || strings.Contains(name, ".") {
		return false
	}
	for index, character := range name {
		if character == '_' || isASCIIAlphaNumeric(character) && (index > 0 || character >= 'A' && character <= 'Z' || character >= 'a' && character <= 'z') {
			continue
		}
		return false
	}
	return true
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

func compatibleConfigValue(path string, value, expected any) bool {
	if path == "limit.max_active_requests" {
		_, ok := integerConfigValue(value)
		return ok
	}
	if path == "ssl.enabled" {
		switch value.(type) {
		case bool, string:
			return true
		default:
			return false
		}
	}
	if path == "security.encryption_key_version" {
		_, valueOK := integerConfigValue(value)
		_, expectedOK := integerConfigValue(expected)
		return valueOK && expectedOK
	}
	if path != "branding.content.footer.body" {
		return compatibleValue(value, expected)
	}
	if _, ok := value.(string); ok {
		return true
	}
	values, ok := value.(map[string]any)
	if ok {
		for _, item := range values {
			if _, valid := item.(string); !valid {
				return false
			}
		}
		return true
	}
	stringValues, ok := value.(map[string]string)
	return ok && stringValues != nil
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

// StringMap returns a detached map containing only string values at a dotted path.
func (v Values) StringMap(path string) map[string]string {
	value, ok := v.value(path)
	if !ok {
		return nil
	}
	result := make(map[string]string)
	switch items := value.(type) {
	case map[string]string:
		for key, item := range items {
			result[key] = item
		}
	case map[string]any:
		for key, item := range items {
			if text, ok := item.(string); ok {
				result[key] = text
			}
		}
	default:
		return nil
	}
	return result
}

// Strings returns a detached string slice at a dotted path or the fallback.
func (v Values) Strings(path string, fallback []string) []string {
	value, ok := v.value(path)
	if !ok {
		return append([]string(nil), fallback...)
	}
	result := make([]string, 0)
	switch items := value.(type) {
	case []string:
		result = append(result, items...)
	case []any:
		for _, item := range items {
			if text, ok := item.(string); ok {
				result = append(result, text)
			}
		}
	default:
		return append([]string(nil), fallback...)
	}
	return result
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
	case string:
		if path == "server.port" {
			port, _, err := ListenerPorts(n)
			if err == nil {
				return port
			}
		}
	default:
		return fallback
	}
	return fallback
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
	return valueAtPath(map[string]any(v), path)
}

func valueAtPath(values map[string]any, path string) (any, bool) {
	var current any = values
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
