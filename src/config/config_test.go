package config

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/dict/src/pid"
)

func TestSecurityIPEntriesNormalizeAddressesAndSkipBroadAllowlistRanges(t *testing.T) {
	values := Values{"security": map[string]any{"allowlist": []any{
		map[string]any{"cidr": "192.0.2.8", "description": "monitor"},
		map[string]any{"cidr": "10.0.0.0/8"},
		map[string]any{"cidr": "0.0.0.0/0"},
		map[string]any{"cidr": "2001:db8::/15"},
		map[string]any{"cidr": "bad"},
	}}}
	entries := values.SecurityIPEntries("security.allowlist")
	if len(entries) != 2 {
		t.Fatalf("SecurityIPEntries() returned %d entries, want 2", len(entries))
	}
	want := []string{"192.0.2.8/32", "10.0.0.0/8"}
	for index, entry := range entries {
		if entry.Prefix != netip.MustParsePrefix(want[index]) {
			t.Errorf("entry %d prefix = %s, want %s", index, entry.Prefix, want[index])
		}
	}
}

func TestSecurityIPEntriesAcceptsPermanentBlockCIDRAndOptionalDescription(t *testing.T) {
	values := Values{"security": map[string]any{"ip_block": map[string]any{"addresses": []any{
		map[string]any{"cidr": "2001:db8::/32", "description": "abuse"},
		map[string]any{"cidr": "198.51.100.7"},
	}}}}
	entries := values.SecurityIPEntries("security.ip_block.addresses")
	if len(entries) != 2 || entries[0].Prefix != netip.MustParsePrefix("2001:db8::/32") || entries[1].Prefix != netip.MustParsePrefix("198.51.100.7/32") {
		t.Fatalf("SecurityIPEntries() = %#v", entries)
	}
}

func TestSecurityIPEntriesAcceptsOrdinaryDescriptionAndRejectsControlCharacters(t *testing.T) {
	values := Values{"security": map[string]any{"ip_block": map[string]any{"addresses": []any{
		map[string]any{"cidr": "192.0.2.1", "description": `reason x/r/n\\ kept`},
		map[string]any{"cidr": "192.0.2.2", "description": "nul\x00value"},
		map[string]any{"cidr": "192.0.2.3", "description": "carriage\rreturn"},
		map[string]any{"cidr": "192.0.2.4", "description": "line\nbreak"},
	}}}}
	entries := values.SecurityIPEntries("security.ip_block.addresses")
	if len(entries) != 1 {
		t.Fatalf("SecurityIPEntries() returned %d entries, want only the ordinary description", len(entries))
	}
	if entries[0].Description != `reason x/r/n\\ kept` {
		t.Fatalf("description = %q, want ordinary x/r/n and backslashes preserved", entries[0].Description)
	}
}

func TestGeoIPConfigValuesEnforceSourcePolicy(t *testing.T) {
	tests := []struct {
		path  string
		value any
		valid bool
	}{
		{"geoip.allow_countries", []any{"US", "CA"}, true},
		{"geoip.deny_countries", []any{"CN"}, true},
		{"geoip.allow_countries", []any{"us"}, false},
		{"geoip.deny_countries", []any{"ZZ"}, false},
		{"geoip.allow_countries", []any{"US", "US"}, false},
		{"geoip.unknown", "allow", true},
		{"geoip.tor", "block", true},
		{"geoip.tor", "deny", false},
		{"geoip.presets", map[string]any{"office": []any{"US", "CA"}}, true},
		{"geoip.presets", map[string]any{"Bad Name": []any{"US"}}, false},
		{"geoip.presets", map[string]any{"office": []any{"XX"}}, false},
		{"geoip.content_restrictions", map[string]any{}, true},
		{"geoip.content_restrictions", map[string]any{"US": []any{"dictionary:1"}}, false},
	}
	for _, test := range tests {
		if got := validConfigValue(test.path, test.value, Defaults()); got != test.valid {
			t.Errorf("validConfigValue(%q, %#v) = %t, want %t", test.path, test.value, got, test.valid)
		}
	}
}

func TestStructuredConfigurationValuesFollowSpecValidation(t *testing.T) {
	defaults := map[string]any(Defaults())
	validTags := []any{map[string]any{"name": "site-check", "content": "code"}, map[string]any{"property": "fb:app_id", "content": "123"}}
	tooManyMetaTags := make(map[string]any, 21)
	for index := 0; index < 21; index++ {
		tooManyMetaTags[fmt.Sprintf("tag-%d", index)] = "value"
	}
	for _, test := range []struct {
		path  string
		value any
		valid bool
	}{
		{"branding.theme", "dark", true},
		{"branding.theme", "auto", true},
		{"branding.theme", "system", false},
		{"branding.accent", "", true},
		{"branding.accent", "#A1b2C3", true},
		{"branding.accent", "blue", false},
		{"branding.content.about.format", "md", true},
		{"branding.content.about.format", "html", true},
		{"branding.content.about.format", "txt", true},
		{"branding.content.about.format", "json", false},
		{"branding.content.header.format", "html", true},
		{"branding.content.header.format", "md", false},
		{"branding.content.footer.format", "txt", false},
		{"ssl.enabled", "auto", true},
		{"ssl.enabled", true, true},
		{"ssl.enabled", false, true},
		{"ssl.enabled", "enabled", false},
		{"compression.level", 0, true},
		{"compression.level", 9, true},
		{"compression.level", 10, false},
		{"backup.retention.daily", 1, true},
		{"backup.retention.daily", 0, false},
		{"backup.retention.daily", 366, false},
		{"backup.retention.weekly", 0, true},
		{"backup.retention.weekly", 52, true},
		{"backup.retention.weekly", 53, false},
		{"backup.retention.monthly", 12, true},
		{"backup.retention.monthly", 13, false},
		{"backup.retention.yearly", 10, true},
		{"backup.retention.yearly", 11, false},
		{"backup.retention.max_size", "0", true},
		{"backup.retention.max_size", "10%", true},
		{"backup.retention.max_size", "500MB", true},
		{"backup.retention.max_size", "500tb", true},
		{"backup.retention.max_size", 10, true},
		{"backup.retention.max_size", "500KiB", false},
		{"backup.retention.max_size", "ten percent", false},
		{"restore.max_archive_size", "20GB", true},
		{"restore.max_archive_size", "20", true},
		{"restore.max_archive_size", 20, true},
		{"restore.max_archive_size", "20KiB", false},
		{"restore.max_expanded_size", "50GB", true},
		{"limit.max_body_size", "10MB", true},
		{"limit.max_body_size", 10, true},
		{"limit.max_body_size", "0", false},
		{"limit.max_active_requests", 1, true},
		{"limit.max_active_requests", 65536, true},
		{"limit.max_active_requests", 0, false},
		{"limit.max_active_requests", 65537, false},
		{"limit.timeout.read", "30s", true},
		{"limit.timeout.read", "2M", true},
		{"limit.timeout.read", 30, true},
		{"limit.timeout.write", "30s", true},
		{"db.cache.timeout", "5s", true},
		{"db.cache.timeout", "2M", true},
		{"db.cache.timeout", 5, true},
		{"token.cookie_expiry", "1y", true},
		{"token.cookie_expiry", "2mo", true},
		{"token.cookie_expiry", 365, true},
		{"token.cookie_expiry", "0", false},
		{"web.hsts.max_age", 0, true},
		{"logging.rotate", 50, true},
		{"maps.provider", "openstreetmap", true},
		{"maps.provider", "custom", true},
		{"maps.provider", "google", false},
		{"scheduler.timezone", "America/New_York", true},
		{"scheduler.timezone", "UTC", true},
		{"scheduler.timezone", "Mars/Olympus", false},
		{"scheduler.timezone", "Local", false},
		{"notify.disk_low.threshold", 0, true},
		{"notify.disk_low.threshold", 100, true},
		{"notify.disk_low.threshold", 101, false},
		{"notify.email.events", []any{"maintenance_entered", "ip_blocked"}, true},
		{"notify.email.events", []any{"self_healing_exhausted"}, false},
		{"notify.email.events", "startup", false},
		{"compliance.standards", []any{}, true},
		{"compliance.standards", []any{"gdpr", "pdpa_th"}, true},
		{"compliance.standards", []any{"pci"}, false},
		{"compliance.standards", []any{true}, false},
		{"seo.title_separator", "12345678", true},
		{"seo.title_separator", "123456789", false},
		{"seo.canonical_url", "", true},
		{"seo.canonical_url", "https://canonical.example", true},
		{"seo.canonical_url", "https://canonical.example/", true},
		{"seo.canonical_url", "http://canonical.example", false},
		{"seo.canonical_url", "https://canonical.example/path", false},
		{"seo.canonical_url", "https://user@canonical.example", false},
		{"seo.canonical_url", "https://canonical.example/?query=1", false},
		{"seo.twitter.card", "summary", true},
		{"seo.twitter.card", "summary_large_image", true},
		{"seo.twitter.card", "player", false},
		{"seo.meta_tags", map[string]any{"x-custom": "value"}, true},
		{"seo.meta_tags", map[string]any{"Bad Name": "value"}, false},
		{"seo.meta_tags", map[string]any{"x-custom": 12}, false},
		{"seo.meta_tags", tooManyMetaTags, false},
		{"seo.verification.google", "Abc_123-xyz", true},
		{"seo.verification.google", strings.Repeat("a", 44), false},
		{"seo.verification.bing", strings.Repeat("A", 32), true},
		{"seo.verification.bing", strings.Repeat("g", 32), false},
		{"seo.verification.yandex", strings.Repeat("a", 32), true},
		{"seo.verification.yandex", strings.Repeat("A", 32), false},
		{"seo.verification.baidu", strings.Repeat("A", 32), true},
		{"seo.verification.facebook", strings.Repeat("a", 64), true},
		{"seo.verification.facebook", strings.Repeat("A", 64), false},
		{"seo.verification.custom", validTags, true},
		{"seo.verification.custom", []any{map[string]any{"name": "bad name", "content": "code"}}, false},
		{"seo.verification.custom", []any{map[string]any{"name": "tag", "property": "fb:app_id", "content": "code"}}, false},
		{"seo.verification.custom", []any{map[string]any{"name": "tag", "content": strings.Repeat("x", 257)}}, false},
		{"i18n.available_languages", []any{"en", "es", "fr", "de", "it", "ar"}, true},
		{"i18n.available_languages", []any{"en", "es", "fr", "de", "it"}, false},
		{"i18n.available_languages", []any{"en", "es", "fr", "de", "it", "ar", "zz"}, false},
		{"i18n.available_languages", []any{"en", "en", "es", "fr", "de", "it", "ar"}, false},
	} {
		if got := validConfigValue(test.path, test.value, defaults); got != test.valid {
			t.Errorf("validConfigValue(%q, %#v) = %t, want %t", test.path, test.value, got, test.valid)
		}
	}
}

func TestSSLEnabledAcceptsAutoAndBooleanFileValues(t *testing.T) {
	for _, test := range []struct {
		name  string
		value string
		want  any
	}{
		{name: "auto", value: "auto", want: "auto"},
		{name: "enabled", value: "true", want: true},
		{name: "disabled", value: "false", want: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			writeConfig(t, filepath.Join(dir, "server.yml"), "ssl:\n  enabled: "+test.value+"\n")
			settings, err := LoadFiles(dir, Defaults())
			if err != nil {
				t.Fatal(err)
			}
			got := settings["ssl"].(map[string]any)["enabled"]
			if got != test.want {
				t.Fatalf("ssl.enabled = %#v, want %#v", got, test.want)
			}
		})
	}
}

func TestInvalidStructuredConfigurationValuesFallThroughToLowerLayer(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, filepath.Join(dir, "server.yml"), `maps:
  provider: custom
scheduler:
  timezone: UTC
notify:
  email:
    events: [startup, shutdown]
  disk_low:
    threshold: 5
compliance:
  standards: [gdpr]
seo:
  title_separator: " | "
  canonical_url: https://canonical.example
  twitter:
    card: summary
  meta_tags:
    x-base: base
  verification:
    custom:
      - name: base-check
        content: base
branding:
  content:
    about:
      format: txt
    header:
      format: html
i18n:
  available_languages: [en, es, fr, de, it, ar]
compression:
  level: 5
backup:
  retention:
    daily: 7
    weekly: 4
    monthly: 3
    yearly: 2
    max_size: 20%
`)
	writeConfig(t, filepath.Join(dir, "server.d", "10-invalid.yml"), `maps:
  provider: unsupported
scheduler:
  timezone: Mars/Olympus
notify:
  email:
    events: [self_healing_exhausted]
  disk_low:
    threshold: 101
compliance:
  standards: [gdpr, unknown]
seo:
  title_separator: too-long-title-separator
  canonical_url: https://user@canonical.example/path
  twitter:
    card: player
  meta_tags:
    "Bad Name": ignored
  verification:
    custom:
      - name: "bad name"
        content: invalid
branding:
  content:
    about:
      format: json
    header:
      format: md
i18n:
  available_languages: [en, es, fr, de, it]
compression:
  level: 10
backup:
  retention:
    daily: 0
    weekly: 53
    monthly: 13
    yearly: 11
    max_size: unlimited
`)
	values, err := LoadFiles(dir, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{
		"maps.provider": "custom", "scheduler.timezone": "UTC", "seo.title_separator": " | ",
		"seo.canonical_url": "https://canonical.example", "seo.twitter.card": "summary",
	} {
		if got := values.String(path, ""); got != want {
			t.Errorf("%s = %q, want lower-layer value %q", path, got, want)
		}
	}
	if got := values.Int("notify.disk_low.threshold", -1); got != 5 {
		t.Errorf("notify.disk_low.threshold = %d, want lower-layer value 5", got)
	}
	for path, want := range map[string]int{
		"compression.level": 5, "backup.retention.daily": 7,
		"backup.retention.weekly": 4, "backup.retention.monthly": 3,
		"backup.retention.yearly": 2,
	} {
		if got := values.Int(path, -1); got != want {
			t.Errorf("%s = %d, want lower-layer value %d", path, got, want)
		}
	}
	if got := values.String("backup.retention.max_size", ""); got != "20%" {
		t.Errorf("backup.retention.max_size = %q, want lower-layer value %q", got, "20%")
	}
	if got := values.String("branding.content.about.format", ""); got != "txt" {
		t.Errorf("branding.content.about.format = %q, want lower-layer value txt", got)
	}
	if got := values.String("branding.content.header.format", ""); got != "html" {
		t.Errorf("branding.content.header.format = %q, want lower-layer value html", got)
	}
	if events := values["notify"].(map[string]any)["email"].(map[string]any)["events"].([]any); !reflect.DeepEqual(events, []any{"startup", "shutdown"}) {
		t.Errorf("notify.email.events = %#v, want lower-layer event list", events)
	}
	if standards := values["compliance"].(map[string]any)["standards"].([]any); !reflect.DeepEqual(standards, []any{"gdpr"}) {
		t.Errorf("compliance.standards = %#v, want lower-layer standard list", standards)
	}
	if got := values.String("seo.meta_tags.x-base", ""); got != "base" {
		t.Errorf("seo.meta_tags.x-base = %q, want lower-layer value base", got)
	}
	verification := values["seo"].(map[string]any)["verification"].(map[string]any)
	customTags, ok := verification["custom"].([]any)
	if !ok {
		t.Fatalf("seo.verification.custom = %#v, want list", verification["custom"])
	}
	customTag, tagOK := map[string]any(nil), false
	if len(customTags) == 1 {
		customTag, tagOK = customTags[0].(map[string]any)
	}
	if !tagOK || customTag["name"] != "base-check" {
		t.Errorf("seo.verification.custom = %#v, want lower-layer custom tag", customTags)
	}
	if got := values.String("i18n.default_language", ""); got != "en" {
		t.Errorf("i18n.default_language = %q, want default en", got)
	}
	languages, ok := values["i18n"].(map[string]any)["available_languages"].([]any)
	if !ok {
		t.Fatalf("i18n.available_languages = %#v, want list", values["i18n"].(map[string]any)["available_languages"])
	}
	if !reflect.DeepEqual(languages, []any{"en", "es", "fr", "de", "it", "ar"}) {
		t.Errorf("i18n.available_languages = %#v, want required language list", languages)
	}
}

func TestLoadMergesFilesInPrecedenceOrder(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, filepath.Join(dir, "server.yml"), "server:\n  address: 127.0.0.1\n  port: 6000\nweb:\n  robots:\n    deny: [one, two]\n")
	writeConfig(t, filepath.Join(dir, "server.d", "20-web.yml"), "server:\n  port: 6200\nweb:\n  robots:\n    deny: [three]\n")
	writeConfig(t, filepath.Join(dir, "server.d", "10-web.yml"), "server:\n  port: 6100\nweb:\n  hsts:\n    include_subdomains: false\n    preload: false\n")
	writeConfig(t, filepath.Join(dir, "secrets.yml"), "server:\n  operator_token: secret-token\n")

	settings, err := LoadFiles(dir, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	if got := settings.Int("server.port", 0); got != 6200 {
		t.Fatalf("server.port = %d, want highest drop-in value 6200", got)
	}
	if got := settings.String("server.operator_token", ""); got != "secret-token" {
		t.Fatalf("server.operator_token = %q, want credential from secrets.yml", got)
	}
	if got := settings.String("server.address", ""); got != "127.0.0.1" {
		t.Fatalf("server.address = %q", got)
	}
	if value, ok := settings["web"].(map[string]any)["hsts"].(map[string]any)["include_subdomains"].(bool); !ok || value {
		t.Fatal("earlier drop-in map key was not preserved")
	}
	denied := settings["web"].(map[string]any)["robots"].(map[string]any)["deny"].([]any)
	if len(denied) != 1 || denied[0] != "three" {
		t.Fatalf("web.robots.deny = %#v, want replaced list [three]", denied)
	}
}

func TestLoadIgnoresUnknownConfigurationKeys(t *testing.T) {
	dir := t.TempDir()
	original := "# Keep the root comment.\nserver:\n  # Keep the listener comment.\n  port: 6100\n  misspelled_port: 6200 # Keep the inline comment.\n  # Keep the address comment.\n  address: 127.0.0.1\n  token: old-token\n  baseurl: /old\n  pid: false\nssl:\n  letsencrypt:\n    dns_provider: old-provider\n    dns_credentials:\n      OLD_TOKEN: old-secret\nunknown_section:\n  enabled: true # Keep the section comment.\n"
	writeConfig(t, filepath.Join(dir, "server.yml"), original)

	settings, err := LoadFiles(dir, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	if got := settings.Int("server.port", 0); got != 6100 {
		t.Fatalf("server.port = %d, want known value 6100", got)
	}
	if token := settings.String("server.operator_token", ""); token == "old-token" || !validServerToken(token) {
		t.Fatal("old operator-token key was accepted instead of generating a current token")
	}
	if got := settings.String("server.base_path", ""); got != "/" {
		t.Fatalf("old base URL key changed server.base_path: %q", got)
	}
	if !settings.Bool("server.pid_file", false) {
		t.Fatal("old PID key changed server.pid_file")
	}
	if got := settings.String("ssl.letsencrypt.dns.provider", ""); got != "" {
		t.Fatalf("old DNS provider key was accepted: %q", got)
	}
	if _, exists := settings["unknown_section"]; exists {
		t.Fatal("unknown top-level configuration section was loaded")
	}
	if _, exists := settings["server"].(map[string]any)["misspelled_port"]; exists {
		t.Fatal("unknown nested configuration key was loaded")
	}
	contents, err := os.ReadFile(filepath.Join(dir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, unknown := range []string{"misspelled_port", "token: old-token", "baseurl", "pid: false", "dns_provider", "dns_credentials", "unknown_section"} {
		if strings.Contains(string(contents), unknown) {
			t.Fatalf("unknown configuration key %q remains in server.yml: %s", unknown, contents)
		}
	}
	for _, comment := range []string{"# Keep the root comment.", "# Keep the listener comment.", "# Keep the inline comment.", "# Keep the address comment.", "# Keep the section comment."} {
		if !strings.Contains(string(contents), comment) {
			t.Errorf("unknown-key cleanup removed comment %q: %s", comment, contents)
		}
	}
	backup, err := os.ReadFile(filepath.Join(dir, "server.yml.bak"))
	if err != nil || string(backup) != original {
		t.Fatalf("unknown-key backup = %q, %v", backup, err)
	}
}

func TestLoadSkipsValidationForShadowedFileValues(t *testing.T) {
	directory := t.TempDir()
	writeConfig(t, filepath.Join(directory, "server.yml"), "server:\n  port: 0\n  port: 1\ndictd:\n  port: 0\n  port: 1\n")
	manager, err := NewManager(directory, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	manager.SetShadowedKeys("server.port", "dictd.port")
	previousOutput := log.Writer()
	var output bytes.Buffer
	log.SetOutput(&output)
	defer log.SetOutput(previousOutput)
	settings, err := manager.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got, want := settings.String("server.port", ""), Defaults().String("server.port", ""); got != want {
		t.Fatalf("shadowed server.port = %q, want lower-layer default %q", got, want)
	}
	if got, want := settings.Int("dictd.port", 0), Defaults().Int("dictd.port", 0); got != want {
		t.Fatalf("shadowed dictd.port = %d, want lower-layer default %d", got, want)
	}
	if strings.Contains(output.String(), "invalid configuration value server.port") {
		t.Fatalf("shadowed server.port emitted a validation warning: %s", output.String())
	}
	if strings.Contains(output.String(), "invalid configuration value dictd.port") || strings.Contains(output.String(), "duplicate configuration key dictd.port") {
		t.Fatalf("shadowed dictd.port emitted a validation warning: %s", output.String())
	}
	if err := manager.Set("server.port", "8081"); err == nil || !strings.Contains(err.Error(), "overridden by a per-start value") {
		t.Fatalf("setting shadowed server.port returned %v", err)
	}
	if err := manager.Set("dictd.port", 8081); err == nil || !strings.Contains(err.Error(), "overridden by a per-start value") {
		t.Fatalf("setting shadowed dictd.port returned %v", err)
	}
}

func TestConfigurationKeyReferenceMatchesDefaultsAndOperatorGuide(t *testing.T) {
	ai, err := os.ReadFile(filepath.Join("..", "..", "AI.md"))
	if err != nil {
		t.Fatal(err)
	}
	docs, err := os.ReadFile(filepath.Join("..", "..", "docs", "configuration.md"))
	if err != nil {
		t.Fatal(err)
	}
	idea, err := os.ReadFile(filepath.Join("..", "..", "IDEA.md"))
	if err != nil {
		t.Fatal(err)
	}
	aiKeys, err := configurationReferenceKeys(string(ai), "### Configuration Key Reference", "### server.yml Examples")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(ai), "A task `scheduler.{id}` has exactly the keys `enabled`, `schedule`, `retry_on_fail`, `retry_delay` and `timeout`") {
		aiKeys["scheduler.{id}.timeout"] = struct{}{}
	}

	docKeys, err := configurationReferenceKeys(string(docs), "## Complete configuration key reference", "## Permissions and reload")
	if err != nil {
		t.Fatal(err)
	}
	ideaKeys := projectConfigurationKeys(string(idea))
	defaults := map[string]any(Defaults())
	missingDefaults := make([]string, 0)
	for key := range aiKeys {
		if strings.ContainsAny(key, "{}*") {
			continue
		}
		if _, exists := rootDefaultsAt(defaults, key); !exists && !isSecretConfigKey(key, "") {
			missingDefaults = append(missingDefaults, key)
		}
		if _, documented := docKeys[key]; !documented && !configurationKeyCovered(key, docKeys) {
			t.Errorf("AI.md configuration key %q is missing from docs/configuration.md", key)
		}
	}
	for key := range docKeys {
		if _, specified := aiKeys[key]; !specified && !configurationKeyCovered(key, aiKeys) && !configurationKeyCovered(key, ideaKeys) && !knownTemplateKeyOmission(key) {
			t.Errorf("docs/configuration.md key %q is absent from the AI.md reference", key)
		}
		if strings.ContainsAny(key, "{}*") {
			continue
		}
		if _, exists := rootDefaultsAt(defaults, key); !exists && !isSecretConfigKey(key, "") {
			t.Errorf("documented configuration key %q has no runtime default", key)
		}
	}
	if len(missingDefaults) > 0 {
		sort.Strings(missingDefaults)
		t.Errorf("AI.md configuration keys have no default or secret rule: %s", strings.Join(missingDefaults, ", "))
	}
}

func TestCanonicalConfigurationKeysDriveRuntimeSettings(t *testing.T) {
	directory := t.TempDir()
	writeConfig(t, filepath.Join(directory, "server.yml"), `server:
  base_path: /dictionary
db:
  user: operator
logging:
  compress: false
metric:
  enabled: false
page:
  contact:
    captcha:
      provider: recaptcha
`)
	manager, err := NewManager(directory, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	settings, err := manager.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got := settings.String("server.base_path", ""); got != "/dictionary" {
		t.Errorf("server.base_path runtime value = %q", got)
	}
	if got := settings.String("db.user", ""); got != "operator" {
		t.Errorf("db.user runtime value = %q", got)
	}
	if settings.Bool("logging.compress", true) {
		t.Error("logging.compress runtime value remained enabled")
	}
	if settings.Bool("metric.enabled", true) {
		t.Error("metric.enabled runtime value remained enabled")
	}
	if got := settings.String("page.contact.captcha.provider", ""); got != "recaptcha" {
		t.Errorf("page.contact.captcha.provider = %q", got)
	}
}

func TestCanonicalSecretConfigurationKeysAreClassified(t *testing.T) {
	for _, path := range []string{
		"server.operator_token", "db.cache.password", "notify.email.smtp.password",
		"security.encryption_key_version",
		"page.contact.captcha.secret_key", "metric.prometheus.token", "metric.grafana.token",
		"metric.loki.password", "metric.loki.push_token", "metric.loki.status_token",
	} {
		if !isSecretConfigKey(path, "secret-value") {
			t.Errorf("%s was not classified as a secret", path)
		}
	}
	if isSecretConfigKey("ssl.letsencrypt.dns.credentials.DNSUPDATE_TSIG_FILE", "path") {
		t.Error("DNSUPDATE_TSIG_FILE was classified as a credential")
	}
}

func TestExplicitConfigurationBounds(t *testing.T) {
	for _, test := range []struct {
		path  string
		value any
		valid bool
	}{
		{"compression.level", 1, true},
		{"compression.level", 9, true},
		{"compression.level", 0, true},
		{"compression.level", 10, false},
		{"domains.max", 0, true},
		{"domains.max", 50, true},
		{"domains.max", -1, false},
	} {
		if got := validConfigValue(test.path, test.value, nil); got != test.valid {
			t.Errorf("validConfigValue(%q, %#v) = %t, want %t", test.path, test.value, got, test.valid)
		}
	}
}

func projectConfigurationKeys(markdown string) map[string]struct{} {
	start := strings.Index(markdown, "## Business logic")
	if start < 0 {
		return map[string]struct{}{}
	}
	section := markdown[start:]
	if end := strings.Index(section[len("## Business logic"):], "\n## "); end >= 0 {
		section = section[:len("## Business logic")+end]
	}
	keyPattern := regexp.MustCompile(`\b[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)+\b`)
	keys := make(map[string]struct{})
	for _, key := range keyPattern.FindAllString(section, -1) {
		keys[key] = struct{}{}
	}
	return keys
}

func knownTemplateKeyOmission(key string) bool {
	switch key {
	case "web.csp.directives.*", "contact.general.name":
		return true
	default:
		return false
	}
}

func TestProtocolLogConfigurationDefaultsAndValidation(t *testing.T) {
	defaults := Defaults()
	if got := defaults.String("logging.protocol.dict.access.file", ""); got != "dict-access.log" {
		t.Fatalf("DICT access log file = %q, want dict-access.log", got)
	}
	if got := defaults.String("logging.protocol.dict.error.file", ""); got != "dict-error.log" {
		t.Fatalf("DICT error log file = %q, want dict-error.log", got)
	}
	for _, path := range []string{"logging.protocol.dict.access.format", "logging.protocol.dict.error.format"} {
		if got := defaults.String(path, ""); got != "json" {
			t.Errorf("%s = %q, want json", path, got)
		}
		if !validConfigValue(path, "json", map[string]any(defaults)) || validConfigValue(path, "text", map[string]any(defaults)) {
			t.Errorf("%s must accept only the declared JSON Lines format", path)
		}
	}
	for _, path := range []string{"logging.protocol.dict.access.file", "logging.protocol.dict.error.file"} {
		for _, test := range []struct {
			value string
			valid bool
		}{{"dict.log", true}, {"../dict.log", false}, {"dict/log", false}, {"", false}, {"bad\nname.log", false}} {
			if got := validConfigValue(path, test.value, map[string]any(defaults)); got != test.valid {
				t.Errorf("validConfigValue(%q, %q) = %t, want %t", path, test.value, got, test.valid)
			}
		}
	}
	for _, format := range []string{"apache", "apache_common", "nginx", "json", "custom"} {
		if !validConfigValue("logging.access_log.format", format, map[string]any(defaults)) {
			t.Errorf("logging.access_log.format rejects spec format %q", format)
		}
	}
}

func configurationKeyCovered(key string, inventory map[string]struct{}) bool {
	keyParts := strings.Split(key, ".")
	for pattern := range inventory {
		patternParts := strings.Split(pattern, ".")
		if len(patternParts) != len(keyParts) {
			continue
		}
		matches := true
		for index, part := range patternParts {
			if part == "*" || keyParts[index] == "*" || len(part) >= 2 && part[0] == '{' && part[len(part)-1] == '}' {
				continue
			}
			if part != keyParts[index] {
				matches = false
				break
			}
		}
		if matches {
			return true
		}
	}
	return false
}

func configurationReferenceKeys(markdown, heading, endHeading string) (map[string]struct{}, error) {
	start := strings.Index(markdown, heading)
	if start < 0 {
		return nil, fmt.Errorf("section %q is missing", heading)
	}
	end := strings.Index(markdown[start+len(heading):], endHeading)
	if end < 0 {
		return nil, fmt.Errorf("section %q has no following %q section", heading, endHeading)
	}
	section := markdown[start : start+len(heading)+end]
	if recordedState := strings.Index(section, "\n#### Recorded state "); recordedState >= 0 {
		section = section[:recordedState]
	}
	keys := make(map[string]struct{})
	keyPattern := regexp.MustCompile(`^[a-z][a-z0-9_]*(?:\.(?:[a-z][a-z0-9_]*|\*|\{[a-z][a-z0-9_]*\}))*$`)
	inKeyTable := false
	for _, line := range strings.Split(section, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "|") {
			inKeyTable = false
			continue
		}
		columns := strings.Split(line, "|")
		if len(columns) < 3 {
			inKeyTable = false
			continue
		}
		cell := strings.TrimSpace(columns[1])
		if strings.EqualFold(cell, "Key") {
			inKeyTable = true
			continue
		}
		if !inKeyTable {
			continue
		}
		if len(cell) < 2 || cell[0] != '`' || cell[len(cell)-1] != '`' {
			continue
		}
		key := strings.Trim(cell, "`")
		if keyPattern.MatchString(key) {
			keys[key] = struct{}{}
		}
	}
	return keys, nil
}

func TestConfigurationReferenceKeysReadOnlyConfigurationTables(t *testing.T) {
	markdown := "### Reference\n" +
		"| Protocol | Default | Description |\n" +
		"|---|---|---|\n" +
		"| `Cross-Origin-Opener-Policy` | `unsafe-none` | Header value |\n\n" +
		"| Key | Default | Description |\n" +
		"|---|---|---|\n" +
		"| `web.hsts.enabled` | `true` | Enable HSTS |\n" +
		"| `logging.protocol.{service_id}.{log_id}.*` | varies | Protocol logs |\n\n" +
		"#### Recorded state (written by the server, not settings)\n" +
		"| Key | File | What it records |\n|---|---|---|\n" +
		"| `security.encryption_key_version` | `secrets.yml` | Key version |\n" +
		"| Media type | Route |\n|---|---|\n| `application/json` | `/api` |\n" +
		"### End\n"
	keys, err := configurationReferenceKeys(markdown, "### Reference", "### End")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]struct{}{
		"web.hsts.enabled":                         {},
		"logging.protocol.{service_id}.{log_id}.*": {},
	}
	if !reflect.DeepEqual(keys, want) {
		t.Fatalf("configuration reference keys = %#v, want %#v", keys, want)
	}
}

func TestTorSettingsHaveSpecDefaultsAndLoadFromDropIn(t *testing.T) {
	defaults := Defaults()
	torDefaults, ok := defaults["tor"].(map[string]any)
	if !ok || torDefaults["enabled"] != true || torDefaults["binary"] != "" || torDefaults["publish_address"] != false || torDefaults["contact_email"] != "" {
		t.Fatalf("Tor defaults = %#v", defaults["tor"])
	}
	dir := t.TempDir()
	writeConfig(t, filepath.Join(dir, "server.d", "50-tor.yml"), "tor:\n  enabled: false\n  binary: /usr/bin/tor\n  publish_address: true\n  contact_email: operator@example.test\n  outbound: true\n")
	settings, err := LoadFiles(dir, defaults)
	if err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]any{
		"enabled": false, "binary": "/usr/bin/tor", "publish_address": true,
		"contact_email": "operator@example.test", "outbound": true,
	} {
		got, ok := settings["tor"].(map[string]any)[key]
		if !ok || got != want {
			t.Errorf("tor.%s = %#v, want %#v", key, got, want)
		}
	}
}

func TestDatabaseConnectionAndMirrorDefaultsMatchAI(t *testing.T) {
	values := Values(Defaults())
	if got := values.String("db.driver", ""); got != "sqlite" {
		t.Fatalf("db.driver = %q, want sqlite", got)
	}
	if got := values.String("db.host", ""); got != "localhost" {
		t.Fatalf("db.host = %q, want localhost", got)
	}
	if got := values.String("db.name", ""); got != "dict" {
		t.Fatalf("db.name = %q, want dict", got)
	}
	if got := values.String("db.user", ""); got != "dict" {
		t.Fatalf("db.username = %q, want dict", got)
	}
	if got := values.Int("db.pool.max_open", 0); got != 25 {
		t.Fatalf("db.pool.max_open = %d, want 25", got)
	}
	if got := values.Int("db.pool.max_idle", 0); got != 5 {
		t.Fatalf("db.pool.max_idle = %d, want 5", got)
	}
	if got := values.String("db.pool.max_lifetime", ""); got != "5m" {
		t.Fatalf("db.pool.max_lifetime = %q, want 5m", got)
	}
	if got := values.String("db.pool.max_idle_time", ""); got != "1m" {
		t.Fatalf("db.pool.max_idle_time = %q, want 1m", got)
	}
}

func TestDatabaseConfigurationValidationAcceptsRemoteDriversAndBoundsPool(t *testing.T) {
	for _, driver := range []string{"sqlite", "libsql", "postgres", "mysql", "mariadb", "mssql"} {
		if !validConfigValue("db.driver", driver, nil) {
			t.Errorf("valid database driver %q was rejected", driver)
		}
	}
	if validConfigValue("db.driver", "mongodb", nil) {
		t.Fatal("unsupported database driver was accepted")
	}
	for _, test := range []struct {
		key   string
		value any
		valid bool
	}{
		{"db.port", "", true},
		{"db.port", 5432, true},
		{"db.port", 65536, false},
		{"db.pool.max_idle", 0, true},
		{"db.pool.max_idle", -1, false},
		{"db.pool.max_idle", 10001, false},
		{"db.cache.sync_interval", "30s", true},
		{"db.cache.sync_interval", "0s", false},
		{"db.cache.max_age", "1h", true},
		{"db.cache.max_age", "invalid", false},
		{"db.tls.mode", "verify-full", true},
		{"db.tls.mode", "unsafe", false},
	} {
		if got := validConfigValue(test.key, test.value, nil); got != test.valid {
			t.Errorf("validConfigValue(%q, %#v) = %t, want %t", test.key, test.value, got, test.valid)
		}
	}
}

func TestDNSCredentialsMoveToSecretsEncryptedAndLoadInMemory(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, filepath.Join(dir, "server.yml"), "ssl:\n  letsencrypt:\n    dns:\n      provider: cloudflare\n      credentials:\n        CF_DNS_API_TOKEN: test-dns-secret\n        DNSUPDATE_TSIG_FILE: /run/secrets/dns.conf\n")
	manager, err := NewManager(dir, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	settings, err := manager.Load()
	if err != nil {
		t.Fatal(err)
	}
	credentials, ok := Values(settings).value("ssl.letsencrypt.dns.credentials")
	if !ok {
		t.Fatal("DNS credentials missing from loaded settings")
	}
	loaded := credentials.(map[string]any)
	if loaded["CF_DNS_API_TOKEN"] != "test-dns-secret" || loaded["DNSUPDATE_TSIG_FILE"] != "/run/secrets/dns.conf" {
		t.Fatalf("loaded credentials = %#v", loaded)
	}
	secretBytes, err := os.ReadFile(filepath.Join(dir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	secretText := string(secretBytes)
	if strings.Contains(secretText, "test-dns-secret") || !strings.Contains(secretText, "enc:v1:") {
		t.Fatalf("DNS credentials are not encrypted at rest: %s", secretText)
	}
	serverBytes, err := os.ReadFile(filepath.Join(dir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(serverBytes), "CF_DNS_API_TOKEN") || !strings.Contains(string(serverBytes), "DNSUPDATE_TSIG_FILE") {
		t.Fatalf("server.yml did not retain only the non-secret key file path: %s", serverBytes)
	}
	reloaded, err := manager.Load()
	if err != nil {
		t.Fatal(err)
	}
	reloadedCredentials, _ := Values(reloaded).value("ssl.letsencrypt.dns.credentials")
	if got := reloadedCredentials.(map[string]any)["CF_DNS_API_TOKEN"]; got != "test-dns-secret" {
		t.Fatalf("reloaded credential = %#v", got)
	}
}

func TestBackupPasswordIsEncryptedAtRestAndLoadedInMemory(t *testing.T) {
	directory := t.TempDir()
	writeConfig(t, filepath.Join(directory, "server.yml"), "backup:\n  encryption:\n    password: archive-password\n")
	manager, err := NewManager(directory, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	settings, err := manager.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got := Values(settings).String("backup.encryption.password", ""); got != "archive-password" {
		t.Fatalf("loaded backup password = %q", got)
	}
	secretBytes, err := os.ReadFile(filepath.Join(directory, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(secretBytes), "archive-password") || !strings.Contains(string(secretBytes), "enc:v1:") {
		t.Fatalf("backup password is not encrypted at rest: %s", secretBytes)
	}
	reloaded, err := manager.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got := Values(reloaded).String("backup.encryption.password", ""); got != "archive-password" {
		t.Fatalf("reloaded backup password = %q", got)
	}
}

func TestReportShowsWinningSourceAndMasksSecrets(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, filepath.Join(dir, "server.yml"), "server:\n  port: 6100\n")
	writeConfig(t, filepath.Join(dir, "server.d", "20-port.yml"), "server:\n  port: 6200\n")
	writeConfig(t, filepath.Join(dir, "secrets.yml"), "server:\n  operator_token: adm_0123456789abcdefghijklmnopqrstuv\n")
	manager, err := NewManager(dir, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	settings, err := manager.Load()
	if err != nil {
		t.Fatal(err)
	}
	entries := manager.Report(settings)
	want := map[string]ReportEntry{
		"server.port":           {Key: "server.port", Value: "6200", Source: "20-port.yml"},
		"server.operator_token": {Key: "server.operator_token", Value: "********", Source: "secrets.yml"},
		"server.mode":           {Key: "server.mode", Value: "\"production\"", Source: "default"},
	}
	for _, entry := range entries {
		if expected, ok := want[entry.Key]; ok && entry != expected {
			t.Errorf("report for %s = %#v, want %#v", entry.Key, entry, expected)
		}
	}
	for key := range want {
		found := false
		for _, entry := range entries {
			if entry.Key == key {
				found = true
			}
		}
		if !found {
			t.Errorf("configuration report omitted %s", key)
		}
	}
}

func TestWebhookURLsAndSigningSecretsAreRedactedFromConfigurationViews(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, filepath.Join(dir, "server.yml"), "contact:\n  admin:\n    webhooks_generic: https://hooks.example.test/secret-path\n    webhooks_generic_secret: signing-secret-value\n")
	manager, err := NewManager(dir, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	settings, err := manager.Load()
	if err != nil {
		t.Fatal(err)
	}
	reported := make(map[string]bool, 2)
	for _, entry := range manager.Report(settings) {
		if entry.Key == "contact.admin.webhooks_generic" || entry.Key == "contact.admin.webhooks_generic_secret" {
			reported[entry.Key] = true
			if entry.Value != "********" {
				t.Errorf("configuration report exposed %s: %q", entry.Key, entry.Value)
			}
		}
	}
	for _, key := range []string{"contact.admin.webhooks_generic", "contact.admin.webhooks_generic_secret"} {
		if !reported[key] {
			t.Errorf("configuration report omitted %s", key)
		}
	}
	serverFile, err := os.ReadFile(filepath.Join(dir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(serverFile), "webhooks_generic") {
		t.Fatalf("contact webhook credentials remained in server.yml: %s", serverFile)
	}
	secretFile, err := os.ReadFile(filepath.Join(dir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(secretFile), "webhooks_generic") {
		t.Fatalf("contact webhook credentials were not moved to secrets.yml: %s", secretFile)
	}
	sanitized := settings.Sanitized()
	admin := sanitized["contact"].(map[string]any)["admin"].(map[string]any)
	for _, key := range []string{"webhooks_generic", "webhooks_generic_secret"} {
		if got := admin[key]; got != "xxxxx" {
			t.Errorf("sanitized config exposed contact.admin.%s: %#v", key, got)
		}
	}
}

func TestManagerGeneratesSecretsForConfiguredContactWebhooks(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, filepath.Join(dir, "server.yml"), "contact:\n  admin:\n    webhooks_telegram: https://hooks.example.test/admin\n  general:\n    webhooks_generic: https://hooks.example.test/general\n")
	writeConfig(t, filepath.Join(dir, "secrets.yml"), "server: {}\n")
	manager, err := NewManager(dir, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	settings, err := manager.Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"contact.admin.webhooks_telegram_secret", "contact.general.webhooks_generic_secret"} {
		secret := settings.String(key, "")
		decoded, decodeErr := base64.RawURLEncoding.DecodeString(secret)
		if decodeErr != nil || len(decoded) != 32 {
			t.Errorf("generated %s has %d decoded bytes, error %v", key, len(decoded), decodeErr)
		}
		if source := manager.Sources()[key]; source != "secrets.yml" {
			t.Errorf("generated %s source = %q, want secrets.yml", key, source)
		}
	}
	generated := manager.GeneratedSecretKeys()
	for _, key := range []string{"contact.admin.webhooks_telegram_secret", "contact.general.webhooks_generic_secret"} {
		found := false
		for _, generatedKey := range generated {
			found = found || generatedKey == key
		}
		if !found {
			t.Errorf("generated secret list omits %s: %v", key, generated)
		}
	}
	secretFile, err := os.ReadFile(filepath.Join(dir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(secretFile), "webhooks_telegram_secret") || !strings.Contains(string(secretFile), "webhooks_generic_secret") {
		t.Fatalf("generated webhook secrets were not persisted in secrets.yml: %s", secretFile)
	}
	serverFile, err := os.ReadFile(filepath.Join(dir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(serverFile), "webhooks_telegram:") || strings.Contains(string(serverFile), "webhooks_generic:") {
		t.Fatalf("webhook URLs remained in server.yml: %s", serverFile)
	}
	firstSecrets := settings.String("contact.admin.webhooks_telegram_secret", "")
	settings, err = manager.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got := settings.String("contact.admin.webhooks_telegram_secret", ""); got != firstSecrets {
		t.Fatalf("generated webhook secret changed on reload: got %q, want %q", got, firstSecrets)
	}
	if generated := manager.GeneratedSecretKeys(); len(generated) != 0 {
		t.Fatalf("reload reported newly generated secrets: %v", generated)
	}
}

func TestSetSchedulerEnabledUpdatesWinningDropin(t *testing.T) {
	dir := t.TempDir()
	base := "scheduler:\n  blocklist_update:\n    enabled: true\n"
	dropin := "scheduler:\n  blocklist_update:\n    enabled: false\n"
	writeConfig(t, filepath.Join(dir, "server.yml"), base)
	dropinPath := filepath.Join(dir, "server.d", "50-scheduler.yml")
	writeConfig(t, dropinPath, dropin)
	manager, err := NewManager(dir, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Load(); err != nil {
		t.Fatal(err)
	}
	if err := manager.SetSchedulerEnabled("blocklist_update", true); err != nil {
		t.Fatal(err)
	}
	reloaded, err := manager.Load()
	if err != nil {
		t.Fatal(err)
	}
	if !reloaded.Bool("scheduler.blocklist_update.enabled", false) {
		t.Fatal("scheduler enabled setting did not reload from winning drop-in")
	}
	baseAfter, err := os.ReadFile(filepath.Join(dir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	dropinAfter, err := os.ReadFile(dropinPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(baseAfter) != base || !strings.Contains(string(dropinAfter), "enabled: true") {
		t.Fatalf("configuration source update modified the wrong file: base=%q drop-in=%q", baseAfter, dropinAfter)
	}
}

func TestSetUpdatesWinningSourceAndKeepsComments(t *testing.T) {
	dir := t.TempDir()
	basePath := filepath.Join(dir, "server.yml")
	dropinPath := filepath.Join(dir, "server.d", "30-web.yml")
	const base = "server:\n  base_path: /base\n"
	writeConfig(t, basePath, base)
	writeConfig(t, dropinPath, "server:\n  base_path: /dict # keep operator note\n")
	manager, err := NewManager(dir, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Load(); err != nil {
		t.Fatal(err)
	}
	if err := manager.Set("server.base_path", "/lex"); err != nil {
		t.Fatal(err)
	}
	baseAfter, err := os.ReadFile(basePath)
	if err != nil {
		t.Fatal(err)
	}
	dropinAfter, err := os.ReadFile(dropinPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(baseAfter) != base {
		t.Fatalf("base file changed instead of winning drop-in: %q", baseAfter)
	}
	if !strings.Contains(string(dropinAfter), "base_path: /lex") || !strings.Contains(string(dropinAfter), "# keep operator note") {
		t.Fatalf("winning source value or comment was not preserved: %q", dropinAfter)
	}
}

func TestSetWritesDefaultValueToBaseConfiguration(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	writeConfig(t, path, "server:\n  address: 127.0.0.1\n")
	manager, err := NewManager(dir, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Load(); err != nil {
		t.Fatal(err)
	}
	if err := manager.Set("server.mode", "development"); err != nil {
		t.Fatal(err)
	}
	reloaded, err := manager.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got := reloaded.String("server.mode", ""); got != "development" {
		t.Fatalf("saved defaulted server.mode = %q", got)
	}
	contents, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(contents), "mode: development") {
		t.Fatalf("default-sourced setting was not written to server.yml: %q, error = %v", contents, err)
	}
}

func TestSetWritesThroughTopLevelConfigurationSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(t.TempDir(), "server.yml")
	writeConfig(t, target, "server:\n  base_path: /before\n")
	serverPath := filepath.Join(dir, "server.yml")
	if err := os.Symlink(target, serverPath); err != nil {
		t.Skipf("symlink creation unavailable: %v", err)
	}
	manager, err := NewManager(dir, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Load(); err != nil {
		t.Fatal(err)
	}
	if err := manager.Set("server.base_path", "/after"); err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(target)
	if err != nil || !strings.Contains(string(contents), "base_path: /after") {
		t.Fatalf("top-level symlink target was not updated: contents = %q, error = %v", contents, err)
	}
	if info, err := os.Lstat(serverPath); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("top-level config symlink was replaced: info = %v, error = %v", info, err)
	}
}

func TestSetRefusesReadOnlySource(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yml")
	writeConfig(t, path, "server:\n  base_path: /dict\n")
	manager, err := NewManager(dir, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Load(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0400); err != nil {
		t.Fatal(err)
	}
	if err := manager.Set("server.base_path", "/other"); err == nil || !strings.Contains(err.Error(), "read-only") {
		t.Fatalf("write to read-only config source returned %v", err)
	}
	contents, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(contents), "base_path: /dict") {
		t.Fatalf("read-only config source changed: %q, error = %v", contents, err)
	}
}

func TestSetRefusesSymlinkedDropinSource(t *testing.T) {
	dir := t.TempDir()
	serverDir := filepath.Join(dir, "server.d")
	if err := os.Mkdir(serverDir, 0700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "web.yml")
	const contents = "server:\n  base_path: /dict\n"
	writeConfig(t, target, contents)
	link := filepath.Join(serverDir, "20-web.yml")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink creation unavailable: %v", err)
	}
	manager, err := NewManager(dir, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Load(); err != nil {
		t.Fatal(err)
	}
	if err := manager.Set("server.base_path", "/other"); err == nil || !strings.Contains(err.Error(), "read-only through a symlink") {
		t.Fatalf("write to symlinked drop-in source returned %v", err)
	}
	if got, err := os.ReadFile(target); err != nil || string(got) != contents {
		t.Fatalf("symlink target changed: contents = %q, error = %v", got, err)
	}
	if info, err := os.Lstat(link); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("drop-in symlink was replaced: info = %v, error = %v", info, err)
	}
}

func TestSetWritesCredentialsOnlyToSecretsFile(t *testing.T) {
	dir := t.TempDir()
	serverPath := filepath.Join(dir, "server.yml")
	secretsPath := filepath.Join(dir, "secrets.yml")
	const serverConfig = "db:\n  driver: libsql\n  url: libsql://db.example\n"
	writeConfig(t, serverPath, serverConfig)
	writeConfig(t, secretsPath, "# Preserve secret note.\ndb:\n  token: old-token\nother:\n  value: retained\n")
	manager, err := NewManager(dir, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	settings, err := manager.Load()
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.Set("db.token", "new-token"); err != nil {
		t.Fatal(err)
	}
	serverAfter, err := os.ReadFile(serverPath)
	if err != nil || string(serverAfter) != serverConfig {
		t.Fatalf("credential write changed server.yml: %q, error = %v", serverAfter, err)
	}
	secretAfter, err := os.ReadFile(secretsPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"# Preserve secret note.", "token: new-token", "value: retained"} {
		if !strings.Contains(string(secretAfter), expected) {
			t.Fatalf("credential write lost %q: %s", expected, secretAfter)
		}
	}
	if settings.String("db.token", "") != "old-token" {
		t.Fatal("Set unexpectedly mutated the caller's loaded settings")
	}
}

func TestSetRefusesRecordedEncryptionKeyVersion(t *testing.T) {
	dir := t.TempDir()
	manager, err := NewManager(dir, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.Set("security.encryption_key_version", 2); err == nil {
		t.Fatal("Set accepted recorded encryption key state")
	}
	if _, err := os.Stat(filepath.Join(dir, "secrets.yml")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("refused state write created secrets.yml: %v", err)
	}
}

func TestSecretWritersRefuseReadOnlyFiles(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows read-only behavior is enforced by the file ACL")
	}
	for _, test := range []struct {
		name  string
		write func(string) error
	}{
		{
			name: "configuration value",
			write: func(path string) error {
				return writeSecretConfigValue(path, "db.token", "replacement")
			},
		},
		{
			name: "operator token",
			write: func(path string) error {
				return writeSecretToken(path, "adm_0123456789abcdefghijklmnopqrstuv")
			},
		},
		{
			name: "encryption key",
			write: func(path string) error {
				return writeSecretEncryptionKey(path, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "secrets.yml")
			const original = "# Keep this read-only secret file.\nserver: {}\n"
			writeConfig(t, path, original)
			if err := os.Chmod(path, 0400); err != nil {
				t.Fatal(err)
			}
			if err := test.write(path); err == nil || !strings.Contains(err.Error(), "read-only") {
				t.Fatalf("secret write error = %v, want read-only refusal", err)
			}
			contents, err := os.ReadFile(path)
			if err != nil || string(contents) != original {
				t.Fatalf("read-only secrets file changed: contents = %q, error = %v", contents, err)
			}
		})
	}
}

func TestCredentialValuesMoveFromBaseConfigToSecrets(t *testing.T) {
	dir := t.TempDir()
	serverPath := filepath.Join(dir, "server.yml")
	secretsPath := filepath.Join(dir, "secrets.yml")
	const base = "# Keep operator note.\nnotify:\n  email:\n    smtp:\n      password: mail-secret\ndb:\n  url: libsql://user:original-db-secret@db.example\n  cache:\n    password: cache-secret\n"
	const secrets = "# Keep secrets note.\ndb:\n  url: libsql://current-user:current-db-secret@db.example\n"
	writeConfig(t, serverPath, base)
	writeConfig(t, secretsPath, secrets)
	dropinPath := filepath.Join(dir, "server.d", "50-mail.yml")
	writeConfig(t, dropinPath, "notify:\n  email:\n    smtp:\n      password: higher-layer-mail-secret\n")

	settings, err := LoadFiles(dir, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	if got := settings.String("db.url", ""); got != "libsql://current-user:current-db-secret@db.example" {
		t.Fatalf("canonical secrets value lost precedence: %q", got)
	}
	if got := settings.String("notify.email.smtp.password", ""); got != "higher-layer-mail-secret" {
		t.Fatalf("SMTP credential = %q", got)
	}
	if got := settings.String("db.cache.password", ""); got != "cache-secret" {
		t.Fatalf("cache credential = %q", got)
	}
	serverAfter, err := os.ReadFile(serverPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(serverAfter), "mail-secret") || strings.Contains(string(serverAfter), "original-db-secret") || strings.Contains(string(serverAfter), "cache-secret") {
		t.Fatalf("credentials remain in server.yml: %s", serverAfter)
	}
	backup, err := os.ReadFile(serverPath + ".bak")
	if err != nil || string(backup) != base {
		t.Fatalf("credential placement backup = %q, error = %v", backup, err)
	}
	dropinAfter, err := os.ReadFile(dropinPath)
	if err != nil || strings.Contains(string(dropinAfter), "higher-layer-mail-secret") {
		t.Fatalf("drop-in credential was not moved: %q, error = %v", dropinAfter, err)
	}
	secretAfter, err := os.ReadFile(secretsPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"# Keep secrets note.", "current-db-secret", "higher-layer-mail-secret", "cache-secret"} {
		if !strings.Contains(string(secretAfter), expected) {
			t.Fatalf("secrets.yml lost %q: %s", expected, secretAfter)
		}
	}
}

func TestCORSAndProxyConfigurationDefaultsAndValidation(t *testing.T) {
	defaults := Defaults()
	if !Values(defaults).Bool("page.contact.enabled", false) {
		t.Fatal("page.contact.enabled default = false, want true")
	}
	if !Values(defaults).Bool("server.pid_file", false) {
		t.Fatal("server.pid_file default = false, want true")
	}
	if _, ok := defaults["server"].(map[string]any)["pidfile"]; ok {
		t.Fatal("legacy server.pidfile must not be a built-in default")
	}
	if got := Values(defaults).String("web.cors", ""); got != "*" {
		t.Fatalf("web.cors default = %q, want wildcard", got)
	}
	if got := Values(defaults).String("proxy.ip_header", ""); got != "auto" {
		t.Fatalf("proxy.ip_header default = %q, want auto", got)
	}
	valid := []string{"", "*", "fqdn", "remote", "fqdn,remote,https://app.example.com", "http://localhost:8080"}
	for _, value := range valid {
		if !validConfigValue("web.cors", value, map[string]any(defaults)) {
			t.Errorf("valid web.cors value %q was rejected", value)
		}
	}
	invalid := []string{"*,https://app.example.com", "https://*.example.com", "https://app.example.com/path", "https://user:pass@example.com", "https://app.example.com,,https://other.example"}
	for _, value := range invalid {
		if validConfigValue("web.cors", value, map[string]any(defaults)) {
			t.Errorf("invalid web.cors value %q was accepted", value)
		}
	}
	for _, value := range []any{"127.0.0.1", "192.0.2.0/24", "2001:db8::/32"} {
		if !validConfigValue("proxy.trusted", []any{value}, map[string]any(defaults)) {
			t.Errorf("valid proxy.trusted entry %#v was rejected", value)
		}
	}
	for _, value := range []any{"proxy.example", "", 42} {
		if validConfigValue("proxy.trusted", []any{value}, map[string]any(defaults)) {
			t.Errorf("invalid proxy.trusted entry %#v was accepted", value)
		}
	}
	for _, test := range []struct {
		path  string
		value any
		valid bool
	}{{"security.reports.retention", "1d", true}, {"security.reports.retention", "365d", true}, {"security.reports.retention", "2mo", true}, {"security.reports.retention", "1Y", true}, {"security.reports.retention", "0d", false}, {"security.reports.retention", "-1d", false}, {"security.reports.retention", "2900001d", false}} {
		if got := validConfigValue(test.path, test.value, map[string]any(defaults)); got != test.valid {
			t.Errorf("validConfigValue(%q, %#v) = %t, want %t", test.path, test.value, got, test.valid)
		}
	}
}

func TestCLIBinaryDownloadConfigurationDefaults(t *testing.T) {
	values := Values(Defaults())
	if values.String("update.branch", "") != "stable" || values.Bool("update.auto_install", true) || values.Int("update.defer", -1) != 0 {
		t.Fatal("server update defaults do not match AI.md")
	}
	if _, exists := rootDefaultsAt(map[string]any(values), "cli.binary_download.dir"); exists {
		t.Fatal("CLI binary download directory is not a configuration key")
	}
	if values.Bool("cli.binary_download.require_auth", true) {
		t.Fatal("CLI binary downloads must be public by default")
	}
	if got := values.String("update.min_version.cli", "missing"); got != "" {
		t.Fatalf("CLI minimum version default = %q, want empty", got)
	}
}
func TestUpdateConfigurationValidationMatchesAI(t *testing.T) {
	defaults := map[string]any(Defaults())
	for _, test := range []struct {
		path  string
		value any
		valid bool
	}{
		{"update.branch", "stable", true}, {"update.branch", "beta", true}, {"update.branch", "devel", true}, {"update.branch", "daily", true}, {"update.branch", "rolling", true}, {"update.branch", "dev", true}, {"update.branch", "development", true}, {"update.branch", "nightly", false},
		{"update.auto_install", true, true}, {"update.auto_install", "true", false},
		{"update.defer", 0, true}, {"update.defer", 365, true}, {"update.defer", -1, false}, {"update.defer", 366, false},
	} {
		if got := validConfigValue(test.path, test.value, defaults); got != test.valid {
			t.Errorf("validConfigValue(%q, %#v) = %t, want %t", test.path, test.value, got, test.valid)
		}
	}
}

func TestFooterBodyConfigurationSupportsLocalizedHTML(t *testing.T) {
	directory := t.TempDir()
	writeConfig(t, filepath.Join(directory, "server.yml"), "branding:\n  content:\n      footer:\n        format: html\n        body:\n          default: '<p>Default</p>'\n          fr: '<p>Bonjour</p>'\n")
	values, err := LoadFiles(directory, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	if got := values.String("branding.content.footer.format", ""); got != "html" {
		t.Fatalf("footer format = %q, want html", got)
	}
	body := values.StringMap("branding.content.footer.body")
	if !reflect.DeepEqual(body, map[string]string{"default": "<p>Default</p>", "fr": "<p>Bonjour</p>"}) {
		t.Fatalf("localized footer body = %#v", body)
	}
	body["fr"] = "changed"
	if got := values.StringMap("branding.content.footer.body")["fr"]; got != "<p>Bonjour</p>" {
		t.Fatalf("StringMap result mutated source configuration: %q", got)
	}
}

func TestHSTSConfigurationDefaultsAndValidation(t *testing.T) {
	defaults := Defaults()
	if got := Values(defaults).String("web.hsts.max_age", ""); got != "2y" || !Values(defaults).Bool("web.hsts.include_subdomains", false) || !Values(defaults).Bool("web.hsts.preload", false) {
		t.Fatal("HSTS defaults do not match AI.md")
	}
	for _, test := range []struct {
		value string
		valid bool
	}{{"1y", true}, {"2y", true}, {"0", true}, {"invalid", false}} {
		if got := validConfigValue("web.hsts.max_age", test.value, map[string]any(defaults)); got != test.valid {
			t.Errorf("max_age %q valid = %t, want %t", test.value, got, test.valid)
		}
	}
}

func TestHSTSAllowsShortAgeWhenPreloadIsDisabled(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, filepath.Join(dir, "server.yml"), "web:\n  hsts:\n    max_age: 6mo\n    preload: false\n")
	values, err := LoadFiles(dir, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	if got := values.String("web.hsts.max_age", ""); got != "6mo" {
		t.Errorf("web.hsts.max_age = %q, want 6mo", got)
	}
	if values.Bool("web.hsts.preload", true) {
		t.Error("web.hsts.preload remained enabled")
	}
}

func TestInvalidHSTSPreloadLayerFallsThrough(t *testing.T) {
	for _, test := range []struct {
		name       string
		setting    string
		wantAge    string
		wantSubdom bool
	}{
		{name: "short max age", setting: "max_age: 6mo\n", wantAge: "2y", wantSubdom: true},
		{name: "subdomains disabled", setting: "include_subdomains: false\n", wantAge: "2y", wantSubdom: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			writeConfig(t, filepath.Join(dir, "server.d", "10-hsts.yml"), "web:\n  hsts:\n    preload: true\n    "+test.setting)
			values, err := LoadFiles(dir, Defaults())
			if err != nil {
				t.Fatal(err)
			}
			if got := values.String("web.hsts.max_age", ""); got != test.wantAge {
				t.Errorf("web.hsts.max_age = %q, want lower-layer value %q", got, test.wantAge)
			}
			if got := values.Bool("web.hsts.include_subdomains", true); got != test.wantSubdom {
				t.Errorf("web.hsts.include_subdomains = %t, want lower-layer value %t", got, test.wantSubdom)
			}
			if !values.Bool("web.hsts.preload", false) {
				t.Error("built-in preload setting was not preserved")
			}
		})
	}
}

func TestCrossFieldConfigurationWarningsIncludeSourceLineAndKey(t *testing.T) {
	dir := t.TempDir()
	dropin := filepath.Join(dir, "server.d", "10-invalid.yml")
	writeConfig(t, filepath.Join(dir, "server.yml"), `analytics:
  provider: plausible
  id: example.test
`)
	writeConfig(t, dropin, `analytics:
  provider: matomo
web:
  hsts:
    preload: true
    include_subdomains: false
`)
	var output bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&output)
	defer log.SetOutput(previous)
	values, err := LoadFiles(dir, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	if got := values.String("analytics.provider", ""); got != "plausible" {
		t.Errorf("analytics.provider = %q, want lower-layer value plausible", got)
	}
	if values.Bool("web.hsts.include_subdomains", false) != true {
		t.Error("invalid HSTS layer did not fall through to the built-in default")
	}
	for _, warning := range []string{
		dropin + ":2: invalid configuration value analytics.provider; falling through to the next lower layer",
		dropin + ":5: invalid configuration value web.hsts.preload; falling through to the next lower layer",
	} {
		if count := strings.Count(output.String(), warning); count != 1 {
			t.Errorf("warning %q occurred %d times; want exactly once\nlog output:\n%s", warning, count, output.String())
		}
	}
}

func TestClearSiteDataConfigurationIsNotOperatorConfig(t *testing.T) {
	defaults := map[string]any(Defaults())
	for _, path := range []string{
		"web.headers.clear_site_data_on_token_revocation",
		"web.headers.clear_site_data_on_consent_withdrawal",
		"web.headers.clear_site_data_execution_contexts",
	} {
		if _, exists := rootDefaultsAt(defaults, path); exists {
			t.Errorf("project-defined header behavior %s became an operator key", path)
		}
	}
}
func TestPrivacyConsentDefaultsAndValidation(t *testing.T) {
	defaults := Defaults()
	for _, path := range []string{"privacy.cookies.preferences_enabled", "privacy.cookies.analytics_enabled"} {
		if !defaults.Bool(path, false) {
			t.Errorf("%s default is false, want true", path)
		}
	}
	if got := defaults.String("privacy.consent.policy_url", ""); got != "/server/privacy" {
		t.Errorf("policy URL default = %q", got)
	}
	dir := t.TempDir()
	writeConfig(t, filepath.Join(dir, "server.yml"), "privacy:\n  consent:\n      message: Custom notice\n      policy_url: //attacker.example\n      policy_version: invalid version\n")
	settings, err := LoadFiles(dir, defaults)
	if err != nil {
		t.Fatal(err)
	}
	if got := settings.String("privacy.consent.message", ""); got != "Custom notice" {
		t.Fatalf("custom message = %q", got)
	}
	for path, want := range map[string]string{"privacy.consent.policy_url": "/server/privacy", "privacy.consent.policy_version": "1"} {
		if got := settings.String(path, ""); got != want {
			t.Errorf("%s = %q, want default %q", path, got, want)
		}
	}
}

func TestPrivacySharingUsesStructuredRecordsAndRejectsScalarCompatibility(t *testing.T) {
	defaults := Defaults()
	sharing, ok := defaults.value("privacy.data.sharing")
	if !ok || !validPrivacySharing(sharing) {
		t.Fatalf("privacy.data.sharing default = %#v, want valid structured records", sharing)
	}
	if entries := sharing.([]any); len(entries) != 3 {
		t.Fatalf("privacy.data.sharing default has %d records, want 3", len(entries))
	}
	for _, invalid := range []any{
		"legacy scalar sharing text",
		[]any{map[string]any{"condition": "analytics", "when": "consent", "data": strings.Repeat("x", 501)}},
		[]any{map[string]any{"condition": "analytics", "when": "consent", "data": "page views", "legacy": "value"}},
	} {
		if validPrivacySharing(invalid) {
			t.Errorf("validPrivacySharing(%#v) = true, want false", invalid)
		}
	}

	dir := t.TempDir()
	writeConfig(t, filepath.Join(dir, "server.yml"), "privacy:\n  data:\n    sharing: legacy scalar sharing text\n")
	settings, err := LoadFiles(dir, defaults)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := settings.value("privacy.data.sharing")
	if !ok || !reflect.DeepEqual(got, sharing) {
		t.Fatalf("invalid scalar privacy.data.sharing = %#v, want default %#v", got, sharing)
	}
}

func TestPrivacyThirdPartyServicesValidation(t *testing.T) {
	policyURL := func(scheme, hostPath string) string {
		return scheme + ":" + "/" + "/" + hostPath
	}
	validService := map[string]any{
		"name": "Dictionary analytics", "purpose": "Usage analytics",
		"data_sent": "Page views", "policy_url": policyURL("https", "analytics.example/privacy"),
	}
	if !validPrivacyThirdPartyServices([]any{validService}) {
		t.Fatal("valid third-party service was rejected")
	}
	if !validPrivacyThirdPartyServices([]any{}) {
		t.Fatal("empty third-party service list was rejected")
	}
	tooMany := make([]any, 51)
	for index := range tooMany {
		tooMany[index] = validService
	}
	for _, invalid := range []any{
		"legacy scalar service",
		tooMany,
		[]any{map[string]any{"name": "Analytics", "purpose": "Usage", "data_sent": "Views"}},
		[]any{map[string]any{"name": "Analytics", "purpose": "Usage", "data_sent": "Views", "policy_url": policyURL("http", "analytics.example/privacy")}},
		[]any{map[string]any{"name": "Analytics", "purpose": "Usage", "data_sent": strings.Repeat("x", 201), "policy_url": policyURL("https", "analytics.example/privacy")}},
		[]any{map[string]any{"name": "Analytics", "purpose": "Usage", "data_sent": "Views", "policy_url": policyURL("https", "user:pass@analytics.example/privacy")}},
		[]any{map[string]any{"name": "Analytics", "purpose": "Usage", "data_sent": "Views", "policy_url": policyURL("https", "analytics.example/privacy"), "extra": "value"}},
	} {
		if validPrivacyThirdPartyServices(invalid) {
			t.Errorf("validPrivacyThirdPartyServices(%#v) = true, want false", invalid)
		}
	}

	dir := t.TempDir()
	invalidService := strings.Join([]string{
		"privacy:", "  third_party:", "    services:", "      - name: Analytics",
		"        purpose: Usage", "        data_sent: Views",
		"        policy_url: " + policyURL("http", "analytics.example/privacy"),
	}, "\n") + "\n"
	writeConfig(t, filepath.Join(dir, "server.yml"), invalidService)
	settings, err := LoadFiles(dir, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	if got := settings["privacy"].(map[string]any)["third_party"].(map[string]any)["services"]; !reflect.DeepEqual(got, []any{}) {
		t.Fatalf("invalid third-party services = %#v, want empty default", got)
	}
}

func TestAnalyticsDefaultsAndLeafValidation(t *testing.T) {
	values := Values(Defaults())
	if values.String("analytics.provider", "missing") != "" || values.String("analytics.id", "missing") != "" || values.String("analytics.url", "missing") != "" {
		t.Fatal("analytics defaults must be disabled and empty")
	}
	for _, test := range []struct {
		path  string
		value any
		valid bool
	}{
		{"analytics.provider", "matomo", true}, {"analytics.provider", "unknown", false},
		{"analytics.id", "G-ABC123", true}, {"analytics.id", "bad\nvalue", false},
		{"analytics.url", "https://stats.example.test/base", true}, {"analytics.url", "http://stats.example.test", false},
	} {
		if got := validConfigValue(test.path, test.value, map[string]any(values)); got != test.valid {
			t.Errorf("validConfigValue(%q, %#v) = %t, want %t", test.path, test.value, got, test.valid)
		}
	}
}
func TestAnalyticsProviderValidationFallsBackAsAGroup(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, filepath.Join(dir, "server.yml"), "analytics:\n  provider: plausible\n  id: example.test\n")
	writeConfig(t, filepath.Join(dir, "server.d", "20-analytics.yml"), "analytics:\n  provider: matomo\n  id: 1\n")
	settings, err := LoadFiles(dir, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	if got := settings.String("analytics.provider", ""); got != "plausible" {
		t.Fatalf("analytics.provider = %q, want lower-layer plausible after invalid Matomo override", got)
	}
	if got := settings.String("analytics.id", ""); got != "example.test" {
		t.Fatalf("analytics.id = %q, want lower-layer ID", got)
	}
}
func TestAnalyticsProviderValidationAcceptsCompleteMatomoConfiguration(t *testing.T) {
	values := cloneMap(map[string]any(Defaults()))
	values["analytics"] = map[string]any{"provider": "matomo", "id": "1", "url": "https://stats.example.test"}
	if !validAnalyticsValues(values) {
		t.Fatal("complete Matomo configuration was rejected")
	}
}
func TestOwnerTokenConfigurationDefaults(t *testing.T) {
	defaults := Defaults()
	if Values(defaults).String("token.cookie_expiry", "") != "1y" || Values(defaults).Int("token.idle_retention", -1) != 0 || Values(defaults).Int("token.max_linked", 0) != 25 {
		t.Fatal("owner-token policy defaults do not match AI.md")
	}
}

func TestAuditLogDefaultsFollowAIMD(t *testing.T) {
	values := Values(Defaults())
	if values.String("logging.audit_log.file", "") != "audit.log" || values.String("logging.audit_log.format", "") != "ocsf" || values.String("logging.audit_log.rotate", "") != "daily" || values.Int("logging.audit_log.retention", -1) != 0 || !values.Bool("logging.audit_log.include_user_agent", false) || !values.Bool("logging.compress", false) {
		t.Fatalf("audit log defaults are incomplete: %#v", values["logging"])
	}
	if values.String("logging.security_log.format", "") != "fail2ban" {
		t.Fatalf("security log default is incomplete: %#v", values["logging"])
	}
	if values.String("logging.syslog.transport", "") != "udp" || values.String("logging.syslog.facility", "") != "user" || !values.Bool("logging.syslog.tls.verify", false) {
		t.Fatalf("remote syslog defaults are incomplete: %#v", values["logging"])
	}
}

func TestComplianceStandardsUseOneCanonicalList(t *testing.T) {
	values := Values(Defaults())
	if got := values.Strings("compliance.standards", nil); len(got) != 0 {
		t.Fatalf("compliance standards default = %v, want empty", got)
	}
	for _, standard := range []string{"gdpr", "ccpa", "hipaa", "soc2", "pci_dss", "iso27001"} {
		if _, known := rootDefaultsAt(map[string]any(values), "compliance."+standard); known {
			t.Errorf("legacy compliance.%s key remains known", standard)
		}
	}
}
func TestNotificationConfigurationDefaultsMatchAI(t *testing.T) {
	values := Values(Defaults())
	if values.String("notify.email.reply_to", "missing") != "" {
		t.Fatal("notification reply-to default does not match AI.md")
	}
	want := []string{"backup_failed", "ssl_expiring", "ssl_renewal_failed", "security_alert", "scheduler_error", "update_installed", "update_failed", "update_staged", "maintenance_entered", "maintenance_recovered"}
	if got := values.Strings("notify.email.events", nil); !reflect.DeepEqual(got, want) {
		t.Fatalf("notification event defaults = %v, want %v", got, want)
	}
	if values.Int("notify.disk_low.threshold", 0) != 85 {
		t.Fatal("disk notification threshold default does not match AI.md")
	}
	if _, known := rootDefaultsAt(map[string]any(values), "notify.email.events_update_failed"); known {
		t.Fatal("legacy per-event notification key remains known")
	}
}
func TestSchedulerConfigurationDefaultsMatchAI(t *testing.T) {
	values := Values(Defaults())
	if values.String("scheduler.timezone", "") != "America/New_York" {
		t.Fatal("scheduler timezone default does not match AI.md")
	}
	for _, test := range []struct {
		id, schedule string
		enabled      bool
	}{
		{"geoip_update", "random minute on Sunday from 03:00 to 05:59", true},
		{"blocklist_update", "random minute from 03:00 to 05:59", true},
		{"cve_update", "random minute from 03:00 to 05:59", true},
		{"update_check", "random minute from 03:00 to 05:59", true},
		{"public_ip_refresh", "", true}, {"backup_daily", "0 2 * * *", true}, {"backup_hourly", "@hourly", false},
	} {
		prefix := "scheduler." + test.id
		if got := values.Bool(prefix+".enabled", !test.enabled); got != test.enabled {
			t.Errorf("%s.enabled = %t, want %t", prefix, got, test.enabled)
		}
		if test.schedule != "" && values.String(prefix+".schedule", "") != test.schedule {
			t.Errorf("%s.schedule = %q, want %q", prefix, values.String(prefix+".schedule", ""), test.schedule)
		}
	}
}

func TestSchedulerScheduleValidationUsesWholeSharedDurations(t *testing.T) {
	for _, test := range []struct {
		value string
		valid bool
	}{
		{"0 2 * * *", true},
		{"@HOURLY", true},
		{"@EVERY 10S", true},
		{"@every 2m", true},
		{"@every 1.5m", false},
		{"@every 1m30s", false},
		{"@every 1d", false},
		{"@every 5s", false},
		{"0 25 * * *", false},
	} {
		if got := validConfigValue("scheduler.backup_daily.schedule", test.value, map[string]any(Defaults())); got != test.valid {
			t.Errorf("validConfigValue(schedule, %q) = %t, want %t", test.value, got, test.valid)
		}
	}
}

func TestBrowserReportConfigurationDefaultsAndValidation(t *testing.T) {
	values := Values(Defaults())
	if values.String("web.security_txt.report_url", "") != "https://github.com/apimgr/dict/security/advisories/new" {
		t.Fatal("security.txt report URL default does not match AI.md")
	}
	if values.String("web.security_txt.policy", "missing") != "" {
		t.Fatal("security.txt policy default must use the built-in policy")
	}
	if !validConfigValue("web.security_txt.policy", strings.Repeat("x", 65536), map[string]any(values)) {
		t.Fatal("maximum policy text was rejected")
	}
	if validConfigValue("web.security_txt.policy", strings.Repeat("x", 65537), map[string]any(values)) {
		t.Fatal("oversized policy text was accepted")
	}
}
func TestCSPConfigurationDefaultsAndValidation(t *testing.T) {
	values := Values(Defaults())
	if values.String("web.csp.mode", "") != "enforce" {
		t.Fatal("CSP mode default does not match AI.md")
	}
	for _, test := range []struct {
		value string
		valid bool
	}{{"enforce", true}, {"report-only", true}, {"off", true}, {"disabled", false}} {
		if got := validConfigValue("web.csp.mode", test.value, map[string]any(values)); got != test.valid {
			t.Errorf("CSP mode %q valid = %t, want %t", test.value, got, test.valid)
		}
	}
}
func TestRateLimitDefaultsAndValidation(t *testing.T) {
	values := Values(Defaults())
	for path, want := range map[string]int{
		"limit.rate.read.requests": 120, "limit.rate.write.requests": 10,
		"limit.rate.health.requests": 120, "limit.rate.token_ops.requests": 10,
		"limit.rate.auth_failures.per_ip": 5, "limit.rate.per_client_max": 240,
	} {
		if got := values.Int(path, -1); got != want {
			t.Errorf("%s default = %d, want %d", path, got, want)
		}
	}
	for _, test := range []struct {
		path  string
		value int
		valid bool
	}{
		{"limit.rate.read.requests", 1, true}, {"limit.rate.read.requests", 1000000, true}, {"limit.rate.read.requests", 0, false},
		{"limit.rate.auth_failures.per_ip", 5, true}, {"limit.rate.auth_failures.per_ip", 0, false},
		{"limit.rate.per_client_max", 240, true}, {"limit.rate.per_client_max", 0, false},
	} {
		if got := validConfigValue(test.path, test.value, map[string]any(values)); got != test.valid {
			t.Errorf("validConfigValue(%q, %d) = %t, want %t", test.path, test.value, got, test.valid)
		}
	}
}
func TestBaseURLConfigurationValidation(t *testing.T) {
	defaults := Defaults()
	if got := Values(defaults).String("server.base_path", ""); got != "/" {
		t.Fatalf("server.base_path default = %q", got)
	}
	for _, value := range []string{"", "/", "/myproject", "/api/v2", "/one//two"} {
		if !validConfigValue("server.base_path", value, map[string]any(defaults)) {
			t.Errorf("valid base URL %q was rejected", value)
		}
	}
	for _, value := range []string{"relative", "//evil.example", "/../admin", "/%2e%2e/admin", "/safe?next=evil", `/safe\\path`} {
		if validConfigValue("server.base_path", value, map[string]any(defaults)) {
			t.Errorf("invalid base URL %q was accepted", value)
		}
	}
}

func TestServerAddressConfigurationValidation(t *testing.T) {
	defaults := map[string]any(Defaults())
	for _, address := range []string{"[::]", "::", "127.0.0.1", "2001:db8::1", "[2001:db8::1]"} {
		if !validConfigValue("server.address", address, defaults) {
			t.Errorf("valid listen address %q was rejected", address)
		}
	}
	for _, address := range []string{"", "localhost", "0.0.0.0:8080", "[127.0.0.1]", "2001:db8::zz", "[::"} {
		if validConfigValue("server.address", address, defaults) {
			t.Errorf("invalid listen address %q was accepted", address)
		}
	}
}

func TestLoadInvalidServerAddressFallsThroughToDefault(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, filepath.Join(dir, "server.yml"), "server:\n  address: 127.0.0.1\n")
	writeConfig(t, filepath.Join(dir, "server.d", "10-address.yml"), "server:\n  address: localhost\n")
	settings, err := LoadFiles(dir, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	if got := settings.String("server.address", ""); got != "127.0.0.1" {
		t.Fatalf("server.address = %q, want lower-layer address 127.0.0.1", got)
	}
}

func TestManagerGeneratesAndReusesOperatorToken(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, filepath.Join(dir, "server.yml"), "server:\n  port: 6100\n")
	writeConfig(t, filepath.Join(dir, "secrets.yml"), "server: {}\n")
	manager, err := NewManager(dir, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	first, err := manager.Load()
	if err != nil {
		t.Fatal(err)
	}
	token := first.String("server.operator_token", "")
	if !validServerToken(token) || !manager.ServerTokenGenerated() || !manager.ServerTokenValid() {
		t.Fatalf("generated operator token valid = %t, generated = %t", manager.ServerTokenValid(), manager.ServerTokenGenerated())
	}
	if keys := manager.GeneratedSecretKeys(); !reflect.DeepEqual(keys, []string{
		"server.operator_token", "metric.prometheus.token", "metric.grafana.token", "metric.loki.status_token", "security.encryption_key",
	}) {
		t.Fatalf("generated secret keys = %v", keys)
	}
	path := filepath.Join(dir, "secrets.yml")
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("secrets.yml mode = %04o, want 0600", info.Mode().Perm())
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(contents), token) {
		safeContents := string(contents)
		for _, key := range manager.GeneratedSecretKeys() {
			safeContents = strings.ReplaceAll(safeContents, first.String(key, ""), "xxxxx")
		}
		t.Fatalf("generated operator token was not persisted in secrets.yml: %q", safeContents)
	}
	for _, key := range []string{"metric.prometheus.token", "metric.grafana.token", "metric.loki.status_token"} {
		credential := first.String(key, "")
		if credential == "" || !strings.Contains(string(contents), credential) {
			t.Fatalf("generated metrics credential %q was not persisted in secrets.yml", key)
		}
	}
	second, err := manager.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got := second.String("server.operator_token", ""); got != token || manager.ServerTokenGenerated() || !manager.ServerTokenValid() {
		t.Fatalf("reused token valid = %t, generated = %t", manager.ServerTokenValid(), manager.ServerTokenGenerated())
	}
	writeConfig(t, path, "server:\n  operator_token: \"\"\n")
	cleared, err := manager.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got := cleared.String("server.operator_token", ""); got != "" || manager.ServerTokenGenerated() || manager.ServerTokenValid() {
		t.Fatalf("hot reload unexpectedly regenerated a cleared token; valid = %t, generated = %t", manager.ServerTokenValid(), manager.ServerTokenGenerated())
	}
	restarted, err := NewManager(dir, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	restartedSettings, err := restarted.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got := restartedSettings.String("server.operator_token", ""); !validServerToken(got) || got == token || !restarted.ServerTokenGenerated() {
		t.Fatalf("restart token generated = %t, valid = %t", restarted.ServerTokenGenerated(), validServerToken(got))
	}
}

func TestSecretWritersPreserveOperatorToken(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secrets.yml")
	writeConfig(t, path, "server: {}\n")
	if _, err := loadFile(path, map[string]any(Defaults())); err != nil {
		t.Fatal(err)
	}
	token := "adm_0123456789abcdefghijklmnopqrstuv"
	assertPersisted := func(stage string) {
		t.Helper()
		contents, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(contents), token) {
			safeContents := string(contents)
			for _, secret := range []string{token, "mtr_0123456789abcdefghijklmnopqrstuv", "mtr_1234567890abcdefghijklmnopqrstuv", "mtr_2345678901abcdefghijklmnopqrstuv", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="} {
				safeContents = strings.ReplaceAll(safeContents, secret, "xxxxx")
			}
			t.Fatalf("operator token was lost after %s: %q", stage, safeContents)
		}
	}
	if err := writeSecretToken(path, token); err != nil {
		t.Fatal(err)
	}
	assertPersisted("token write")
	for _, item := range []struct{ key, value string }{
		{"metric.prometheus.token", "mtr_0123456789abcdefghijklmnopqrstuv"},
		{"metric.grafana.token", "mtr_1234567890abcdefghijklmnopqrstuv"},
		{"metric.loki.status_token", "mtr_2345678901abcdefghijklmnopqrstuv"},
	} {
		if err := writeSecretConfigValue(path, item.key, item.value); err != nil {
			t.Fatalf("write %s: %v", item.key, err)
		}
		assertPersisted(item.key)
	}
	if err := writeSecretEncryptionKey(path, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="); err != nil {
		t.Fatal(err)
	}
	assertPersisted("encryption key write")
}

func TestManagerGeneratesAndPersistsEncryptionKey(t *testing.T) {
	dir := t.TempDir()
	manager, err := NewManager(dir, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	first, err := manager.Load()
	if err != nil {
		t.Fatal(err)
	}
	key := first.String("security.encryption_key", "")
	decoded, err := base64.StdEncoding.DecodeString(key)
	if err != nil || len(decoded) != 32 || first.Int("security.encryption_key_version", 0) != 1 {
		t.Fatalf("generated encryption key length=%d version=%d error=%v", len(decoded), first.Int("security.encryption_key_version", 0), err)
	}
	second, err := manager.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got := second.String("security.encryption_key", ""); got != key || second.Int("security.encryption_key_version", 0) != 1 {
		t.Fatalf("encryption key or version changed during reload: key_matches=%t version=%d", got == key, second.Int("security.encryption_key_version", 0))
	}
	if keys := manager.GeneratedSecretKeys(); len(keys) != 0 {
		t.Fatalf("reload reported generated secret keys = %v", keys)
	}
	contents, err := os.ReadFile(filepath.Join(dir, "secrets.yml"))
	if err != nil || !strings.Contains(string(contents), key) {
		t.Fatalf("generated encryption key was not persisted: %v", err)
	}
}

func TestManagerPreservesInvalidTokenAndUnreadableSecrets(t *testing.T) {
	t.Run("invalid token", func(t *testing.T) {
		dir := t.TempDir()
		writeConfig(t, filepath.Join(dir, "server.yml"), "server:\n  port: 6100\n")
		writeConfig(t, filepath.Join(dir, "secrets.yml"), "server:\n  operator_token: adm_invalid\n")
		manager, err := NewManager(dir, Defaults())
		if err != nil {
			t.Fatal(err)
		}
		settings, err := manager.Load()
		if err != nil {
			t.Fatal(err)
		}
		if got := settings.String("server.operator_token", ""); got != "adm_invalid" || manager.ServerTokenGenerated() || manager.ServerTokenValid() {
			t.Fatalf("invalid token is valid = %t, generated = %t", manager.ServerTokenValid(), manager.ServerTokenGenerated())
		}
		if got := strings.Join(manager.HealthDegradedReasons(), ","); got != "server_token_invalid" {
			t.Fatalf("health degraded reasons = %q, want server_token_invalid", got)
		}
	})

	t.Run("unparseable secrets", func(t *testing.T) {
		dir := t.TempDir()
		writeConfig(t, filepath.Join(dir, "server.yml"), "server:\n  port: 6100\n")
		secretsPath := filepath.Join(dir, "secrets.yml")
		const content = "server: [unparseable\n"
		writeConfig(t, secretsPath, content)
		manager, err := NewManager(dir, Defaults())
		if err != nil {
			t.Fatal(err)
		}
		settings, err := manager.Load()
		if err != nil {
			t.Fatal(err)
		}
		if got := settings.String("server.operator_token", ""); got != "" || manager.ServerTokenGenerated() || manager.ServerTokenValid() {
			t.Fatalf("token after invalid secrets is valid = %t, generated = %t", manager.ServerTokenValid(), manager.ServerTokenGenerated())
		}
		if got, err := os.ReadFile(secretsPath); err != nil || string(got) != content {
			t.Fatalf("unparseable secrets changed: contents = %q, error = %v", got, err)
		}
		if got := strings.Join(manager.HealthDegradedReasons(), ","); got != "secrets_unreadable" {
			t.Fatalf("health degraded reasons = %q, want secrets_unreadable", got)
		}
	})

	t.Run("unparseable secrets after last good load", func(t *testing.T) {
		dir := t.TempDir()
		secretsPath := filepath.Join(dir, "secrets.yml")
		writeConfig(t, filepath.Join(dir, "server.yml"), "server:\n  port: 6100\n")
		writeConfig(t, secretsPath, "server:\n  operator_token: adm_0123456789abcdefghijklmnopqrstuv\n")
		manager, err := NewManager(dir, Defaults())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := manager.Load(); err != nil {
			t.Fatal(err)
		}
		writeConfig(t, secretsPath, "server: [unparseable\n")
		settings, err := manager.Load()
		if err != nil {
			t.Fatal(err)
		}
		if got := settings.String("server.operator_token", ""); got != "adm_0123456789abcdefghijklmnopqrstuv" || !manager.ServerTokenValid() {
			t.Fatalf("last-good token after unreadable reload = %q, valid = %t", got, manager.ServerTokenValid())
		}
		if got := strings.Join(manager.HealthDegradedReasons(), ","); got != "secrets_unreadable" {
			t.Fatalf("health degraded reasons after reload = %q, want secrets_unreadable", got)
		}
	})
}

func TestManagerKeepsCredentialsInSymlinkedDropin(t *testing.T) {
	dir := t.TempDir()
	serverDir := filepath.Join(dir, "server.d")
	if err := os.Mkdir(serverDir, 0700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "credentials.yml")
	const content = "db:\n  password: operator-secret\n"
	writeConfig(t, target, content)
	if err := os.Symlink(target, filepath.Join(serverDir, "10-credentials.yml")); err != nil {
		t.Skipf("symlink creation unavailable: %v", err)
	}
	manager, err := NewManager(dir, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	settings, err := manager.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got := settings.String("db.password", ""); got != "operator-secret" {
		t.Fatalf("symlinked credential = %q", got)
	}
	if got, err := os.ReadFile(target); err != nil || string(got) != content {
		t.Fatalf("symlink target changed: contents = %q, error = %v", got, err)
	}
	secretContents, err := os.ReadFile(filepath.Join(dir, "secrets.yml"))
	if err != nil || bytes.Contains(secretContents, []byte("operator-secret")) {
		t.Fatalf("symlinked credential was copied to secrets.yml: contents = %q, error = %v", secretContents, err)
	}
}

func TestManagerMovesCredentialThroughTopLevelConfigSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(t.TempDir(), "server.yml")
	const password = "operator-secret"
	writeConfig(t, target, "server:\n  port: 6100\ndb:\n  password: "+password+"\n")
	serverPath := filepath.Join(dir, "server.yml")
	if err := os.Symlink(target, serverPath); err != nil {
		t.Skipf("symlink creation unavailable: %v", err)
	}
	manager, err := NewManager(dir, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	settings, err := manager.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got := settings.String("db.password", ""); got != password {
		t.Fatalf("database password after secret handoff = %q", got)
	}
	contents, err := os.ReadFile(target)
	if err != nil || strings.Contains(string(contents), password) {
		t.Fatalf("top-level symlink target retained credential: contents = %q, error = %v", contents, err)
	}
	if info, err := os.Lstat(serverPath); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("top-level configuration symlink was replaced: info = %v, error = %v", info, err)
	}
}

func TestLoadReadOnlyIgnoresLegacyKeysWithoutChangingFiles(t *testing.T) {
	dir := t.TempDir()
	serverPath := filepath.Join(dir, "server.yml")
	writeConfig(t, serverPath, "server:\n  database:\n    driver: sqlite\n    url: file:./custom.db\n")
	before, err := os.ReadFile(serverPath)
	if err != nil {
		t.Fatal(err)
	}
	values, err := LoadReadOnly(dir, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	if got := values.String("db.url", ""); got == "file:./custom.db" {
		t.Fatalf("legacy server.database.url unexpectedly configured db.url: %q", got)
	}
	if got, err := os.ReadFile(serverPath); err != nil || !bytes.Equal(got, before) {
		t.Fatalf("read-only load changed server.yml: contents = %q, error = %v", got, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "secrets.yml")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("read-only load created secrets.yml: %v", err)
	}
}

func TestCreateServerConfigIfMissingDoesNotCreateSecrets(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "config")
	created, err := CreateServerConfigIfMissing(dir, 6100)
	if err != nil || !created {
		t.Fatalf("create server config = %t, %v", created, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "server.yml")); err != nil {
		t.Fatalf("server.yml missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "secrets.yml")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("server-only creation created secrets.yml: %v", err)
	}
	created, err = CreateServerConfigIfMissing(dir, 6200)
	if err != nil || created {
		t.Fatalf("existing server config result = %t, %v", created, err)
	}
}

func TestConfigValueValidation(t *testing.T) {
	defaults := map[string]any(Defaults())
	validKey := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x42}, 32))
	for _, test := range []struct {
		path  string
		value any
		valid bool
	}{
		{"security.encryption_key", validKey, true},
		{"security.encryption_key", "", true},
		{"security.encryption_key", base64.StdEncoding.EncodeToString([]byte("short")), false},
		{"security.encryption_key", "not-base64", false},
		{"security.encryption_key_version", 1, true},
		{"security.encryption_key_version", 0, false},
		{"server.api_version", "v1", true},
		{"server.api_version", "v_2-beta", true},
		{"server.api_version", "v1/evil", false},
		{"server.api_version", "../x", false},
		{"server.api_version", "V1", false},
		{"metric.prometheus.token", "mtr_0123456789abcdefghijklmnopqrstuv", true},
		{"metric.grafana.token", "mtr_invalid", false},
		{"metric.loki.status_token", "", true},
		{"ssl.letsencrypt.dns.credentials", map[string]any{"CF_DNS_API_TOKEN": "token"}, true},
		{"ssl.letsencrypt.dns.credentials", map[string]any{"bad.name": "token"}, false},
		{"ssl.letsencrypt.dns.credentials", map[string]any{"CF_DNS_API_TOKEN": 7}, false},
		{"metric.loki.url", "https://logs.example.test/loki/api/v1/push", true},
		{"metric.loki.url", "https://logs.example.test/other", false},
		{"metric.loki.url", "https://user:pass@logs.example.test/loki/api/v1/push", false}, // trufflehog:ignore
		{"metric.loki.url", "", true},
		{"logging.level", "warn", true},
		{"logging.level", "verbose", false},
		{"log.server.type", "json", true},
		{"logging.audit_log.format", "text", false},
		{"logging.security_log.format", "cef", true},
		{"logging.rotate", "weekly,50MB", true},
		{"logging.rotate", "weekly,0MB", false},
		{"logging.audit_log.retention", "forever", true},
		{"logging.audit_log.retention", "-1d", false},
		{"logging.audit_log.file", "audit.log", true},
		{"logging.audit_log.file", "server.log", false},
		{"logging.syslog.transport", "tls", true},
		{"logging.syslog.transport", "sctp", false},
		{"logging.syslog.facility", "local7", true},
		{"logging.syslog.facility", "private", false},
		{"logging.syslog.address", "logs.example.test:6514", true},
		{"logging.syslog.address", "[::1]:0", false},
		{"logging.syslog.address", "/run/syslog.sock", true},
	} {
		if got := validConfigValue(test.path, test.value, defaults); got != test.valid {
			t.Errorf("validConfigValue(%q, %#v) = %t, want %t", test.path, test.value, got, test.valid)
		}
	}
}

func TestInvalidServerAPIVersionFallsBackToDefault(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, filepath.Join(dir, "server.yml"), "server:\n  api_version: v1/evil\n")
	settings, err := LoadFiles(dir, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	if got := settings.String("server.api_version", ""); got != "v1" {
		t.Fatalf("invalid server.api_version = %q, want default v1", got)
	}
}

func TestOptionalMaxActiveRequestsIsKnownAndValidated(t *testing.T) {
	defaults := Defaults()
	if value, exists := rootDefaultsAt(map[string]any(defaults), "limit.max_active_requests"); !exists || value != nil {
		t.Fatalf("limit.max_active_requests default = %#v, exists %t; want an unset known key", value, exists)
	}
	directory := t.TempDir()
	writeConfig(t, filepath.Join(directory, "server.yml"), "limit:\n  max_active_requests: 12\n")
	values, err := LoadFiles(directory, defaults)
	if err != nil {
		t.Fatal(err)
	}
	if got := values.Int("limit.max_active_requests", 0); got != 12 {
		t.Fatalf("limit.max_active_requests = %d, want 12", got)
	}
}

func TestSetDNSCredentialValuesRejectsNonEnvironmentNames(t *testing.T) {
	manager, err := NewManager(t.TempDir(), Defaults())
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.SetDNSCredentialValues(map[string]string{"CF_DNS_API_TOKEN": "token"}); err != nil {
		t.Fatalf("valid DNS credential rejected: %v", err)
	}
	for _, name := range []string{"bad.name", "9STARTS_WITH_DIGIT", "DNSUPDATE_TSIG_FILE"} {
		if err := manager.SetDNSCredentialValues(map[string]string{name: "token"}); err == nil {
			t.Errorf("invalid DNS credential name %q was accepted", name)
		}
	}
}

func TestFlowStyleTokenChangesPreserveSiblingSettings(t *testing.T) {
	dir := t.TempDir()
	secretsPath := filepath.Join(dir, "secrets.yml")
	writeConfig(t, secretsPath, "server: {operator_token: \"\", port: 6123}\nother: retained\n")
	if err := writeSecretToken(secretsPath, "adm_0123456789abcdefghijklmnopqrstuv"); err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(secretsPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(contents), "port: 6123") || !strings.Contains(string(contents), "other: retained") {
		t.Fatalf("flow-style token update lost sibling settings: %q", contents)
	}
	if err := removeYAMLKey(secretsPath, "server.operator_token"); err != nil {
		t.Fatal(err)
	}
	contents, err = os.ReadFile(secretsPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(contents), "adm_0123456789") || !strings.Contains(string(contents), "port: 6123") || !strings.Contains(string(contents), "other: retained") {
		t.Fatalf("flow-style token removal lost sibling settings: %q", contents)
	}
}

func TestEmptyAndInvalidOverridesFallThroughUnlessEmptyIsConfigured(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, filepath.Join(dir, "server.yml"), "server:\n  address: 127.0.0.1\n  port: 6100\ndb:\n  url: file:/base.db\nbranding:\n  content:\n    privacy:\n      body: base policy\nweb:\n  robots:\n    deny: [base]\n")
	writeConfig(t, filepath.Join(dir, "server.d", "10-overrides.yml"), "server:\n  address: \"\"\n  port: invalid\ndb:\n  url: \"\"\nbranding:\n  content:\n    privacy:\n      body: \"\"\nweb:\n  robots:\n    deny: []\n")
	settings, err := LoadFiles(dir, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	if got := settings.String("server.address", ""); got != "127.0.0.1" {
		t.Errorf("empty address = %q, want lower-layer value", got)
	}
	if got := settings.Int("server.port", 0); got != 6100 {
		t.Errorf("invalid port = %d, want lower-layer value", got)
	}
	if got := settings.String("branding.content.privacy.body", "missing"); got != "" {
		t.Errorf("explicit empty privacy content = %q, want empty configured value", got)
	}
	if got := settings.String("db.url", ""); got != "file:/base.db" {
		t.Errorf("empty database URL = %q, want lower-layer value", got)
	}
	denied := settings["web"].(map[string]any)["robots"].(map[string]any)["deny"].([]any)
	if len(denied) != 1 || denied[0] != "base" {
		t.Errorf("empty web.robots.deny = %#v, want lower-layer list", denied)
	}
}

func TestInitOnlyEnvironmentSeedsFirstRunAndNotSubsequentLoads(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("APPLICATION_NAME", "Lexical Library")
	t.Setenv("DATABASE_URL", "libsql://reader:password@db.turso.io")
	t.Setenv("SMTP_PASSWORD", "mail-secret")
	manager, err := NewManager(dir, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	settings, err := manager.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got := settings.String("branding.title", ""); got != "Lexical Library" {
		t.Fatalf("seeded title = %q", got)
	}
	if got := settings.String("db.url", ""); got != os.Getenv("DATABASE_URL") {
		t.Fatal("database URL was not seeded")
	}
	if got := settings.String("db.driver", ""); got != "libsql" {
		t.Fatalf("database driver = %q, want libsql", got)
	}
	serverFile, err := os.ReadFile(filepath.Join(dir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(serverFile), "password") {
		t.Fatal("database credential was written to server.yml")
	}
	secretsFile, err := os.ReadFile(filepath.Join(dir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(secretsFile), "password") || !strings.Contains(string(secretsFile), "mail-secret") {
		t.Fatal("credentials were not written to secrets.yml")
	}
	t.Setenv("APPLICATION_NAME", "Ignored Later")
	settings, err = manager.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got := settings.String("branding.title", ""); got != "Lexical Library" {
		t.Fatalf("later init-only env changed saved title to %q", got)
	}
}

func TestI2PConfigurationUsesCanonicalTopLevelKeys(t *testing.T) {
	defaults := Defaults()
	values := Values(defaults)
	if got, want := values.Bool("i2p.enabled", !pid.IsApplicationContainer()), pid.IsApplicationContainer(); got != want {
		t.Fatalf("i2p.enabled default = %t, want %t for application-container detection", got, want)
	}
	if values.Bool("i2p.publish_address", true) || values.String("i2p.binary", "missing") != "" || values.String("i2p.sam_address", "missing") != "" {
		t.Fatal("I2P provider defaults do not match AI.md")
	}
	if _, exists := defaults["server"].(map[string]any)["i2p"]; exists {
		t.Fatal("server.i2p is not a canonical configuration section")
	}
	t.Setenv("I2P_ENABLED", "false")
	directory := t.TempDir()
	manager, err := NewManager(directory, defaults)
	if err != nil {
		t.Fatal(err)
	}
	settings, err := manager.Load()
	if err != nil {
		t.Fatal(err)
	}
	if settings.Bool("i2p.enabled", true) {
		t.Fatal("I2P_ENABLED did not seed the canonical i2p.enabled key")
	}
	contents, err := os.ReadFile(filepath.Join(directory, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(contents), "i2p:") {
		t.Fatalf("first-run I2P setting was not written under the canonical top-level key: %s", contents)
	}
	settings, err = manager.Load()
	if err != nil {
		t.Fatal(err)
	}
	if settings.Bool("i2p.enabled", true) {
		t.Fatal("persisted i2p.enabled setting did not survive reload")
	}
}

func TestFirstRunSeedsSeparateDatabaseAndCacheSettings(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("DB_TYPE", "libsql")
	t.Setenv("DB_HOST", "library.turso.io")
	t.Setenv("DB_TOKEN", "database-token")
	t.Setenv("DB_PORT", "7777")
	t.Setenv("CACHE_HOST", "cache.internal")
	t.Setenv("CACHE_PORT", "6380")
	t.Setenv("CACHE_DB", "2")
	t.Setenv("CACHE_USER", "app")
	t.Setenv("CACHE_PASSWORD", "cache-password")
	manager, err := NewManager(dir, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	settings, err := manager.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got := settings.String("db.driver", ""); got != "libsql" {
		t.Fatalf("database driver = %q, want DB_TYPE to win", got)
	}
	if got := settings.String("db.url", ""); got != "libsql://library.turso.io" {
		t.Fatalf("database URL = %q, want URL built from DB_HOST", got)
	}
	if got := settings.String("db.token", ""); got != "database-token" {
		t.Fatal("DB_TOKEN was not saved as a secret token")
	}
	if got := settings.String("db.cache.type", ""); got != "valkey" {
		t.Fatalf("cache type = %q, want valkey from CACHE_HOST", got)
	}
	if got := settings.String("db.cache.host", ""); got != "cache.internal" {
		t.Fatalf("cache host = %q", got)
	}
	if got := settings.Int("db.cache.port", 0); got != 6380 {
		t.Fatalf("cache port = %d", got)
	}
	if got := settings.Int("db.cache.db", -1); got != 2 {
		t.Fatalf("cache database = %d", got)
	}
	if got := settings.String("db.cache.user", ""); got != "app" {
		t.Fatalf("cache username = %q", got)
	}
	if got := settings.String("db.cache.password", ""); got != "cache-password" {
		t.Fatal("cache password was not saved to secrets.yml")
	}
	serverFile, err := os.ReadFile(filepath.Join(dir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(serverFile), "database-token") || strings.Contains(string(serverFile), "cache-password") {
		t.Fatal("database or cache credential was written to server.yml")
	}
}

func TestDatabaseURLOverridesSeparateEnvironmentValues(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("DATABASE_URL", "libsql://db.turso.io?authToken=database-token")
	t.Setenv("DB_TYPE", "sqlite")
	t.Setenv("DB_HOST", "/tmp/ignored.db")
	t.Setenv("DB_TOKEN", "ignored-secret")
	manager, err := NewManager(dir, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	settings, err := manager.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got := settings.String("db.url", ""); got != "libsql://db.turso.io?authToken=database-token" {
		t.Fatal("DATABASE_URL was rewritten instead of requiring operator reconfiguration")
	}
	if got := settings.String("db.token", ""); got != "" {
		t.Fatal("URL token was copied into db.token")
	}
	if got := settings.String("db.driver", ""); got != "unsupported" {
		t.Fatalf("database with a legacy query URL was not rejected")
	}
	secrets, err := os.ReadFile(filepath.Join(dir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(secrets), "ignored-secret") || !strings.Contains(string(secrets), "authToken=database-token") || strings.Contains(string(secrets), "token: database-token") {
		t.Fatal("legacy URL token was converted instead of remaining for operator reconfiguration")
	}
	server, err := os.ReadFile(filepath.Join(dir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(server), "authToken") || strings.Contains(string(server), "database-token") {
		t.Fatal("URL credential was copied into server.yml")
	}
}

func TestUnsupportedDatabaseURLDoesNotSelectSQLite(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("DATABASE_URL", "postgres://db.example/library")
	manager, err := NewManager(dir, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	settings, err := manager.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got := settings.String("db.driver", ""); got != "unsupported" {
		t.Fatalf("database driver = %q, want rejected sentinel without SQLite fallback", got)
	}
	if got := settings.String("db.url", ""); got != os.Getenv("DATABASE_URL") {
		t.Fatalf("rejected database URL = %q, want retained input", got)
	}
}

func TestSQLiteDBHostBecomesFileURL(t *testing.T) {
	dir := t.TempDir()
	databasePath := filepath.Join(dir, "server.db")
	t.Setenv("DB_HOST", databasePath)
	manager, err := NewManager(filepath.Join(dir, "config"), Defaults())
	if err != nil {
		t.Fatal(err)
	}
	settings, err := manager.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got := settings.String("db.driver", ""); got != "sqlite" {
		t.Fatalf("database driver = %q, want sqlite inferred from absolute path", got)
	}
	if got := settings.String("db.url", ""); got != (&url.URL{Scheme: "file", Path: databasePath}).String() {
		t.Fatalf("database URL = %q, want file URL", got)
	}
}

func TestUnixSocketCacheURLUsesValkey(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CACHE_URL", "unix://:cache-secret@/run/valkey/valkey.sock?db=3")
	manager, err := NewManager(dir, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	settings, err := manager.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got := settings.String("db.cache.type", ""); got != "valkey" {
		t.Fatalf("cache type = %q, want valkey for unix socket URL", got)
	}
	if got := settings.String("db.cache.url", ""); got != "unix://:cache-secret@/run/valkey/valkey.sock?db=3" {
		t.Fatalf("cache URL = %q", got)
	}
}

func TestUnixSocketCacheHostKeepsSeparateCredentialsAndDatabase(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CACHE_HOST", "unix:///run/valkey/valkey.sock")
	t.Setenv("CACHE_PORT", "6380")
	t.Setenv("CACHE_DB", "3")
	t.Setenv("CACHE_USER", "dict")
	t.Setenv("CACHE_PASSWORD", "socket-secret")
	manager, err := NewManager(dir, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	settings, err := manager.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got := settings.String("db.cache.host", ""); got != "unix:///run/valkey/valkey.sock" {
		t.Fatalf("cache host = %q", got)
	}
	if got := settings.String("db.cache.url", ""); got != "" {
		t.Fatalf("cache URL = %q, want empty", got)
	}
	if got := settings.Int("db.cache.port", 0); got != 6379 {
		t.Fatalf("cache port = %d, want default because socket hosts ignore CACHE_PORT", got)
	}
	if got := settings.Int("db.cache.db", -1); got != 3 {
		t.Fatalf("cache database = %d, want 3", got)
	}
	if got := settings.String("db.cache.user", ""); got != "dict" {
		t.Fatalf("cache username = %q, want dict", got)
	}
	if got := settings.String("db.cache.password", ""); got != "socket-secret" {
		t.Fatal("cache password was not preserved as a separate secret")
	}
	serverFile, err := os.ReadFile(filepath.Join(dir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(serverFile), "socket-secret") {
		t.Fatal("cache password was written to server.yml")
	}
	if !strings.Contains(string(serverFile), "unix:///run/valkey/valkey.sock") {
		t.Fatal("cache socket host was not written to server.yml")
	}
}

func TestConnectionHasCredentialFindsPasswordOnlyUserInfo(t *testing.T) {
	for _, value := range []string{
		"valkey://:password@cache:6379/0",
		"valkey://password@cache:6379/0",
		"libsql://db.example?authToken=secret",
	} {
		if !connectionHasCredential(value) {
			t.Errorf("connectionHasCredential(%q) = false, want true", value)
		}
	}
	if connectionHasCredential("valkey://cache:6379/0") {
		t.Fatal("credential-free URL was classified as a secret")
	}
}

func TestLoadNullAndDuplicateFallThroughToLowerLayer(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, filepath.Join(dir, "server.yml"), "server:\n  address: 127.0.0.1\n  port: 6200\n")
	writeConfig(t, filepath.Join(dir, "server.d", "10-invalid.yml"), "server:\n  address: null\n  port: 6100\n  port: 6000\n")
	settings, err := LoadFiles(dir, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	if got := settings.String("server.address", ""); got != "127.0.0.1" {
		t.Fatalf("null server.address = %q, want lower-layer value", got)
	}
	if got := settings.Int("server.port", 0); got != 6200 {
		t.Fatalf("duplicate server.port = %d, want lower-layer value", got)
	}
}

func TestSecretsFileIgnoresSettingsAndLoadsEncryptionKeyVersion(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, filepath.Join(dir, "server.yml"), "server:\n  port: 6200\n")
	databaseURL := "libsql:" + "/" + "/reader:secret@db.example"
	webhookURL := "https:" + "/" + "/hooks.example/slack"
	secretConfig := strings.Join([]string{
		"server:", "  port: 6300", "db:", "  url: " + databaseURL, "security:",
		"  encryption_key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"  encryption_key_version: 2", "contact:", "  admin:", "    email: not-a-secret",
		"    webhooks_slack: " + webhookURL, "    webhooks_slack_secret: webhook-secret",
		"page:", "  contact:", "    captcha:", "      secret_key: captcha-secret",
	}, "\n") + "\n"
	writeConfig(t, filepath.Join(dir, "secrets.yml"), secretConfig)
	manager, err := NewManager(dir, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	settings, err := manager.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got := settings.Int("server.port", 0); got != 6200 {
		t.Fatalf("non-credential secret key overrode base value: port=%d", got)
	}
	if got := settings.String("db.url", ""); got != databaseURL {
		t.Fatalf("credential URL in secrets.yml = %q", got)
	}
	if got := settings.Int("security.encryption_key_version", 0); got != 2 {
		t.Fatalf("recorded encryption key version = %d, want 2", got)
	}
	if got, want := manager.Sources()["security.encryption_key_version"], filepath.Join(dir, "secrets.yml"); got != want {
		t.Fatalf("recorded encryption key version source = %q, want %q", got, want)
	}
	contact := settings["contact"].(map[string]any)
	admin := contact["admin"].(map[string]any)
	if admin["email"] != "webmaster@{fqdn}" {
		t.Fatal("non-credential contact settings were accepted from secrets.yml")
	}
	if admin["webhooks_slack"] != webhookURL || admin["webhooks_slack_secret"] != "webhook-secret" {
		t.Fatal("webhook URL and _secret keys were not accepted from secrets.yml")
	}
	page := settings["page"].(map[string]any)["contact"].(map[string]any)
	if page["captcha"].(map[string]any)["secret_key"] != "captcha-secret" {
		t.Fatal("page.contact.captcha.secret_key was not accepted from secrets.yml")
	}
}

func TestSanitizedConfigurationRedactsCredentialsWithoutMutatingValues(t *testing.T) {
	values := Values{
		"server": map[string]any{
			"operator_token": "operator-secret",
			"port":           6310,
		},
		"db":   map[string]any{"url": "sqlite://user:database-secret@db.example/dict"},
		"page": map[string]any{"contact": map[string]any{"captcha": map[string]any{"secret_key": "captcha-secret"}}},
	}
	sanitized := values.Sanitized()
	server := sanitized["server"].(map[string]any)
	database := sanitized["db"].(map[string]any)
	page := sanitized["page"].(map[string]any)
	contact := page["contact"].(map[string]any)
	if server["operator_token"] != "xxxxx" || database["url"] != "xxxxx" || contact["captcha"].(map[string]any)["secret_key"] != "xxxxx" {
		t.Fatalf("credentials were not redacted: %#v", sanitized)
	}
	if server["port"] != 6310 || values["server"].(map[string]any)["operator_token"] != "operator-secret" {
		t.Fatalf("non-secret configuration changed or source values were mutated: %#v", sanitized)
	}
}

func TestLoadIgnoresUnparseableDropIn(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, filepath.Join(dir, "server.yml"), "server:\n  port: 6200\n")
	writeConfig(t, filepath.Join(dir, "server.d", "10-invalid.yml"), "server: [unterminated\n")
	settings, err := LoadFiles(dir, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	if got := settings.Int("server.port", 0); got != 6200 {
		t.Fatalf("server.port = %d, want last valid value 6200", got)
	}
}

func TestLoadValidatesKnownValuesAgainstDefaults(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, filepath.Join(dir, "server.yml"), "server:\n  port: invalid\n")
	defaults := Defaults()
	settings, err := LoadFiles(dir, defaults)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := settings.Int("server.port", 0), defaults.Int("server.port", 0); got != want {
		t.Fatalf("invalid server.port = %d, want default %d", got, want)
	}
}

func TestLoadParsesConfiguredBooleanWordsAndFallsThroughInvalidValues(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, filepath.Join(dir, "server.yml"), "dictd:\n  enabled: yes\nserver:\n  pid_file: off\n")
	writeConfig(t, filepath.Join(dir, "server.d", "10-invalid.yml"), "server:\n  pid_file: maybe\n")

	settings, err := LoadFiles(dir, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	if got := settings.Bool("dictd.enabled", false); !got {
		t.Fatal("dictd.enabled = false, want true for YAML boolean word yes")
	}
	if got := settings.Bool("server.pid_file", true); got {
		t.Fatal("server.pid_file = true, want lower-layer false after invalid drop-in value")
	}
}

func TestDefaultHTTPPortUsesContainerOrUnusedRandomPort(t *testing.T) {
	if got := Defaults().Int("server.port", 0); pid.IsApplicationContainer() && got != 80 {
		t.Fatalf("application container configured default = %d, want 80", got)
	} else if !pid.IsApplicationContainer() && (got < 64000 || got > 64999) {
		t.Fatalf("host configured default = %d, want 64000-64999", got)
	}
	if pid.IsApplicationContainer() {
		if got := defaultHTTPPort(); got != 80 {
			t.Fatalf("application container default port = %d, want 80", got)
		}
		return
	}
	port := randomUnusedHTTPPort()
	if port < 64000 || port > 64999 {
		t.Fatalf("random port = %d, want 64000-64999", port)
	}
	listener, err := net.Listen("tcp", net.JoinHostPort("", strconv.Itoa(port)))
	if err != nil {
		t.Fatalf("selected port %d was not unused: %v", port, err)
	}
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestInitialPortOverrideIsPersisted(t *testing.T) {
	dir := t.TempDir()
	manager, err := NewManager(dir, Values{"server": map[string]any{"address": "[::]", "port": 64580}})
	if err != nil {
		t.Fatal(err)
	}
	manager.SetInitialPort(62001)
	settings, err := manager.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got := settings.Int("server.port", 0); got != 62001 {
		t.Fatalf("first-run port = %d, want 62001", got)
	}
	reloaded, err := manager.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got := reloaded.Int("server.port", 0); got != 62001 {
		t.Fatalf("persisted port = %d, want 62001", got)
	}
}

func TestOutOfRangePortsFallThroughToLowerLayer(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, filepath.Join(dir, "server.yml"), "server:\n  port: 6200\ndictd:\n  port: 2629\n")
	writeConfig(t, filepath.Join(dir, "server.d", "10-invalid-ports.yml"), "server:\n  port: 70000\ndictd:\n  port: 0\n")
	settings, err := LoadFiles(dir, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	if got := settings.Int("server.port", 0); got != 6200 {
		t.Errorf("out-of-range HTTP port = %d, want lower-layer value", got)
	}
	if got := settings.Int("dictd.port", 0); got != 2629 {
		t.Errorf("out-of-range DICT port = %d, want lower-layer value", got)
	}
}

func TestLoadReadsDropInSymlinksOutsideServerDirectoryWithoutChangingTarget(t *testing.T) {
	dir := t.TempDir()
	dropDir := filepath.Join(dir, "server.d")
	writeConfig(t, filepath.Join(dropDir, "target.yml"), "server:\n  port: 6123\n")
	if err := os.Symlink(filepath.Join(dropDir, "target.yml"), filepath.Join(dropDir, "10-inside.yml")); err != nil {
		t.Skipf("symlink creation is unavailable: %v", err)
	}
	external := filepath.Join(t.TempDir(), "external.yml")
	externalConfig := []byte("server:\n  port: 6999\ndb:\n  cache:\n    host: readonly-cache\n")
	if err := os.WriteFile(external, externalConfig, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(external, filepath.Join(dropDir, "zz-outside.yml")); err != nil {
		t.Fatal(err)
	}
	settings, err := LoadFiles(dir, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	if got := settings.Int("server.port", 0); got != 6999 {
		t.Fatalf("server.port = %d, want external symlink value 6999", got)
	}
	if got := settings.String("db.cache.host", ""); got != "readonly-cache" {
		t.Fatalf("cache.host = %q, want read-only symlink value", got)
	}
	contents, err := os.ReadFile(external)
	if err != nil || !bytes.Equal(contents, externalConfig) {
		t.Fatalf("read-only drop-in target changed during load: %q, error = %v", contents, err)
	}
	info, err := os.Stat(external)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0644 {
		t.Fatalf("drop-in target mode = %04o, want unchanged mode 0644", info.Mode().Perm())
	}
}

func TestLoadReadsSymlinkedServerFileAndServerDirectory(t *testing.T) {
	dir := t.TempDir()
	serverTarget := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(serverTarget, []byte("server:\n  port: 6001\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(serverTarget, filepath.Join(dir, "server.yml")); err != nil {
		t.Skipf("symlink creation is unavailable: %v", err)
	}
	dropTarget := t.TempDir()
	writeConfig(t, filepath.Join(dropTarget, "20-extra.yml"), "server:\n  port: 6002\n")
	if err := os.Symlink(dropTarget, filepath.Join(dir, "server.d")); err != nil {
		t.Skipf("directory symlink creation is unavailable: %v", err)
	}
	settings, err := LoadFiles(dir, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	if got := settings.Int("server.port", 0); got != 6002 {
		t.Fatalf("server.port = %d, want value from symlinked server.d", got)
	}
	info, err := os.Stat(serverTarget)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("server.yml target mode = %04o, want repaired mode 0600", info.Mode().Perm())
	}
}

func TestLoadCreatesDanglingServerConfigSymlinkTarget(t *testing.T) {
	dir := t.TempDir()
	external := t.TempDir()
	serverTarget := filepath.Join(external, "nested", "server.yml")
	serverIntermediate := filepath.Join(t.TempDir(), "server-link")
	if err := os.Symlink(serverTarget, serverIntermediate); err != nil {
		t.Skipf("symlink creation is unavailable: %v", err)
	}
	serverLink := filepath.Join(dir, "server.yml")
	if err := os.Symlink(serverIntermediate, serverLink); err != nil {
		t.Skipf("symlink creation is unavailable: %v", err)
	}
	dropTarget := filepath.Join(external, "drop-ins", "server.d")
	dropIntermediate := filepath.Join(t.TempDir(), "drop-link")
	if err := os.Symlink(dropTarget, dropIntermediate); err != nil {
		t.Skipf("directory symlink creation is unavailable: %v", err)
	}
	dropLink := filepath.Join(dir, "server.d")
	if err := os.Symlink(dropIntermediate, dropLink); err != nil {
		t.Skipf("directory symlink creation is unavailable: %v", err)
	}
	if _, err := LoadFiles(dir, Defaults()); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{serverTarget, dropTarget} {
		if info, err := os.Stat(path); err != nil || !info.IsDir() && !info.Mode().IsRegular() {
			t.Fatalf("dangling symlink target %s was not created: info=%v err=%v", path, info, err)
		}
	}
	if info, err := os.Stat(serverTarget); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("server target mode = %v, %v; want 0600", info, err)
	}
	for _, path := range []string{serverLink, dropLink} {
		if info, err := os.Lstat(path); err != nil || info.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("app path %s was replaced instead of preserving its symlink: %v, %v", path, info, err)
		}
	}
}

func TestLoadCreatesPrivateFirstRunServerConfig(t *testing.T) {
	dir := t.TempDir()
	if _, err := LoadFiles(dir, Defaults()); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "server.yml")
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("server.yml mode = %04o, want 0600", info.Mode().Perm())
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(contents), "# Base configuration.") {
		t.Fatal("server.yml is missing the required header")
	}
	configDir, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if configDir.Mode().Perm() != 0700 {
		t.Fatalf("config directory mode = %04o, want 0700", configDir.Mode().Perm())
	}
	if _, err := os.Stat(filepath.Join(dir, "server.d")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("server.d should not be created on first run, stat error = %v", err)
	}
	secrets, err := os.Stat(filepath.Join(dir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if secrets.Mode().Perm() != 0600 {
		t.Fatalf("secrets.yml mode = %04o, want 0600", secrets.Mode().Perm())
	}
}

func TestManagerRetainsLastGoodFileAfterParseFailure(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, filepath.Join(dir, "server.yml"), "server:\n  port: 6123\n")
	manager, err := NewManager(dir, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	settings, err := manager.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got := settings.Int("server.port", 0); got != 6123 {
		t.Fatalf("initial server.port = %d", got)
	}
	writeConfig(t, filepath.Join(dir, "server.yml"), "server: [broken\n")
	settings, err = manager.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got := settings.Int("server.port", 0); got != 6123 {
		t.Fatalf("server.port after parse failure = %d, want last good value 6123", got)
	}
}

func TestManagerWatchReloadsConfigAndAssetChanges(t *testing.T) {
	dir := t.TempDir()
	assetTarget := t.TempDir()
	if err := os.Symlink(assetTarget, filepath.Join(dir, "assets")); err != nil {
		t.Skipf("asset directory symlink creation is unavailable: %v", err)
	}
	manager, err := NewManager(dir, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Load(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	changes := make(chan int, 4)
	watchDone := manager.Watch(ctx, 10*time.Millisecond, func(values Values) {
		changes <- values.Int("dictd.port", 0)
	})
	defer func() {
		cancel()
		<-watchDone
	}()
	writeConfig(t, filepath.Join(dir, "server.d", "10-dictd.yml"), "dictd:\n  port: 6321\n")
	if got := awaitValue(t, changes); got != 6321 {
		t.Fatalf("reloaded dictd.port = %d, want 6321", got)
	}
	asset := filepath.Join(assetTarget, "brand.txt")
	if err := os.WriteFile(asset, []byte("brand"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := awaitValue(t, changes); got != 6321 {
		t.Fatalf("asset-triggered reload changed dictd.port to %d", got)
	}
}

func awaitValue(t *testing.T, values <-chan int) int {
	t.Helper()
	select {
	case value := <-values:
		return value
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for configuration reload")
		return 0
	}
}

func TestSafeDirectoryRejectsTraversal(t *testing.T) {
	path := t.TempDir() + string(filepath.Separator) + ".." + string(filepath.Separator) + "outside"
	if _, err := safeDirectory(path); err == nil {
		t.Fatal("configuration directory traversal was accepted")
	}
}

func TestContactCaptchaDefaultsAndValidation(t *testing.T) {
	defaults := Defaults()
	if got := defaults.String("page.contact.captcha.provider", ""); got != "simple" {
		t.Fatalf("default contact CAPTCHA = %q, want simple", got)
	}
	if got := defaults.String("page.contact.success_message", ""); got == "" {
		t.Fatal("default contact success message is empty")
	}
	for _, test := range []struct {
		path  string
		value any
		valid bool
	}{
		{"page.contact.captcha.provider", "simple", true},
		{"page.contact.captcha.provider", "recaptcha", true},
		{"page.contact.captcha.provider", "hcaptcha", true},
		{"page.contact.captcha.provider", "unknown", false},
		{"page.contact.captcha.site_key", "public-key", true},
		{"page.contact.captcha.site_key", "bad\nkey", false},
		{"page.contact.captcha.secret_key", "private-key", true},
		{"page.contact.success_message", "Thanks", true},
		{"page.contact.success_message", "bad\x00message", false},
	} {
		if got := validConfigValue(test.path, test.value, map[string]any(defaults)); got != test.valid {
			t.Errorf("validConfigValue(%q, %#v) = %t, want %t", test.path, test.value, got, test.valid)
		}
	}
}

func TestRemovedMaintenanceKeysAreDiscardedWithoutTranslation(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "server.yml")
	legacy := "maintenance:\n  self_healing:\n    max_attempts: 3\n  notify:\n    on_exit: false\n"
	writeConfig(t, path, legacy)
	settings, err := NewManager(directory, Defaults())
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := settings.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got := loaded["maintenance"]; got != nil {
		t.Fatalf("retired maintenance configuration was translated: %#v", got)
	}
	backup, err := os.ReadFile(path + ".bak")
	if err != nil {
		t.Fatal(err)
	}
	if string(backup) != legacy {
		t.Fatalf("removed-key backup = %q, want original configuration", backup)
	}
}
func writeConfig(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
}
