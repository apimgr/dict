package main

import (
	"fmt"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/dict/src/config"
	"github.com/apimgr/dict/src/mode"
)

func TestEnvironmentDefaults(t *testing.T) {
	if !supportedLanguage("en") || supportedLanguage("zz") {
		t.Fatal("supportedLanguage did not recognize locale registry membership")
	}
	if got := listenerAddress("[::]", 2628); got != "[::]:2628" {
		t.Fatalf("listenerAddress = %q", got)
	}
	t.Setenv("LISTEN", "127.0.0.1")
	if got := listenAddressFromEnvironment("[::]"); got != "127.0.0.1" {
		t.Fatalf("LISTEN override = %q", got)
	}
	t.Setenv("PORT", "42")
	if got := httpPortFromEnvironment(9); got != 42 {
		t.Fatalf("PORT override = %d", got)
	}
	t.Setenv("PORT", "invalid")
	if got := httpPortFromEnvironment(9); got != 9 {
		t.Fatalf("invalid PORT fallback = %d", got)
	}
	t.Setenv("PORT", "0")
	if got := httpPortFromEnvironment(9); got != 9 {
		t.Fatalf("zero PORT fallback = %d", got)
	}
	t.Setenv("PORT", "65536")
	if got := httpPortFromEnvironment(9); got != 9 {
		t.Fatalf("out-of-range PORT fallback = %d", got)
	}
}

func TestStartupDisplayURLUsesResolvedHostAndBaseURL(t *testing.T) {
	listener, err := net.ResolveTCPAddr("tcp", "0.0.0.0:64580")
	if err != nil {
		t.Fatal(err)
	}
	got, ok := startupDisplayURL("dict.example.test", listener, "/lexicon/")
	if !ok || got != "http://dict.example.test:64580/lexicon" {
		t.Fatalf("startup display URL = %q, %t", got, ok)
	}
	got, ok = startupDisplayURL("2001:db8::1", listener, "/")
	if !ok || got != "http://[2001:db8::1]:64580" {
		t.Fatalf("IPv6 startup display URL = %q, %t", got, ok)
	}
	if _, ok := startupDisplayURL("", listener, "/"); ok {
		t.Fatal("startup display URL should remain unresolved without a host")
	}
}

func TestValidDisplayHostRejectsLocalAndPrivateAddresses(t *testing.T) {
	for _, host := range []string{"localhost", "dict.localhost", "127.0.0.1", "192.168.1.10", "::1", "fe80::1", "one.example,two.example"} {
		if validDisplayHost(host) {
			t.Errorf("validDisplayHost(%q) = true", host)
		}
	}
	for _, host := range []string{"dict.example.test", "203.0.113.8", "2001:db8::1"} {
		if !validDisplayHost(host) {
			t.Errorf("validDisplayHost(%q) = false", host)
		}
	}
}

func TestDisplayHostnameUsesFirstConfiguredDomain(t *testing.T) {
	t.Setenv("DOMAIN", "dict.example.test,mirror.example.test")
	if got, invalid := displayHostname(); got != "dict.example.test" || invalid {
		t.Fatalf("displayHostname() = %q", got)
	}
}

func TestUnlistedProjectEnvironmentDoesNotOverrideDictListenerDefaults(t *testing.T) {
	t.Setenv("DICT_ADDRESS", "127.0.0.1")
	t.Setenv("DICT_PORT", "1234")
	settings := config.Values{"dictd": map[string]any{"address": "[::]", "port": 2628}}
	address, port := dictListenerDefaults(settings, "", 0, false, false)
	if address != "[::]" || port != 2628 {
		t.Fatalf("DICT listener values = %q:%d, want [::]:2628", address, port)
	}
}

func TestConfiguredDirectoryPathsFollowFlagAndEnvironmentPrecedence(t *testing.T) {
	values := config.Values{
		"data":   map[string]any{"dir": "/config/data"},
		"cache":  map[string]any{"dir": "/config/cache"},
		"log":    map[string]any{"dir": "/config/log"},
		"backup": map[string]any{"dir": "/config/backup"},
	}
	t.Run("configuration values", func(t *testing.T) {
		for _, name := range []string{"DATA_DIR", "CACHE_DIR", "LOG_DIR", "BACKUP_DIR"} {
			t.Setenv(name, "")
		}
		options := configuredPathOptions(config.PathOptions{}, values)
		if options.Data != "/config/data" || options.Cache != "/config/cache" || options.Log != "/config/log" || options.Backup != "/config/backup" {
			t.Fatalf("config directory options = %+v", options)
		}
	})
	t.Run("environment and flags", func(t *testing.T) {
		t.Setenv("DATA_DIR", "/env/data")
		t.Setenv("CACHE_DIR", "")
		t.Setenv("LOG_DIR", "")
		t.Setenv("BACKUP_DIR", "")
		options := configuredPathOptions(config.PathOptions{Cache: "/flag/cache"}, values)
		if options.Data != "" || options.Cache != "/flag/cache" || options.Log != "/config/log" || options.Backup != "/config/backup" {
			t.Fatalf("higher-priority directory options = %+v", options)
		}
		paths, err := config.ResolvePaths(options)
		if err != nil {
			t.Fatal(err)
		}
		if paths.Data != "/env/data" || paths.Cache != "/flag/cache" {
			t.Fatalf("resolved higher-priority paths = %+v", paths)
		}
	})
}

func TestConfigureTimezoneUsesEnvironmentAndDefault(t *testing.T) {
	previous := time.Local
	defer func() { time.Local = previous }()
	t.Setenv("TZ", "America/Los_Angeles")
	configureTimezone()
	if got := time.Local.String(); got != "America/Los_Angeles" {
		t.Fatalf("configured timezone = %q", got)
	}
	t.Setenv("TZ", "Invalid/Timezone")
	configureTimezone()
	if got := time.Local.String(); got != "America/New_York" {
		t.Fatalf("invalid TZ fallback = %q", got)
	}
	t.Setenv("TZ", "")
	configureTimezone()
	if got := time.Local.String(); got != "America/New_York" {
		t.Fatalf("default timezone = %q", got)
	}
}

func TestAppModeLabelShowsEveryModeAndDebugState(t *testing.T) {
	for _, check := range []struct {
		mode  mode.Name
		debug bool
		want  string
	}{
		{mode.Production, false, "production"},
		{mode.Production, true, "production [debugging]"},
		{mode.Development, false, "development"},
		{mode.Development, true, "development [debugging]"},
		{mode.Debug, false, "debug"},
		{mode.Debug, true, "debug [debugging]"},
	} {
		if got := appModeLabel(mode.Settings{Mode: check.mode, Debug: check.debug}); got != check.want {
			t.Errorf("appModeLabel(%q, %t) = %q, want %q", check.mode, check.debug, got, check.want)
		}
	}
}

func TestPageSettingsIncludeConfiguredPrivacyDisclosures(t *testing.T) {
	values := config.Values{
		"server": map[string]any{"privacy": map[string]any{
			"data": map[string]any{
				"stored_on_server": true,
				"sharing":          []any{map[string]any{"data": "lookup terms", "when": "support requests"}},
			},
			"cookies":     map[string]any{"essential": "language preference", "preferences": "theme", "analytics": "none"},
			"third_party": map[string]any{"services": []any{map[string]any{"name": "Example", "purpose": "email", "data_sent": "address"}}},
		}},
	}
	settings := pageSettings(values)
	if !settings.StoredOnServer || len(settings.Sharing) != 1 || !strings.Contains(settings.Sharing[0], "lookup terms") {
		t.Fatalf("privacy sharing settings = %+v", settings)
	}
	if len(settings.Cookies) != 3 || settings.Cookies[0] != "Essential: language preference" {
		t.Fatalf("cookie settings = %#v", settings.Cookies)
	}
	if len(settings.ThirdParty) != 1 || !strings.Contains(settings.ThirdParty[0], "Example") {
		t.Fatalf("third-party settings = %#v", settings.ThirdParty)
	}
}

func TestCheckStatus(t *testing.T) {
	httpListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	httpServer := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/server/healthz" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		http.NotFound(w, r)
	})}
	go func() { _ = httpServer.Serve(httpListener) }()
	defer func() { _ = httpServer.Close() }()
	dictListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = dictListener.Close() }()
	go func() {
		conn, err := dictListener.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = fmt.Fprint(conn, "220 dict <dict@test> <mime>\r\n")
	}()
	httpPort := httpListener.Addr().(*net.TCPAddr).Port
	dictPort := dictListener.Addr().(*net.TCPAddr).Port
	if err := checkStatus(httpPort, dictPort); err != nil {
		t.Fatalf("checkStatus: %v", err)
	}
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPort := closed.Addr().(*net.TCPAddr).Port
	if err := closed.Close(); err != nil {
		t.Fatal(err)
	}
	if err := checkStatus(closedPort, dictPort); err == nil {
		t.Fatal("closed HTTP port was reported healthy")
	}
}
