package main

import (
	"fmt"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/dict/src/config"
)

func TestEnvironmentDefaults(t *testing.T) {
	if !supportedLanguage("en") || supportedLanguage("zz") {
		t.Fatal("supportedLanguage did not recognize locale registry membership")
	}
	if got := listenerAddress("[::]", 2628); got != "[::]:2628" {
		t.Fatalf("listenerAddress = %q", got)
	}
	t.Setenv("DICT_TEST_STRING", "value")
	if got := envOr("DICT_TEST_STRING", "fallback"); got != "value" {
		t.Fatalf("envOr = %q", got)
	}
	t.Setenv("DICT_TEST_INT", "42")
	if got := envInt("DICT_TEST_INT", 9); got != 42 {
		t.Fatalf("envInt = %d", got)
	}
	t.Setenv("DICT_TEST_INVALID_INT", "invalid")
	if got := envIntFallback(9, "DICT_TEST_INVALID_INT"); got != 9 {
		t.Fatalf("invalid envIntFallback = %d", got)
	}
	t.Setenv("DICT_TEST_FIRST", "")
	t.Setenv("DICT_TEST_SECOND", "18")
	if got := envIntFallback(9, "DICT_TEST_FIRST", "DICT_TEST_SECOND"); got != 18 {
		t.Fatalf("fallback envIntFallback = %d", got)
	}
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
