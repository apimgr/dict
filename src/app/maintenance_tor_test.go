package app

import (
	"bytes"
	"errors"
	"net/http"
	"testing"

	"github.com/apimgr/dict/src/config"
)

func TestParseTorMaintenanceRoutes(t *testing.T) {
	tests := []struct {
		name     string
		args     []string
		method   string
		endpoint string
		mutating bool
	}{
		{name: "status", args: []string{"status"}, method: http.MethodGet, endpoint: "/server/tor/status"},
		{name: "validate", args: []string{"validate"}, method: http.MethodPost, endpoint: "/server/tor/validate"},
		{name: "restart", args: []string{"restart"}, method: http.MethodPost, endpoint: "/server/tor/restart", mutating: true},
		{name: "regenerate", args: []string{"regenerate"}, method: http.MethodPost, endpoint: "/server/tor/regenerate", mutating: true},
		{name: "vanity start", args: []string{"vanity", "start", "abc", "--workers", "2"}, method: http.MethodPost, endpoint: "/server/tor/vanity/start", mutating: true},
		{name: "vanity stop", args: []string{"vanity", "stop"}, method: http.MethodPost, endpoint: "/server/tor/vanity/stop", mutating: true},
		{name: "vanity apply", args: []string{"vanity", "apply", "abc", "--yes"}, method: http.MethodPost, endpoint: "/server/tor/vanity/apply", mutating: true},
		{name: "import", args: []string{"import-keys", "/tmp/keys", "--yes"}, method: http.MethodPost, endpoint: "/server/tor/import-keys", mutating: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			method, endpoint, body, mutating, err := parseTorMaintenance(test.args)
			if err != nil {
				t.Fatal(err)
			}
			if method != test.method || endpoint != test.endpoint || mutating != test.mutating {
				t.Fatalf("route = %s %s mutating=%t", method, endpoint, mutating)
			}
			if test.name == "vanity start" && (body["prefix"] != "abc" || body["workers"] != 2) {
				t.Fatalf("vanity request = %#v", body)
			}
			if test.name == "import" && body["path"] != "/tmp/keys" {
				t.Fatalf("import request = %#v", body)
			}
		})
	}
}

func TestTorMaintenanceNoServerUsesLocalizedUnavailableExit(t *testing.T) {
	var stdout, stderr bytes.Buffer
	settings := config.Values{"server.port": 64999}
	err := runTorMaintenance("tor restart", settings, t.TempDir(), t.TempDir(), "adm_0123456789abcdefghijklmnopqrstuv", "en", &stdout, &stderr)
	var exit exitError
	if err == nil || !errors.As(err, &exit) || exit.code != 69 {
		t.Fatalf("maintenance error = %v, want unavailable exit", err)
	}
	if err.Error() != "Error: no running server detected — start the server first" {
		t.Fatalf("unavailable message = %q", err.Error())
	}
}
