package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	auditlog "github.com/apimgr/dict/src/audit"
)

func writeCLIBinaryRelease(t *testing.T, directory, version, binaryName string, contents []byte, checksum string) {
	t.Helper()
	if err := os.MkdirAll(directory, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "version.txt"), []byte(version+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, binaryName), contents, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "sha256.txt"), []byte(checksum+"  "+binaryName+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestCLIBinaryDiscoveryAndDownloadVerifyProvisionedChecksum(t *testing.T) {
	directory := t.TempDir()
	contents := []byte("dict command line client")
	hash := sha256.Sum256(contents)
	writeCLIBinaryRelease(t, directory, "1.2.3", "dict-cli-linux-amd64", contents, hex.EncodeToString(hash[:]))
	app := testHandler(t)
	app.Version = "1.2.3"
	app.SetCLIBinarySettings(directory, false, "1.0.0")
	auditPath := filepath.Join(t.TempDir(), "audit.log")
	auditLogger, err := auditlog.Open(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	app.SetAuditLogger(auditLogger)
	handler := app.Handler()

	discovery := httptest.NewRecorder()
	handler.ServeHTTP(discovery, httptest.NewRequest(http.MethodGet, "/api/autodiscover", nil))
	if discovery.Code != http.StatusOK {
		t.Fatalf("autodiscover status = %d, body %q", discovery.Code, discovery.Body.String())
	}
	var payload struct {
		Data struct {
			CLIVersions   map[string]map[string]string `json:"cli_versions"`
			CLIMinVersion string                       `json:"cli_min_version"`
		} `json:"data"`
	}
	if err := json.Unmarshal(discovery.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	metadata := payload.Data.CLIVersions["linux-amd64"]
	if metadata["version"] != "1.2.3" || metadata["sha256"] != hex.EncodeToString(hash[:]) || payload.Data.CLIMinVersion != "1.0.0" {
		t.Fatalf("autodiscover CLI data = %+v, min %q", metadata, payload.Data.CLIMinVersion)
	}

	download := httptest.NewRecorder()
	handler.ServeHTTP(download, httptest.NewRequest(http.MethodGet, "/api/v1/cli/binaries/dict-cli-linux-amd64", nil))
	if download.Code != http.StatusOK || download.Body.String() != string(contents) || download.Header().Get("Cache-Control") != "no-store" || !strings.HasPrefix(download.Header().Get("Content-Type"), "application/octet-stream") {
		t.Fatalf("binary response = %d, headers %v, body %q", download.Code, download.Header(), download.Body.String())
	}
	auditContents, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(auditContents), `"event":"cli.update_started"`) || !strings.Contains(string(auditContents), `"version":"1.2.3"`) || !strings.Contains(string(auditContents), `"platform":"linux-amd64"`) {
		t.Fatalf("binary download audit event missing release details: %s", auditContents)
	}
}

func TestCLIBinaryChecksumMismatchIsNotPublishedOrServed(t *testing.T) {
	directory := t.TempDir()
	writeCLIBinaryRelease(t, directory, "1.2.3", "dict-cli-linux-amd64", []byte("binary"), strings.Repeat("0", 64))
	app := testHandler(t)
	app.SetCLIBinarySettings(directory, false, "")
	handler := app.Handler()

	discovery := httptest.NewRecorder()
	handler.ServeHTTP(discovery, httptest.NewRequest(http.MethodGet, "/api/autodiscover", nil))
	if !strings.Contains(discovery.Body.String(), `"cli_versions":{}`) {
		t.Fatalf("mismatched binary was published: %s", discovery.Body.String())
	}
	download := httptest.NewRecorder()
	handler.ServeHTTP(download, httptest.NewRequest(http.MethodGet, "/api/v1/cli/binaries/dict-cli-linux-amd64", nil))
	if download.Code != http.StatusNotFound {
		t.Fatalf("mismatched binary download status = %d", download.Code)
	}
}

func TestCLIBinaryDownloadCanRequireOperatorBearerToken(t *testing.T) {
	directory := t.TempDir()
	contents := []byte("binary")
	hash := sha256.Sum256(contents)
	writeCLIBinaryRelease(t, directory, "1.2.3", "dict-cli-linux-amd64", contents, hex.EncodeToString(hash[:]))
	app := testHandler(t)
	app.SetCLIBinarySettings(directory, true, "")
	app.SetOperatorToken("operator-secret", true)
	handler := app.Handler()

	unauthorized := httptest.NewRecorder()
	handler.ServeHTTP(unauthorized, httptest.NewRequest(http.MethodGet, "/api/v1/cli/binaries/dict-cli-linux-amd64", nil))
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated binary download status = %d", unauthorized.Code)
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/cli/binaries/dict-cli-linux-amd64", nil)
	request.Header.Set("Authorization", "Bearer operator-secret")
	authorized := httptest.NewRecorder()
	handler.ServeHTTP(authorized, request)
	if authorized.Code != http.StatusOK || authorized.Body.String() != string(contents) {
		t.Fatalf("authenticated binary download = %d, body %q", authorized.Code, authorized.Body.String())
	}
}

func TestCLIMinimumVersionMustMatchPublishedVersionChannel(t *testing.T) {
	directory := t.TempDir()
	contents := []byte("devel binary")
	hash := sha256.Sum256(contents)
	writeCLIBinaryRelease(t, directory, "abcdef1", "dict-cli-linux-amd64", contents, hex.EncodeToString(hash[:]))
	app := testHandler(t)
	app.SetCLIBinarySettings(directory, false, "1.0.0")
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/autodiscover", nil))
	if strings.Contains(response.Body.String(), `"cli_min_version":"1.0.0"`) {
		t.Fatalf("mismatched CLI minimum was published: %s", response.Body.String())
	}
}

func TestCLIMinimumVersionMustMatchPublishedBetaFormat(t *testing.T) {
	for _, test := range []struct {
		published string
		minimum   string
		want      string
	}{
		{published: "20261224093000-beta", minimum: "20261223093000-beta", want: "20261223093000-beta"},
		{published: "20261224093000-beta", minimum: "1.2.3-beta", want: ""},
		{published: "1.2.3-beta", minimum: "20261223093000-beta", want: ""},
	} {
		directory := t.TempDir()
		contents := []byte("beta binary")
		hash := sha256.Sum256(contents)
		writeCLIBinaryRelease(t, directory, test.published, "dict-cli-linux-amd64", contents, hex.EncodeToString(hash[:]))
		app := testHandler(t)
		app.SetCLIBinarySettings(directory, false, test.minimum)
		response := httptest.NewRecorder()
		app.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/autodiscover", nil))
		if test.want == "" && strings.Contains(response.Body.String(), `"cli_min_version":`) {
			t.Errorf("published %q with minimum %q returned a minimum: %s", test.published, test.minimum, response.Body.String())
		}
		if test.want != "" && !strings.Contains(response.Body.String(), `"cli_min_version":"`+test.want+`"`) {
			t.Errorf("published %q with minimum %q omitted valid minimum: %s", test.published, test.minimum, response.Body.String())
		}
	}
}

func TestCLIBinaryVersionFormatRejectsInvalidSemverAndTimestamp(t *testing.T) {
	for _, value := range []string{"01.2.3", "1.02.3-beta", "20261324093000-beta", "20261232250000-beta", "abcdef"} {
		if format := cliVersionFormat(value); format != "" {
			t.Errorf("cliVersionFormat(%q) = %q, want invalid", value, format)
		}
	}
	for _, check := range []struct{ value, format string }{{"0.2.3", "stable"}, {"1.2.3-beta", "semver-beta"}, {"20261224093000-beta", "timestamp-beta"}} {
		if format := cliVersionFormat(check.value); format != check.format {
			t.Errorf("cliVersionFormat(%q) = %q, want %q", check.value, format, check.format)
		}
	}
}
