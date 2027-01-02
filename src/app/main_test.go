package app

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/apimgr/dict/src/acme"
	auditlog "github.com/apimgr/dict/src/audit"
	"github.com/apimgr/dict/src/cache"
	"github.com/apimgr/dict/src/config"
	"github.com/apimgr/dict/src/database"
	"github.com/apimgr/dict/src/dictd"
	"github.com/apimgr/dict/src/i2p"
	"github.com/apimgr/dict/src/mode"
	"github.com/apimgr/dict/src/notify"
	"github.com/apimgr/dict/src/remotelog"
	"github.com/apimgr/dict/src/scheduler"
	"github.com/apimgr/dict/src/server"
	"github.com/apimgr/dict/src/svcmgr"
	"github.com/apimgr/dict/src/tor"
)

func TestUsageErrorsUseExitStatusTwo(t *testing.T) {
	if got := exitCode(usageError{message: "invalid --color"}); got != 2 {
		t.Fatalf("usage exit status = %d, want 2", got)
	}
	if got := exitCode(fmt.Errorf("runtime failure")); got != 1 {
		t.Fatalf("runtime exit status = %d, want 1", got)
	}
}

func TestExtractServiceCommandConsumesTheNextTokenLiterally(t *testing.T) {
	service, args, err := extractServiceCommand([]string{"--lang", "en", "--service", "--install", "--version"})
	if err != nil {
		t.Fatal(err)
	}
	if service != "--install" {
		t.Fatalf("service action = %q, want --install", service)
	}
	if !reflect.DeepEqual(args, []string{"--lang", "en", "--version"}) {
		t.Fatalf("remaining args = %#v", args)
	}
}

func TestExtractServiceCommandRejectsMissingUnknownAndDuplicateActions(t *testing.T) {
	for _, args := range [][]string{{"--service"}, {"--service", "delete"}, {"--service", "start", "--service", "stop"}} {
		if _, _, err := extractServiceCommand(args); err == nil {
			t.Errorf("extractServiceCommand(%v) succeeded", args)
		}
	}
}

func TestServiceSystemActionRequiresPrivilegeOnlyWithoutUserService(t *testing.T) {
	tests := []struct {
		name          string
		action        string
		elevated      bool
		userInstalled bool
		want          bool
	}{
		{name: "non-root system start", action: "start", want: true},
		{name: "non-root system uninstall", action: "--uninstall", want: true},
		{name: "user service start", action: "start", userInstalled: true},
		{name: "elevated system start", action: "start", elevated: true},
		{name: "install falls back to user manager", action: "--install"},
		{name: "help does not require privileges", action: "--help"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := serviceSystemActionNeedsPrivilege(test.action, test.elevated, test.userInstalled); got != test.want {
				t.Fatalf("serviceSystemActionNeedsPrivilege() = %t, want %t", got, test.want)
			}
		})
	}
}

func TestServiceUninstallConfirmationRequiresExplicitYes(t *testing.T) {
	for _, test := range []struct {
		answer string
		want   bool
	}{{answer: "y\n", want: true}, {answer: "YES\n", want: true}, {answer: "\n"}, {answer: "n\n"}, {answer: "yes maybe\n"}} {
		var output bytes.Buffer
		got, err := confirmServiceUninstall(strings.NewReader(test.answer), &output, "en")
		if err != nil {
			t.Fatalf("confirmServiceUninstall(%q): %v", test.answer, err)
		}
		if got != test.want {
			t.Errorf("confirmServiceUninstall(%q) = %t, want %t", test.answer, got, test.want)
		}
		if !strings.Contains(output.String(), "Continue? [y/N]") {
			t.Errorf("confirmation prompt = %q", output.String())
		}
	}
}

func TestServiceUninstallCancellationDoesNotCallRemoval(t *testing.T) {
	removed := false
	err := runConfirmedServiceUninstall(func() (bool, error) { return false, nil }, func() error {
		removed = true
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if removed {
		t.Fatal("service removal ran without confirmation")
	}
}

func TestServiceHelpUsesSelectedLocaleAndReportsStatusFields(t *testing.T) {
	for _, locale := range []string{"ar", "de", "en", "es", "fr", "it"} {
		var output bytes.Buffer
		if err := writeServiceHelp(&output, locale); err != nil {
			t.Fatal(err)
		}
		for _, expected := range []string{"{installed}", "{state}", "{autostart}", "{pid}"} {
			if strings.Contains(output.String(), expected) {
				t.Errorf("locale %s service help left %q unresolved", locale, expected)
			}
		}
		for _, expected := range []string{"--install", "--disable", "--uninstall", "69", "74", "77", "PID"} {
			if !strings.Contains(output.String(), expected) {
				t.Errorf("locale %s service help omitted %q", locale, expected)
			}
		}
		if locale == "fr" {
			for _, expected := range []string{"Commandes de gestion du service", "Service :", "État :", "Démarrage :"} {
				if !strings.Contains(output.String(), expected) {
					t.Errorf("French service help omitted %q", expected)
				}
			}
		}
		if locale != "en" && strings.Contains(output.String(), "Service management commands") {
			t.Errorf("locale %s service help contains English heading: %s", locale, output.String())
		}
	}
}

func TestLocalizedServiceErrorsUseDocumentedExitCodes(t *testing.T) {
	if got := ExitCode(localizedServiceError(svcmgr.ErrUnavailable, "fr")); got != 69 {
		t.Fatalf("service manager error exit code = %d, want 69", got)
	}
	privilege := localizedServiceError(errors.New("permission denied"), "fr")
	if got := ExitCode(privilege); got != 77 {
		t.Fatalf("permission error exit code = %d, want 77", got)
	}
	if strings.Contains(privilege.Error(), "permission denied") {
		t.Fatalf("permission error was not translated: %v", privilege)
	}
}

func TestMissingServiceAccountToolsUseExitCode69(t *testing.T) {
	err := serviceManagementError(svcmgr.ErrServiceAccountToolsUnavailable)
	if got := ExitCode(err); got != 69 {
		t.Fatalf("missing service account tools exit code = %d, want 69", got)
	}
}

func TestServerCLIHelpUsesSelectedLocaleAndConfiguredFlags(t *testing.T) {
	var output bytes.Buffer
	printServerHelp(&output, "fr")
	for _, expected := range []string{"Utilisation :", "Informations :", "--dict-address ADDR", "--maintenance CMD", "--update [check|yes|branch {stable|beta|devel}]"} {
		if !strings.Contains(output.String(), expected) {
			t.Errorf("French server help omitted %q", expected)
		}
	}
	if strings.Contains(output.String(), "Usage:") || strings.Contains(output.String(), "Information:") {
		t.Fatalf("French server help contains English headings: %s", output.String())
	}
	if got := serverCLIHelpLanguage("unsupported"); got != "en" {
		t.Fatalf("unsupported help language = %q, want en", got)
	}
}

func TestServerStatusHelpDoesNotClaimDICTProbe(t *testing.T) {
	for _, language := range []string{"ar", "de", "en", "es", "fr", "it"} {
		var output bytes.Buffer
		printServerHelp(&output, language)
		statusLine := ""
		for _, line := range strings.Split(output.String(), "\n") {
			if strings.Contains(line, "--status") {
				statusLine = line
				break
			}
		}
		if statusLine == "" {
			t.Errorf("%s server help omitted --status", language)
			continue
		}
		if strings.Contains(strings.ToLower(statusLine), "dict") {
			t.Errorf("%s server help claims --status probes DICT: %q", language, statusLine)
		}
	}
}

func TestMaintenanceHelpRequestedBeforeCommandExecution(t *testing.T) {
	tests := []struct {
		name      string
		command   string
		arguments []string
		want      bool
	}{
		{name: "group help", command: "--help", want: true},
		{name: "command help", command: "backup", arguments: []string{"--help"}, want: true},
		{name: "nested command help", command: "security update", arguments: []string{"report-id", "--help"}, want: true},
		{name: "ordinary command", command: "backup", arguments: []string{"test"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := maintenanceHelpRequested(test.command, test.arguments); got != test.want {
				t.Fatalf("maintenanceHelpRequested() = %t, want %t", got, test.want)
			}
		})
	}
}

func TestServerMaintenanceHelpExitsBeforeRuntimeInitialization(t *testing.T) {
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	previousStdout := os.Stdout
	os.Stdout = writer
	t.Cleanup(func() {
		os.Stdout = previousStdout
		_ = reader.Close()
		_ = writer.Close()
	})
	if err := Run(context.Background(), config.ServerConfig{Maintenance: "--help", Language: "en"}); err != nil {
		t.Fatalf("Run(--maintenance --help) error = %v", err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	os.Stdout = previousStdout
	data, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "Maintenance command help") || !strings.Contains(string(data), "compliance") {
		t.Fatalf("maintenance help output = %q", data)
	}
}

func TestModeMaintenanceRequiresOperatorAuthorization(t *testing.T) {
	if err := maintenanceAuthorizationError("mode development", false, true, false); err == nil {
		t.Fatal("mode change was accepted without a matching operator token")
	}
	if err := maintenanceAuthorizationError("mode development", false, true, true); err != nil {
		t.Fatalf("valid operator token was rejected: %v", err)
	}
	if err := maintenanceAuthorizationError("mode development", true, false, false); err != nil {
		t.Fatalf("root mode change was rejected: %v", err)
	}
}

func TestServerStatusLanguageUsesConfiguredOrEnglishFallback(t *testing.T) {
	if got := serverCLIStatusLanguage("fr", "config", ""); got != "fr" {
		t.Fatalf("configured status language = %q, want fr", got)
	}
	if got := serverCLIStatusLanguage("fr", "config", "unsupported"); got != "en" {
		t.Fatalf("unsupported status language = %q, want en", got)
	}
}

func TestConfigShowPrintsMaskedConfigurationWithoutDatabase(t *testing.T) {
	dir := t.TempDir()
	manager, err := config.NewManager(dir, config.Defaults())
	if err != nil {
		t.Fatal(err)
	}
	settings, err := manager.Load()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("PORT", "")
	var output bytes.Buffer
	paths := config.Paths{Config: dir, Data: filepath.Join(dir, "data"), Cache: filepath.Join(dir, "cache"), Log: filepath.Join(dir, "log"), Backup: filepath.Join(dir, "backup")}
	if err := runConfigShow(&output, manager, settings, paths, config.PathOptions{}, map[string]bool{"port": true}, 6500, "", "", "", "auto", "", 0, ""); err != nil {
		t.Fatal(err)
	}
	report := output.String()
	if !strings.Contains(report, "server.port\t6500\tflag") {
		t.Fatalf("configuration report omitted flag override: %q", report)
	}
	token := settings.String("server.operator_token", "")
	if token == "" || !strings.Contains(report, "server.operator_token\t********\tsecrets.yml") || strings.Contains(report, token) {
		t.Fatalf("configuration report did not mask the operator token: %q", report)
	}
	if !strings.Contains(report, "server.mode\t\"production\"\tdefault") {
		t.Fatalf("configuration report omitted default source: %q", report)
	}
}

func TestRunServesRequestAndStopsOnContextCancellation(t *testing.T) {
	root := t.TempDir()
	stdout, err := os.Create(filepath.Join(root, "server-output.log"))
	if err != nil {
		t.Fatal(err)
	}
	originalStdout := os.Stdout
	os.Stdout = stdout
	t.Cleanup(func() {
		os.Stdout = originalStdout
		_ = stdout.Close()
	})
	httpListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dictListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_ = httpListener.Close()
		t.Fatal(err)
	}
	defer func() {
		_ = httpListener.Close()
		_ = dictListener.Close()
	}()
	args := []string{
		"--config", filepath.Join(root, "config"), "--data", filepath.Join(root, "data"),
		"--cache", filepath.Join(root, "cache"), "--log", filepath.Join(root, "log"),
		"--backup", filepath.Join(root, "backup"), "--pid", filepath.Join(root, "run", "dict.pid"),
		"--address", "127.0.0.1", "--port", strconv.Itoa(httpListener.Addr().(*net.TCPAddr).Port),
		"--dict-address", "127.0.0.1", "--dict-port", strconv.Itoa(dictListener.Addr().(*net.TCPAddr).Port),
		"--color", "off",
	}
	cfg, err := config.Load(args)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Paths.System = false
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ready := make(chan struct{})
	result := make(chan error, 1)
	finished := false
	go func() { result <- run(ctx, cfg, httpListener, dictListener, ready) }()
	t.Cleanup(func() {
		cancel()
		if finished {
			return
		}
		select {
		case err := <-result:
			if err != nil {
				t.Errorf("server returned during cleanup: %v", err)
			}
		case <-time.After(25 * time.Second):
			t.Error("server did not exit during test cleanup")
		}
	})
	select {
	case <-ready:
	case err := <-result:
		finished = true
		t.Fatalf("server returned before readiness: %v", err)
	case <-time.After(20 * time.Second):
		cancel()
		t.Fatal("server did not become ready")
	}
	client := &http.Client{Timeout: 5 * time.Second}
	response, err := client.Get("http://" + httpListener.Addr().String() + "/")
	if err != nil {
		cancel()
		t.Fatalf("request after readiness: %v", err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK {
		cancel()
		t.Fatalf("homepage status = %d, want %d", response.StatusCode, http.StatusOK)
	}
	cancel()
	select {
	case err := <-result:
		finished = true
		if err != nil {
			t.Fatalf("server shutdown after cancellation: %v", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("server did not stop after context cancellation")
	}
}

func TestRunCompletesPersistedMaintenanceEpisodeAfterRestart(t *testing.T) {
	root := t.TempDir()
	configDirectory := filepath.Join(root, "config")
	dataDirectory := filepath.Join(root, "data")
	if err := os.MkdirAll(configDirectory, 0700); err != nil {
		t.Fatal(err)
	}
	configContents := fmt.Sprintf("server:\n  spec_version: %s\nnotify:\n  email:\n    events: []\ncontact:\n  admin:\n    email: \"\"\n", currentSpecVersion())
	if err := os.WriteFile(filepath.Join(configDirectory, "server.yml"), []byte(configContents), 0600); err != nil {
		t.Fatal(err)
	}
	initialReadOnly, err := config.LoadReadOnly(configDirectory, config.Defaults())
	if err != nil || initialReadOnly.String("server.spec_version", "") != currentSpecVersion() {
		t.Fatalf("current spec version was not readable from the test config: version=%q error=%v", initialReadOnly.String("server.spec_version", ""), err)
	}
	state, err := newMaintenanceState(time.Now().UTC().Add(-time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dataDirectory, 0700); err != nil {
		t.Fatal(err)
	}
	if err := saveMaintenanceState(dataDirectory, state); err != nil {
		t.Fatal(err)
	}
	stdout, err := os.Create(filepath.Join(root, "server-output.log"))
	if err != nil {
		t.Fatal(err)
	}
	originalStdout := os.Stdout
	os.Stdout = stdout
	t.Cleanup(func() {
		os.Stdout = originalStdout
		_ = stdout.Close()
	})
	httpListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dictListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_ = httpListener.Close()
		t.Fatal(err)
	}
	defer func() {
		_ = httpListener.Close()
		_ = dictListener.Close()
	}()
	args := []string{
		"--config", configDirectory, "--data", dataDirectory,
		"--cache", filepath.Join(root, "cache"), "--log", filepath.Join(root, "log"),
		"--backup", filepath.Join(root, "backup"), "--pid", filepath.Join(root, "run", "dict.pid"),
		"--address", "127.0.0.1", "--port", strconv.Itoa(httpListener.Addr().(*net.TCPAddr).Port),
		"--dict-address", "127.0.0.1", "--dict-port", strconv.Itoa(dictListener.Addr().(*net.TCPAddr).Port),
		"--color", "off",
	}
	cfg, err := config.Load(args)
	if err != nil {
		t.Fatal(err)
	}
	readOnly, err := config.LoadReadOnly(configDirectory, config.Defaults())
	if err != nil || readOnly.String("server.spec_version", "") != currentSpecVersion() {
		contents, _ := os.ReadFile(filepath.Join(configDirectory, "server.yml"))
		t.Fatalf("current spec version was not retained before startup: version=%q error=%v config=%s", readOnly.String("server.spec_version", ""), err, contents)
	}
	cfg.Paths.System = false
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ready := make(chan struct{})
	result := make(chan error, 1)
	finished := false
	go func() { result <- run(ctx, cfg, httpListener, dictListener, ready) }()
	t.Cleanup(func() {
		cancel()
		if finished {
			return
		}
		select {
		case err := <-result:
			if err != nil {
				t.Errorf("server returned during cleanup: %v", err)
			}
		case <-time.After(25 * time.Second):
			t.Error("restarted server did not exit during cleanup")
		}
	})
	select {
	case <-ready:
	case err := <-result:
		finished = true
		t.Fatalf("restarted server returned before readiness: %v", err)
	case <-time.After(20 * time.Second):
		cancel()
		t.Fatal("restarted server did not become ready")
	}
	if loaded, err := loadMaintenanceState(dataDirectory); err != nil || loaded != nil {
		t.Fatalf("maintenance state after successful restart = %#v, %v", loaded, err)
	}
	auditData, err := os.ReadFile(filepath.Join(root, "log", "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(auditData, []byte("server.maintenance_exited")) || !bytes.Contains(auditData, []byte(state.EpisodeID)) || strings.Count(string(auditData), `"event":"server.maintenance_exited"`) != 1 {
		t.Fatalf("restart audit chain did not record the maintenance episode exactly once: %s", auditData)
	}
	cancel()
	select {
	case err := <-result:
		finished = true
		if err != nil {
			t.Fatalf("restarted server shutdown: %v", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("restarted server did not stop after context cancellation")
	}
}

func TestStartupOrderFromEmptyAndPreviousReleaseShapes(t *testing.T) {
	for _, shape := range []string{"empty", "previous-release"} {
		t.Run(shape, func(t *testing.T) {
			root := t.TempDir()
			configDirectory := filepath.Join(root, "config")
			if shape == "previous-release" {
				if err := os.MkdirAll(filepath.Join(configDirectory, "server.d"), 0755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(configDirectory, "server.yml"), []byte("server:\n  port: 80\n"), 0644); err != nil {
					t.Fatal(err)
				}
				if err := os.MkdirAll(filepath.Join(root, "data", "db"), 0777); err != nil {
					t.Fatal(err)
				}
			}
			var order startupOrder
			advance := func(step string, run func() error) {
				t.Helper()
				if err := order.advance(step); err != nil {
					t.Fatalf("advance %q from %s installation: %v", step, shape, err)
				}
				if err := run(); err != nil {
					t.Fatalf("run %q from %s installation: %v", step, shape, err)
				}
			}
			var peek config.StartupPeek
			var paths config.Paths
			var settings config.Values
			advance("private-config", func() error { return config.EnforceConfigPrivate(configDirectory) })
			advance("instance-lock", func() error { return nil })
			advance("early-peek", func() error {
				var err error
				peek, err = config.PeekStartupForMode(configDirectory, config.Defaults(), false)
				return err
			})
			advance("resolve-paths", func() error {
				var err error
				paths, err = config.ResolvePathOptions(config.PathOptions{
					Config: configDirectory, Data: filepath.Join(root, "data"),
					Cache: filepath.Join(root, "cache"), Log: filepath.Join(root, "logs"),
					Backup: filepath.Join(root, "backup"),
				})
				paths.System = false
				return err
			})
			advance("reset", func() error { return nil })
			advance("step-7b-update-recovery", func() error { return nil })
			advance("prepare-paths", func() error {
				if err := paths.Ensure(); err != nil {
					return err
				}
				databaseDirectory := filepath.Join(paths.Data, "db")
				if err := os.MkdirAll(databaseDirectory, 0700); err != nil {
					return err
				}
				return os.Chmod(databaseDirectory, 0700)
			})
			advance("audit-and-prebind", func() error {
				_, err := applyStartupAuditPermissions(paths, peek.AuditGroup, peek.AuditFile, 0, 0)
				if err != nil {
					return err
				}
				listener, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					return err
				}
				return listener.Close()
			})
			advance("privilege-drop", func() error { return nil })
			advance("logging", func() error {
				file, err := openStartupLog(paths)
				if err != nil {
					return err
				}
				return file.Close()
			})
			advance("pid", func() error { return nil })
			advance("full-config", func() error {
				manager, err := config.NewManager(paths.Config, config.Defaults())
				if err != nil {
					return err
				}
				settings, err = manager.Load()
				return err
			})
			if len(settings) == 0 {
				t.Fatalf("full config load returned no settings from %s installation", shape)
			}
			if err := order.complete(); err != nil {
				t.Fatalf("startup order from %s installation: %v", shape, err)
			}
			serverInfo, err := os.Stat(filepath.Join(paths.Config, "server.yml"))
			if err != nil {
				t.Fatal(err)
			}
			if serverInfo.Mode().Perm() != 0600 {
				t.Fatalf("server.yml mode = %04o, want 0600", serverInfo.Mode().Perm())
			}
			if info, err := os.Stat(filepath.Join(paths.Data, "db")); err != nil || !info.IsDir() {
				t.Fatalf("database directory was not prepared: info=%v err=%v", info, err)
			}
			if info, err := os.Stat(filepath.Join(paths.Data, "db")); err == nil && info.Mode().Perm() != 0700 {
				t.Fatalf("database directory mode = %04o, want 0700", info.Mode().Perm())
			}
		})
	}
}

func TestStartupAuditPermissionsArePrivateForUserMode(t *testing.T) {
	logDirectory := filepath.Join(t.TempDir(), "logs")
	if err := os.MkdirAll(logDirectory, 0700); err != nil {
		t.Fatal(err)
	}
	paths := config.Paths{Log: logDirectory, System: false}
	if _, err := applyStartupAuditPermissions(paths, "", "audit.log", 0, 0); err != nil {
		t.Fatalf("apply private audit permissions: %v", err)
	}
	directoryInfo, err := os.Stat(logDirectory)
	if err != nil {
		t.Fatal(err)
	}
	if directoryInfo.Mode().Perm() != 0700 {
		t.Fatalf("log directory mode = %04o, want 0700", directoryInfo.Mode().Perm())
	}
	fileInfo, err := os.Stat(filepath.Join(logDirectory, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	if fileInfo.Mode().Perm() != 0600 {
		t.Fatalf("audit file mode = %04o, want 0600", fileInfo.Mode().Perm())
	}
}

func TestConfigShowReportsOutputOverrideSources(t *testing.T) {
	dir := t.TempDir()
	manager, err := config.NewManager(dir, config.Defaults())
	if err != nil {
		t.Fatal(err)
	}
	settings, err := manager.Load()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("DICT_OUTPUT_COLOR", "off")
	t.Setenv("DICT_OUTPUT_EMOJI", "true")
	paths := config.Paths{Config: dir, Data: filepath.Join(dir, "data"), Cache: filepath.Join(dir, "cache"), Log: filepath.Join(dir, "log"), Backup: filepath.Join(dir, "backup")}
	var output bytes.Buffer
	if err := runConfigShow(&output, manager, settings, paths, config.PathOptions{}, map[string]bool{}, 0, "", "", "", "auto", "", 0, ""); err != nil {
		t.Fatal(err)
	}
	report := output.String()
	for _, expected := range []string{
		"terminal.color\tfalse\tDICT_OUTPUT_COLOR",
		"terminal.emoji\ttrue\tDICT_OUTPUT_EMOJI",
	} {
		if !strings.Contains(report, expected) {
			t.Errorf("configuration report omitted effective output source %q: %q", expected, report)
		}
	}
	if strings.Contains(report, "environment.DICT_OUTPUT_COLOR") || strings.Contains(report, "environment.DICT_OUTPUT_EMOJI") {
		t.Fatalf("key-backed output variables were duplicated as unkeyed environment values: %q", report)
	}

	output.Reset()
	if err := runConfigShow(&output, manager, settings, paths, config.PathOptions{}, map[string]bool{"color": true}, 0, "", "", "", "on", "", 0, ""); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "terminal.color\t\"on\"\tflag") {
		t.Fatalf("configuration report omitted explicit color flag source: %q", output.String())
	}
}

func TestConfigShowReportsOutputLanguageSource(t *testing.T) {
	dir := t.TempDir()
	manager, err := config.NewManager(dir, config.Defaults())
	if err != nil {
		t.Fatal(err)
	}
	settings, err := manager.Load()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("LC_ALL", "de_DE.UTF-8")
	t.Setenv("LANG", "fr_FR.UTF-8")
	paths := config.Paths{Config: dir, Data: filepath.Join(dir, "data"), Cache: filepath.Join(dir, "cache"), Log: filepath.Join(dir, "log"), Backup: filepath.Join(dir, "backup")}
	var output bytes.Buffer
	if err := runConfigShow(&output, manager, settings, paths, config.PathOptions{}, map[string]bool{}, 0, "", "", "", "auto", "", 0, ""); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "i18n.default_language\t\"de\"\tLC_ALL") {
		t.Fatalf("configuration report omitted system locale precedence: %q", output.String())
	}
	output.Reset()
	if err := runConfigShow(&output, manager, settings, paths, config.PathOptions{}, map[string]bool{}, 0, "", "", "", "auto", "", 0, "es"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "i18n.default_language\t\"es\"\tflag") {
		t.Fatalf("configuration report omitted --lang source: %q", output.String())
	}
	t.Setenv("LC_ALL", "")
	output.Reset()
	if err := runConfigShow(&output, manager, settings, paths, config.PathOptions{}, map[string]bool{}, 0, "", "", "", "auto", "", 0, ""); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "i18n.default_language\t\"fr\"\tLANG") {
		t.Fatalf("configuration report omitted LANG fallback source: %q", output.String())
	}
}

func TestOutputLanguagePrecedenceHonorsExplicitConfiguration(t *testing.T) {
	t.Setenv("LC_ALL", "de_DE.UTF-8")
	t.Setenv("LANG", "fr_FR.UTF-8")
	if got, source := resolveOutputLanguage("it", "server.d/20-i18n.yml", ""); got != "it" || source != "server.d/20-i18n.yml" {
		t.Fatalf("configured language = %q from %q; want it from drop-in", got, source)
	}
	if got, source := resolveOutputLanguage("it", "server.d/20-i18n.yml", "es"); got != "es" || source != "flag" {
		t.Fatalf("flag language = %q from %q; want es from flag", got, source)
	}
	t.Setenv("LC_ALL", "C")
	if got, source := resolveOutputLanguage("en", "default", ""); got != "en" || source != "LC_ALL" {
		t.Fatalf("C locale fallback = %q from %q; want en from LC_ALL", got, source)
	}
}

func TestConfigShadowedKeysTrackOnlyValidEffectiveOverrides(t *testing.T) {
	for _, name := range []string{"CACHE_DIR", "LOG_DIR", "BACKUP_DIR"} {
		t.Setenv(name, "")
	}
	t.Setenv("DICT_PORT", "2629")
	t.Setenv("PORT", "8081,8444")
	t.Setenv("LISTEN", "127.0.0.1")
	t.Setenv("MODE", "development")
	t.Setenv("DICT_OUTPUT_COLOR", "off")
	t.Setenv("DICT_OUTPUT_EMOJI", "yes")
	t.Setenv("DATA_DIR", filepath.Join(t.TempDir(), "data"))
	cfg := config.ServerConfig{Visited: map[string]bool{}}
	got := configShadowedKeys(cfg)
	want := []string{"data.dir", "dictd.port", "server.address", "server.mode", "server.port", "terminal.color", "terminal.emoji"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("environment-shadowed keys = %#v, want %#v", got, want)
	}

	t.Setenv("PORT", "invalid")
	t.Setenv("DICT_PORT", "invalid")
	t.Setenv("LISTEN", "not-an-address")
	t.Setenv("MODE", "invalid")
	t.Setenv("DICT_OUTPUT_COLOR", "invalid")
	t.Setenv("DICT_OUTPUT_EMOJI", "invalid")
	t.Setenv("DATA_DIR", "")
	cfg.PathOptions = config.PathOptions{}
	if got := configShadowedKeys(cfg); len(got) != 0 {
		t.Fatalf("invalid environment overrides shadowed config keys: %#v", got)
	}
}

func TestConfigShadowedKeysIncludeValidCommandLineOverrides(t *testing.T) {
	for _, name := range []string{"DICT_PORT", "PORT", "LISTEN", "MODE", "DICT_OUTPUT_COLOR", "DICT_OUTPUT_EMOJI", "DATA_DIR", "CACHE_DIR", "LOG_DIR", "BACKUP_DIR"} {
		t.Setenv(name, "")
	}
	cfg := config.ServerConfig{
		BaseURL: "/dict", Color: "on", DICTAddress: "127.0.0.1", DICTPort: 2528,
		HTTPAddress: "[::1]", HTTPPort: "8081,8444", Language: "fr", Mode: "debug",
		Visited: map[string]bool{
			"address": true, "baseurl": true, "color": true, "daemon": true,
			"dict-address": true, "dict-port": true, "lang": true,
			"mode": true, "port": true,
		},
	}
	want := []string{
		"dictd.address", "dictd.port", "i18n.default_language", "server.address",
		"server.base_path", "server.daemonize", "server.mode", "server.port", "terminal.color",
	}
	if got := configShadowedKeys(cfg); !reflect.DeepEqual(got, want) {
		t.Fatalf("flag-shadowed keys = %#v, want %#v", got, want)
	}
}

func TestConfigShowReportsDictListenerFlagSources(t *testing.T) {
	t.Setenv("DICT_PORT", "")
	dir := t.TempDir()
	manager, err := config.NewManager(dir, config.Defaults())
	if err != nil {
		t.Fatal(err)
	}
	settings, err := manager.Load()
	if err != nil {
		t.Fatal(err)
	}
	paths := config.Paths{Config: dir, Data: filepath.Join(dir, "data"), Cache: filepath.Join(dir, "cache"), Log: filepath.Join(dir, "log"), Backup: filepath.Join(dir, "backup")}
	var output bytes.Buffer
	visited := map[string]bool{"dict-address": true, "dict-port": true}
	if err := runConfigShow(&output, manager, settings, paths, config.PathOptions{}, visited, 0, "", "", "", "auto", "127.0.0.1", 2528, ""); err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{
		"dictd.address\t\"127.0.0.1\"\tflag",
		"dictd.port\t2528\tflag",
	} {
		if !strings.Contains(output.String(), expected) {
			t.Errorf("configuration report omitted listener flag source %q", expected)
		}
	}
}

func TestConfigShowReportsEffectiveDirectorySourcesOnTheirKeys(t *testing.T) {
	dir := t.TempDir()
	manager, err := config.NewManager(dir, config.Defaults())
	if err != nil {
		t.Fatal(err)
	}
	settings, err := manager.Load()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("CONFIG_DIR", "")
	t.Setenv("DATA_DIR", "")
	t.Setenv("CACHE_DIR", "/environment/cache")
	t.Setenv("LOG_DIR", "")
	t.Setenv("BACKUP_DIR", "")
	paths := config.Paths{
		Config: "/environment/config", Data: "/flag/data", Cache: "/environment/cache",
		Log: "/default/log", Backup: "/default/backup",
	}
	pathFlags := config.PathOptions{Data: "/flag/data"}
	var output bytes.Buffer
	if err := runConfigShow(&output, manager, settings, paths, pathFlags, map[string]bool{"data": true}, 0, "", "", "", "auto", "", 0, ""); err != nil {
		t.Fatal(err)
	}
	report := output.String()
	for _, expected := range []string{
		"environment.CONFIG_DIR\t\"/environment/config\"\tdefault",
		"data.dir\t\"/flag/data\"\tflag",
		"cache.dir\t\"/environment/cache\"\tCACHE_DIR",
		"logging.dir\t\"/default/log\"\tdefault",
		"backup.dir\t\"/default/backup\"\tdefault",
	} {
		if !strings.Contains(report, expected) {
			t.Errorf("configuration report omitted effective directory source %q", expected)
		}
	}
	for _, incorrect := range []string{"environment.DATA_DIR", "environment.CACHE_DIR", "environment.LOG_DIR", "environment.BACKUP_DIR"} {
		if strings.Contains(report, incorrect) {
			t.Errorf("configuration report duplicated keyed directory as %q", incorrect)
		}
	}
}

func TestConfigShowReportsEveryStartEnvironmentSources(t *testing.T) {
	dir := t.TempDir()
	databaseDir := filepath.Join(dir, "sqlite")
	paths := config.Paths{
		Config: dir, Data: filepath.Join(dir, "data"), Cache: filepath.Join(dir, "cache"),
		Log: filepath.Join(dir, "log"), Backup: filepath.Join(dir, "backup"),
	}
	for name, value := range map[string]string{
		"CONFIG_DIR": dir, "DATA_DIR": paths.Data, "CACHE_DIR": paths.Cache,
		"LOG_DIR": paths.Log, "BACKUP_DIR": paths.Backup, "DATABASE_DIR": databaseDir,
		"DICT_PORT": "2629",
		"PORT":      "6401,6402", "LISTEN": "127.0.0.1", "MODE": "development",
		"DOMAIN": "dict.example", "HOSTNAME": "dict-host", "TZ": "UTC",
		"NO_COLOR": "1", "TERM": "dumb", "DICT_OUTPUT_COLOR": "off",
		"DICT_OUTPUT_EMOJI": "true", "LC_ALL": "fr_FR.UTF-8", "LANG": "de_DE.UTF-8",
	} {
		t.Setenv(name, value)
	}
	manager, err := config.NewManager(dir, config.Defaults())
	if err != nil {
		t.Fatal(err)
	}
	settings, err := manager.Load()
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	if err := runConfigShow(&output, manager, settings, paths, config.PathOptions{}, map[string]bool{}, 0, "", "", "", "auto", "", 0, ""); err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{
		"server.port\t6401,6402\tPORT",
		"server.address\t\"127.0.0.1\"\tLISTEN",
		"dictd.port\t2629\tDICT_PORT",
		"server.mode\t\"development\"\tMODE",
		"i18n.default_language\t\"fr\"\tLC_ALL",
		"data.dir\t\"" + paths.Data + "\"\tDATA_DIR",
		"cache.dir\t\"" + paths.Cache + "\"\tCACHE_DIR",
		"logging.dir\t\"" + paths.Log + "\"\tLOG_DIR",
		"backup.dir\t\"" + paths.Backup + "\"\tBACKUP_DIR",
		"terminal.color\tfalse\tDICT_OUTPUT_COLOR",
		"terminal.emoji\ttrue\tDICT_OUTPUT_EMOJI",
		"environment.CONFIG_DIR\t\"" + dir + "\"\tCONFIG_DIR",
		"environment.DATABASE_DIR\t\"" + databaseDir + "\"\tenvironment",
		"environment.DOMAIN\t\"dict.example\"\tenvironment",
		"environment.HOSTNAME\t\"dict-host\"\tenvironment",
		"environment.TZ\t\"UTC\"\tenvironment",
		"environment.NO_COLOR\t\"1\"\tenvironment",
		"environment.TERM\t\"dumb\"\tenvironment",
	} {
		if !strings.Contains(output.String(), expected) {
			t.Errorf("configuration report omitted environment source %q", expected)
		}
	}
	for _, excluded := range []string{"environment.PID_FILE\t", "environment.DEBUG\t", "environment.LANG\t", "environment.LC_ALL\t"} {
		if strings.Contains(output.String(), excluded) {
			t.Errorf("configuration report emitted excluded or key-backed environment source %q", excluded)
		}
	}
	t.Setenv("DATABASE_DIR", "../invalid")
	output.Reset()
	if err := runConfigShow(&output, manager, settings, paths, config.PathOptions{}, map[string]bool{}, 0, "", "", "", "auto", "", 0, ""); err != nil {
		t.Fatal(err)
	}
	if expected := "environment.DATABASE_DIR\t\"" + filepath.Join(paths.Data, "db") + "\"\tdefault"; !strings.Contains(output.String(), expected) {
		t.Fatalf("configuration report mislabeled invalid DATABASE_DIR fallback: want %q", expected)
	}
}

func TestConfigShowReportsEveryConfigurationFlagSource(t *testing.T) {
	dir := t.TempDir()
	manager, err := config.NewManager(dir, config.Defaults())
	if err != nil {
		t.Fatal(err)
	}
	settings, err := manager.Load()
	if err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]string{
		"CONFIG_DIR": "/env/config", "DATA_DIR": "/env/data", "CACHE_DIR": "/env/cache",
		"LOG_DIR": "/env/log", "BACKUP_DIR": "/env/backup", "PORT": "6500",
		"LISTEN": "127.0.0.2", "MODE": "production", "DICT_OUTPUT_COLOR": "off",
	} {
		t.Setenv(name, value)
	}
	paths := config.Paths{
		Config: "/flag/config", Data: "/flag/data", Cache: "/flag/cache",
		Log: "/flag/log", Backup: "/flag/backup",
	}
	pathFlags := config.PathOptions{
		Config: paths.Config, Data: paths.Data, Cache: paths.Cache,
		Log: paths.Log, Backup: paths.Backup,
	}
	visited := map[string]bool{
		"port": true, "address": true, "baseurl": true, "dict-address": true,
		"dict-port": true, "color": true,
	}
	var output bytes.Buffer
	if err := runConfigShow(&output, manager, settings, paths, pathFlags, visited, "6501,6502", "127.0.0.3", "/dict", "development", "on", "127.0.0.4", 2629, "es"); err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{
		"server.port\t6501,6502\tflag",
		"server.address\t\"127.0.0.3\"\tflag",
		"server.base_path\t\"/dict\"\tflag",
		"server.mode\t\"development\"\tflag",
		"i18n.default_language\t\"es\"\tflag",
		"dictd.address\t\"127.0.0.4\"\tflag",
		"dictd.port\t2629\tflag",
		"data.dir\t\"/flag/data\"\tflag",
		"cache.dir\t\"/flag/cache\"\tflag",
		"logging.dir\t\"/flag/log\"\tflag",
		"backup.dir\t\"/flag/backup\"\tflag",
		"terminal.color\t\"on\"\tflag",
		"environment.CONFIG_DIR\t\"/flag/config\"\tflag",
	} {
		if !strings.Contains(output.String(), expected) {
			t.Errorf("configuration report omitted flag source %q", expected)
		}
	}
}

func TestEffectiveAuditRetentionEnforcesStrictestEnabledMinimum(t *testing.T) {
	settings := config.Defaults()
	if keep, enforced := effectiveAuditRetention(settings); keep != "none" || enforced {
		t.Fatalf("default audit retention = %q, %t; want none, false", keep, enforced)
	}
	compliance := settings["compliance"].(map[string]any)
	audit := settings["logging"].(map[string]any)["audit_log"].(map[string]any)
	compliance["standards"] = []any{"gdpr"}
	if keep, enforced := effectiveAuditRetention(settings); keep != "365d" || !enforced {
		t.Fatalf("GDPR audit retention = %q, %t; want 365d, true", keep, enforced)
	}
	compliance["standards"] = []any{"gdpr", "hipaa"}
	if keep, enforced := effectiveAuditRetention(settings); keep != "2190d" || !enforced {
		t.Fatalf("HIPAA audit retention = %q, %t; want 2190d, true", keep, enforced)
	}
	audit["retention"] = "2500d"
	if keep, enforced := effectiveAuditRetention(settings); keep != "2500d" || enforced {
		t.Fatalf("long configured audit retention = %q, %t; want 2500d, false", keep, enforced)
	}
	audit["retention"] = "forever"
	if keep, enforced := effectiveAuditRetention(settings); keep != "forever" || enforced {
		t.Fatalf("forever audit retention = %q, %t; want forever, false", keep, enforced)
	}
}

func TestSchedulerMaintenanceListShowAndHistory(t *testing.T) {
	store, err := database.OpenSQLite(t.TempDir()+"/server.db", 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	settings := config.Defaults()
	manager, err := config.NewManager(t.TempDir(), settings)
	if err != nil {
		t.Fatal(err)
	}
	settings, err = manager.Load()
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	if err := runMaintenance("scheduler list", store, manager, settings, t.TempDir(), &output); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "token_cleanup") || !strings.Contains(output.String(), "database_check") || !strings.Contains(output.String(), "healthcheck_self") || !strings.Contains(output.String(), "ssl_renewal") {
		t.Fatalf("scheduler list omitted configured tasks: %q", output.String())
	}
	output.Reset()
	if err := runMaintenance("scheduler show token_cleanup", store, manager, settings, t.TempDir(), &output); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "Token and one-use record cleanup") {
		t.Fatalf("scheduler detail omitted task name: %q", output.String())
	}
	if err := store.CompleteSchedulerTask(context.Background(), database.SchedulerRun{
		TaskID: "token_cleanup", Holder: "test-node", StartedAt: 100, FinishedAt: 103,
		Status: "success", DurationMS: 3000,
	}); err == nil {
		t.Fatal("completion without an acquired task lock succeeded")
	}
	output.Reset()
	auditPath := filepath.Join(t.TempDir(), "audit.log")
	auditLogger, err := auditlog.Open(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := runMaintenance("scheduler run token_cleanup", store, manager, settings, t.TempDir(), &output, auditLogger); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "completed successfully") {
		t.Fatalf("manual scheduler run output = %q", output.String())
	}
	if _, err := store.AcquireSchedulerTask(context.Background(), "token_cleanup", "live-node", time.Now().Unix(), time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := runMaintenance("scheduler run token_cleanup", store, manager, settings, t.TempDir(), &output); err == nil || !strings.Contains(err.Error(), "already running") {
		t.Fatalf("manual scheduler run overlapped a live lock: %v", err)
	}
	if _, err := store.AcquireSchedulerTask(context.Background(), "database_check", "history-node", time.Now().Unix(), time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := store.CompleteSchedulerTask(context.Background(), database.SchedulerRun{
		TaskID: "database_check", Holder: "history-node", StartedAt: 1700000000, FinishedAt: 1700003600,
		Status: "success", DurationMS: 3600000,
	}); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TZ", "")
	previousLocal := time.Local
	time.Local = time.FixedZone("CLI", -8*60*60)
	t.Cleanup(func() { time.Local = previousLocal })
	output.Reset()
	if err := runMaintenance("scheduler history database_check", store, manager, settings, t.TempDir(), &output); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "November 14, 2023 at 14:13:20 CLI") || !strings.Contains(output.String(), "November 14, 2023 at 15:13:20 CLI") || !strings.Contains(output.String(), "success") {
		t.Fatalf("scheduler history did not use the CLI machine timezone: %q", output.String())
	}
	output.Reset()
	if err := runMaintenance("scheduler disable token_cleanup", store, manager, settings, t.TempDir(), &output); err == nil || !strings.Contains(err.Error(), "cannot be disabled") {
		t.Fatalf("disabling non-skippable token cleanup returned %v", err)
	}
	reloaded, err := manager.Load()
	if err != nil || !reloaded.Bool("scheduler.token_cleanup.enabled", true) {
		t.Fatalf("non-skippable token cleanup configuration = %t, err %v", reloaded.Bool("scheduler.token_cleanup.enabled", true), err)
	}
	if err := runMaintenance("scheduler disable healthcheck_self", store, manager, reloaded, t.TempDir(), &output); err == nil || !strings.Contains(err.Error(), "cannot be disabled") {
		t.Fatalf("disabling non-skippable self health check returned %v", err)
	}
	if err := runMaintenance("scheduler enable token_cleanup", store, manager, reloaded, t.TempDir(), &output, auditLogger); err != nil {
		t.Fatalf("enabling non-skippable token cleanup: %v", err)
	}
	if !strings.Contains(output.String(), "Task token_cleanup is already enabled.") {
		t.Fatalf("enabling a required task did not report its fixed state: %q", output.String())
	}
	entries, err := os.ReadFile(auditPath)
	if err != nil || !strings.Contains(string(entries), `"event":"scheduler.task_manual_run"`) || strings.Contains(string(entries), `"event":"scheduler.task_enabled"`) {
		t.Fatalf("scheduler audit events missing: %s, %v", entries, err)
	}
}

func TestSelfHealthCheckUsesBoundPortBasePathAndAcceptsMaintenance(t *testing.T) {
	for _, status := range []int{http.StatusOK, http.StatusServiceUnavailable} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet || r.URL.Path != "/dict/api/v1/server/healthz" {
				t.Errorf("health request = %s %s, want GET /dict/api/v1/server/healthz", r.Method, r.URL.Path)
			}
			w.WriteHeader(status)
		}))
		settings := config.Defaults()
		settings["server"].(map[string]any)["base_path"] = "/dict/"
		if err := selfHealthCheck(context.Background(), server.Listener.Addr(), settings, false); err != nil {
			server.Close()
			t.Errorf("self health status %d failed: %v", status, err)
		}
		server.Close()
	}
}

func TestCompleteServerUpdateAttemptWritesReadyOnlyAfterHealthPasses(t *testing.T) {
	dataDirectory := t.TempDir()
	updateDirectory := filepath.Join(dataDirectory, "update")
	if err := os.Mkdir(updateDirectory, 0700); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/server/healthz" {
			t.Errorf("health path = %q, want /api/v1/server/healthz", r.URL.Path)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	deadline := time.Now().Add(time.Second)
	if err := completeServerUpdateAttempt(context.Background(), server.Listener.Addr(), config.Defaults(), false, dataDirectory, "1.2.4", deadline); err != nil {
		t.Fatalf("complete update attempt: %v", err)
	}
	markerPath := filepath.Join(updateDirectory, "1.2.4.ready")
	if contents, err := os.ReadFile(markerPath); err != nil || string(contents) != "1.2.4\n" {
		t.Fatalf("ready marker = %q, %v", contents, err)
	}
}

func TestCompleteServerUpdateAttemptStopsAtDeadline(t *testing.T) {
	dataDirectory := t.TempDir()
	if err := os.Mkdir(filepath.Join(dataDirectory, "update"), 0700); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	deadline := time.Now().Add(30 * time.Millisecond)
	if err := completeServerUpdateAttempt(context.Background(), listener.Addr(), config.Defaults(), false, dataDirectory, "1.2.4", deadline); err == nil {
		t.Fatal("accepted an update attempt without a serving health endpoint")
	}
	if _, err := os.Lstat(filepath.Join(dataDirectory, "update", "1.2.4.ready")); !os.IsNotExist(err) {
		t.Fatalf("wrote ready marker without passing health check: %v", err)
	}
}

func TestNonSkippableSchedulerTasksStayEnabledWhenConfigRequestsDisable(t *testing.T) {
	store, err := database.OpenSQLite(t.TempDir()+"/server.db", 1)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	settings := config.Defaults()
	schedulerSettings := settings["scheduler"].(map[string]any)
	for _, taskID := range []string{"token_cleanup", "ip_block_cleanup", "healthcheck_self", "health_probe", "ssl_renewal", "cookie_key_rotation", "log_rotation"} {
		taskSettings, ok := schedulerSettings[taskID].(map[string]any)
		if !ok {
			taskSettings = make(map[string]any)
			schedulerSettings[taskID] = taskSettings
		}
		taskSettings["enabled"] = false
	}
	definitions := schedulerTaskDefinitions(store, settings, nil, t.TempDir())
	for _, taskID := range []string{"token_cleanup", "ip_block_cleanup", "healthcheck_self", "health_probe", "ssl_renewal", "cookie_key_rotation", "log_rotation"} {
		found := false
		for _, definition := range definitions {
			if definition.ID == taskID {
				found = true
				if !definition.Enabled || definition.Skippable {
					t.Errorf("non-skippable task %s = enabled:%t skippable:%t", taskID, definition.Enabled, definition.Skippable)
				}
			}
		}
		if !found {
			t.Errorf("scheduler definitions omitted %s", taskID)
		}
	}
}

func TestIPBlockCleanupTaskLiftsOnlyExpiredTemporaryBlocks(t *testing.T) {
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()

	now := time.Now().UTC().Truncate(time.Second)
	expired := now.Add(-time.Hour)
	active := now.Add(-30 * time.Minute)
	for _, block := range []database.IPBlock{
		{IP: "192.0.2.20", Type: database.BlockTypeTemporary, Reason: "expired flood", BlockedAt: expired, ExpiresAt: appTimePointer(expired.Add(time.Hour)), OffenseCount: 1},
		{IP: "192.0.2.21", Type: database.BlockTypeTemporary, Reason: "active flood", BlockedAt: active, ExpiresAt: appTimePointer(active.Add(time.Hour)), OffenseCount: 2},
	} {
		if err := store.UpsertTemporaryIPBlock(context.Background(), block); err != nil {
			t.Fatal(err)
		}
	}
	settings := config.Defaults()
	var task *scheduler.TaskDefinition
	for _, definition := range schedulerTaskDefinitions(store, settings, nil, t.TempDir()) {
		if definition.ID == "ip_block_cleanup" {
			task = &definition
			break
		}
	}
	if task == nil || !task.Enabled || task.Skippable || task.Expression != "@every 1m" {
		t.Fatalf("IP block cleanup task = %#v", task)
	}
	if err := task.Handler(context.Background()); err != nil {
		t.Fatal(err)
	}
	var ips []string
	if err := store.Read(context.Background(), func(ctx context.Context, db *sql.DB) error {
		rows, err := db.QueryContext(ctx, `SELECT ip FROM ip_blocks ORDER BY ip`)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var ip string
			if err := rows.Scan(&ip); err != nil {
				return err
			}
			ips = append(ips, ip)
		}
		return rows.Err()
	}); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(ips, []string{"192.0.2.21"}) {
		t.Fatalf("temporary IP blocks after scheduled cleanup = %v, want only the active block", ips)
	}
}

func appTimePointer(value time.Time) *time.Time {
	return &value
}

func TestLogRotationSchedulerTaskAppliesConfiguredRotation(t *testing.T) {
	settings := config.Defaults()
	webApp := &server.Server{}
	definitions := schedulerTaskDefinitions(nil, settings, nil, t.TempDir(), schedulerACMERuntime{webApp: webApp})
	for _, definition := range definitions {
		if definition.ID != "log_rotation" {
			continue
		}
		if !definition.Enabled || definition.Skippable || definition.Handler == nil {
			t.Fatalf("log_rotation task has invalid policy: %+v", definition)
		}
		if err := definition.Handler(context.Background()); err != nil {
			t.Fatalf("run log_rotation task: %v", err)
		}
		return
	}
	t.Fatal("scheduler definitions omitted log_rotation")
}

func TestLogRotationTaskRotatesServerAndDICTLogs(t *testing.T) {
	logDirectory := t.TempDir()
	settings := config.Defaults()
	logSettings := settings["logging"].(map[string]any)
	logSettings["rotate"] = "weekly"
	logSettings["retention"] = "forever"
	logSettings["compress"] = true
	mainLog, err := openConfiguredServerLog(settings, logDirectory)
	if err != nil {
		t.Fatal(err)
	}
	mainLogPath := filepath.Join(logDirectory, "server.log")
	if _, err := mainLog.Write([]byte("server event\n")); err != nil {
		t.Fatal(err)
	}
	dictLogger, dictRotator := openDICTProtocolLogger(settings, logDirectory)
	dictLogger(dictd.ProtocolLogEvent{Stream: "access", Peer: "127.0.0.1:1234", Command: "SHOW", Status: 250, Outcome: "completed"})
	dictLogger(dictd.ProtocolLogEvent{Stream: "error", Peer: "127.0.0.1:1234", Command: "DEFINE", Status: 550, Outcome: "rejected", Reason: "unknown_database"})
	paths := []string{mainLogPath, filepath.Join(logDirectory, "dict-access.log"), filepath.Join(logDirectory, "dict-error.log")}
	old := time.Now().UTC().Add(-14 * 24 * time.Hour)
	for _, path := range paths {
		if err := os.Chtimes(path, old, old); err != nil {
			t.Fatal(err)
		}
	}
	webApp := &server.Server{}
	webApp.SetMainLogRotator(mainLog.RotateIfNeeded)
	webApp.SetProtocolLogRotator(dictRotator)
	definitions := schedulerTaskDefinitions(nil, settings, nil, logDirectory, schedulerACMERuntime{webApp: webApp})
	var rotateTask scheduler.TaskDefinition
	for _, definition := range definitions {
		if definition.ID == "log_rotation" {
			rotateTask = definition
			break
		}
	}
	if rotateTask.Handler == nil {
		t.Fatal("scheduler definitions omitted log_rotation")
	}
	if err := rotateTask.Handler(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, path := range paths {
		archives, err := filepath.Glob(path + ".*.gz")
		if err != nil || len(archives) != 1 {
			t.Errorf("scheduled rotation archives for %s = %v, %v", filepath.Base(path), archives, err)
		}
	}
}

func TestHealthProbeScheduledTaskRefreshesCoreChecks(t *testing.T) {
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	databaseCalls := 0
	cacheCalls := 0
	webApp := &server.Server{}
	webApp.SetDatabaseHealthProbe(func(context.Context) error {
		databaseCalls++
		return nil
	})
	webApp.SetCacheHealthProbe(true, func(context.Context) error {
		cacheCalls++
		return nil
	})
	directory := t.TempDir()
	definitions := schedulerTaskDefinitions(store, config.Defaults(), nil, directory, schedulerACMERuntime{webApp: webApp})
	for _, definition := range definitions {
		if definition.ID != "health_probe" {
			continue
		}
		if !definition.Enabled || definition.Skippable || definition.Expression != "@every 30s" || definition.Timeout != 15*time.Second {
			t.Fatalf("health_probe definition = enabled:%t skippable:%t expression:%q timeout:%s", definition.Enabled, definition.Skippable, definition.Expression, definition.Timeout)
		}
		if err := definition.Handler(context.Background()); err != nil {
			t.Fatalf("run health_probe task: %v", err)
		}
		if databaseCalls != 1 || cacheCalls != 1 {
			t.Fatalf("health probe calls = database:%d cache:%d", databaseCalls, cacheCalls)
		}
		return
	}
	t.Fatal("health_probe task is not registered")
}

func TestUpdateCheckIsRegisteredAsSkippableScheduledTask(t *testing.T) {
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	directory := t.TempDir()
	manager, err := config.NewManager(directory, config.Defaults())
	if err != nil {
		t.Fatal(err)
	}
	settings, err := manager.Load()
	if err != nil {
		t.Fatal(err)
	}
	settings, err = randomizeThirdPartyTaskSchedules(manager, settings, func(int64) (int64, error) { return 179, nil })
	if err != nil {
		t.Fatal(err)
	}
	definitions := schedulerTaskDefinitions(store, settings, nil, directory)
	for _, definition := range definitions {
		if definition.ID == "update_check" {
			if !definition.Enabled || !definition.Skippable || definition.Expression != "59 5 * * *" {
				t.Fatalf("update_check task = enabled:%t skippable:%t expression:%q", definition.Enabled, definition.Skippable, definition.Expression)
			}
			return
		}
	}
	t.Fatal("scheduler definitions omitted update_check")
}

func TestI2PHealthTaskIsRegisteredOnlyWhenI2PIsEnabled(t *testing.T) {
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()

	settings := config.Defaults()
	runtime := i2p.NewRuntime(i2p.Config{Enabled: true})
	settings["i2p"].(map[string]any)["enabled"] = true
	definitions := schedulerTaskDefinitions(store, settings, nil, t.TempDir(), schedulerACMERuntime{i2pRuntime: runtime})
	for _, definition := range definitions {
		if definition.ID != "i2p_health" {
			continue
		}
		if !definition.Enabled || definition.Skippable || definition.Expression != "@every 10m" || definition.Timeout != 5*time.Minute {
			t.Fatalf("I2P health task = enabled:%t skippable:%t schedule:%q timeout:%s", definition.Enabled, definition.Skippable, definition.Expression, definition.Timeout)
		}
		if err := definition.Handler(context.Background()); err != nil {
			t.Fatalf("I2P health task failed: %v", err)
		}
		disabledSettings := config.Defaults()
		disabledSettings["i2p"].(map[string]any)["enabled"] = false
		for _, disabled := range schedulerTaskDefinitions(store, disabledSettings, nil, t.TempDir()) {
			if disabled.ID == "i2p_health" {
				t.Fatal("I2P health task was registered while I2P is disabled")
			}
		}
		return
	}
	t.Fatal("I2P health task was not registered while I2P is enabled")
}

type fakeSchedulerTorRuntime struct {
	requests int
	context  context.Context
	err      error
}

func (r *fakeSchedulerTorRuntime) Service() *tor.Service {
	return nil
}

func (r *fakeSchedulerTorRuntime) RequestRestart(ctx context.Context) error {
	r.requests++
	r.context = ctx
	return r.err
}

func TestTorHealthTaskIsModeBoundAndRequestsAsyncRestart(t *testing.T) {
	settings := config.Defaults()
	runtime := &fakeSchedulerTorRuntime{}
	definitions := schedulerTaskDefinitions(nil, settings, nil, t.TempDir(), schedulerACMERuntime{torRuntime: runtime})
	for _, definition := range definitions {
		if definition.ID != "tor_health" {
			continue
		}
		if !definition.Enabled || definition.Skippable || definition.Expression != "@every 10m" || definition.Timeout != 5*time.Minute {
			t.Fatalf("Tor health task = enabled:%t skippable:%t schedule:%q timeout:%s", definition.Enabled, definition.Skippable, definition.Expression, definition.Timeout)
		}
		ctx, cancel := context.WithCancel(context.Background())
		if err := definition.Handler(ctx); err != nil {
			cancel()
			t.Fatalf("Tor health task failed: %v", err)
		}
		cancel()
		if runtime.requests != 1 || runtime.context != ctx {
			t.Fatalf("Tor restart request count/context = %d/%t, want 1/same context", runtime.requests, runtime.context == ctx)
		}
		disabledSettings := config.Defaults()
		disabledSettings["tor"].(map[string]any)["enabled"] = false
		for _, disabled := range schedulerTaskDefinitions(nil, disabledSettings, nil, t.TempDir(), schedulerACMERuntime{torRuntime: runtime}) {
			if disabled.ID == "tor_health" {
				t.Fatal("Tor health task was registered while Tor was disabled")
			}
		}
		for _, unavailable := range schedulerTaskDefinitions(nil, settings, nil, t.TempDir()) {
			if unavailable.ID == "tor_health" {
				t.Fatal("Tor health task was registered without an installed Tor runtime")
			}
		}
		return
	}
	t.Fatal("Tor health task was not registered while Tor was available")
}

func TestThirdPartyTaskSchedulesRandomizeOnceAndPreserveOperatorValues(t *testing.T) {
	manager, err := config.NewManager(t.TempDir(), config.Defaults())
	if err != nil {
		t.Fatal(err)
	}
	settings, err := manager.Load()
	if err != nil {
		t.Fatal(err)
	}
	draw := func(limit int64) (int64, error) {
		if limit != 180 {
			t.Fatalf("random offset limit = %d, want 180", limit)
		}
		return 179, nil
	}
	settings, err = randomizeThirdPartyTaskSchedules(manager, settings, draw)
	if err != nil {
		t.Fatalf("randomize default third-party task schedules: %v", err)
	}
	for taskID, want := range map[string]string{
		"geoip_update": "59 5 * * 0", "blocklist_update": "59 5 * * *",
		"cve_update": "59 5 * * *", "update_check": "59 5 * * *",
	} {
		if got := settings.String("scheduler."+taskID+".schedule", ""); got != want {
			t.Errorf("randomized %s schedule = %q, want %q", taskID, got, want)
		}
	}
	settings, err = randomizeThirdPartyTaskSchedules(manager, settings, func(int64) (int64, error) {
		return 0, errors.New("random source should not be called for persisted schedules")
	})
	if err != nil || settings.String("scheduler.update_check.schedule", "") != "59 5 * * *" {
		t.Fatalf("persisted randomized schedule changed: %q, %v", settings.String("scheduler.update_check.schedule", ""), err)
	}

	configuredDirectory := t.TempDir()
	if err := os.WriteFile(filepath.Join(configuredDirectory, "server.yml"), []byte("scheduler:\n  geoip_update:\n    schedule: '17 4 * * 0'\n  blocklist_update:\n    schedule: '0 4 * * *'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	configuredManager, err := config.NewManager(configuredDirectory, config.Defaults())
	if err != nil {
		t.Fatal(err)
	}
	configuredSettings, err := configuredManager.Load()
	if err != nil {
		t.Fatal(err)
	}
	configuredSettings, err = randomizeThirdPartyTaskSchedules(configuredManager, configuredSettings, draw)
	if err != nil {
		t.Fatalf("randomize configured scheduler defaults: %v", err)
	}
	if got := configuredSettings.String("scheduler.geoip_update.schedule", ""); got != "17 4 * * 0" {
		t.Fatalf("custom GeoIP schedule changed to %q", got)
	}
	if got := configuredSettings.String("scheduler.blocklist_update.schedule", ""); got != "0 4 * * *" {
		t.Fatalf("operator-specified blocklist schedule = %q, want unchanged value", got)
	}
}

func TestUpdateBranchMaintenanceNormalizesAliasesAndPersistsSetting(t *testing.T) {
	configDirectory := t.TempDir()
	manager, err := config.NewManager(configDirectory, config.Defaults())
	if err != nil {
		t.Fatal(err)
	}
	settings, err := manager.Load()
	if err != nil {
		t.Fatal(err)
	}
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	var output bytes.Buffer
	if err := runMaintenance("update branch development", store, manager, settings, t.TempDir(), &output); err != nil {
		t.Fatalf("set update branch: %v", err)
	}
	reloaded, err := manager.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got := reloaded.String("update.branch", ""); got != "devel" {
		t.Fatalf("persisted update branch = %q, want canonical devel", got)
	}
	if !strings.Contains(output.String(), "Update channel: devel") {
		t.Fatalf("update branch output = %q", output.String())
	}
}

func TestConfiguredUpdateBranchAliasIsCanonicalizedOnStartup(t *testing.T) {
	directory := t.TempDir()
	if err := os.WriteFile(filepath.Join(directory, "server.yml"), []byte("update:\n  branch: development\n"), 0600); err != nil {
		t.Fatal(err)
	}
	manager, err := config.NewManager(directory, config.Defaults())
	if err != nil {
		t.Fatal(err)
	}
	settings, err := manager.Load()
	if err != nil {
		t.Fatal(err)
	}
	if err := normalizeServerUpdateBranchSetting(manager, settings); err != nil {
		t.Fatalf("normalize configured update branch: %v", err)
	}
	reloaded, err := manager.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got := reloaded.String("update.branch", ""); got != "devel" {
		t.Fatalf("effective update branch = %q, want canonical devel", got)
	}
}

func TestScheduledUpdateAvailableEmailFiresOncePerVersion(t *testing.T) {
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	settings := config.Defaults()
	settings["notify"].(map[string]any)["email"].(map[string]any)["events"] = []any{"update_available"}
	mail := &securityStatusMailCapture{}
	runtime := schedulerACMERuntime{
		configDirectory: t.TempDir(), emailSender: mail, emailRecipient: "admin@example.test",
		emailLanguage: "en", emailAppName: "dict", emailAppURL: "https://dict.example.test",
	}
	now := time.Date(2026, time.December, 25, 12, 0, 0, 0, time.UTC)
	releases := []serverRelease{{TagName: "1.2.4", Published: now.Add(-48 * time.Hour)}}
	buildEpoch := fmt.Sprint(now.Add(-7 * 24 * time.Hour).Unix())
	if err := runScheduledUpdateCheckWithReleases(context.Background(), store, settings, runtime, now, releases, "1.2.3", buildEpoch); err != nil {
		t.Fatalf("first scheduled update check: %v", err)
	}
	if err := runScheduledUpdateCheckWithReleases(context.Background(), store, settings, runtime, now.Add(24*time.Hour), releases, "1.2.3", buildEpoch); err != nil {
		t.Fatalf("repeat scheduled update check: %v", err)
	}
	if len(mail.messages) != 1 {
		t.Fatalf("update-available email count = %d, want once per version", len(mail.messages))
	}
	message := mail.messages[0]
	if message.To != runtime.emailRecipient || !strings.Contains(message.Subject, "Update Available") || !strings.Contains(message.Text, "1.2.3") || !strings.Contains(message.Text, "1.2.4") || !strings.Contains(message.Text, "stable") || !strings.Contains(message.Text, "--update yes") {
		t.Fatalf("update-available email = %#v", message)
	}
}

func TestSchedulerEmailStateRepeatsAfterDayAndResetsOnSuccess(t *testing.T) {
	state := newSchedulerEmailState()
	first := time.Date(2026, time.December, 24, 3, 0, 0, 0, time.UTC)
	if !state.allowFailure("ssl_renewal", first) {
		t.Fatal("first failure notification was suppressed")
	}
	if state.allowFailure("ssl_renewal", first.Add(23*time.Hour)) {
		t.Fatal("failure notification was repeated before 24 hours")
	}
	if !state.allowFailure("ssl_renewal", first.Add(24*time.Hour)) {
		t.Fatal("failure notification was suppressed after 24 hours")
	}
	state.resetFailure("ssl_renewal")
	if !state.allowFailure("ssl_renewal", first.Add(24*time.Hour)) {
		t.Fatal("successful task did not reset failure notification suppression")
	}
	if !state.markExpiry("dict.example.test", 7) || state.markExpiry("dict.example.test", 7) {
		t.Fatal("certificate expiry threshold did not deduplicate per domain")
	}
	state.resetExpiry("dict.example.test")
	if !state.markExpiry("dict.example.test", 7) {
		t.Fatal("renewed certificate retained old expiry alert state")
	}
}

func TestDatasetSchedulerFailureEmailsStartOnThirdConsecutiveRun(t *testing.T) {
	state := newSchedulerEmailState()
	for _, taskID := range []string{"geoip_update", "blocklist_update", "cve_update"} {
		for run := 1; run <= 3; run++ {
			count := state.recordFailure(taskID)
			if got, want := schedulerFailureEmailReady(taskID, count), run == 3; got != want {
				t.Errorf("%s failure run %d email-ready = %t, want %t", taskID, run, got, want)
			}
		}
		state.resetFailure(taskID)
		if count := state.recordFailure(taskID); count != 1 {
			t.Errorf("%s failure count after success reset = %d, want 1", taskID, count)
		}
	}
	if !schedulerFailureEmailReady("update_check", 1) {
		t.Fatal("update_check email was delayed by the dataset-failure threshold")
	}
}

func TestDiskCheckSchedulerTaskChecksConfiguredDataVolume(t *testing.T) {
	store, err := database.OpenSQLite(t.TempDir()+"/server.db", 1)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	directory := t.TempDir()
	settings := config.Defaults()

	var diskTask *scheduler.TaskDefinition
	for _, definition := range schedulerTaskDefinitions(store, settings, nil, directory) {
		if definition.ID == "disk_check" {
			diskTask = &definition
			break
		}
	}
	if diskTask == nil || !diskTask.Enabled || diskTask.Handler == nil {
		t.Fatal("enabled disk_check task with a handler is required")
	}
	if err := diskTask.Handler(context.Background()); err != nil {
		t.Fatalf("disk_check rejected a writable data volume: %v", err)
	}

	for _, definition := range schedulerTaskDefinitions(store, settings, nil, directory+"/missing") {
		if definition.ID == "disk_check" {
			if err := definition.Handler(context.Background()); err == nil {
				t.Fatal("disk_check accepted a missing data volume")
			}
			return
		}
	}
	t.Fatal("scheduler definitions omitted disk_check")
}

func TestRefreshPublicIPUpdatesValidatedServerState(t *testing.T) {
	webApp := &server.Server{}
	called := false
	if err := refreshPublicIP(context.Background(), webApp, func() string {
		called = true
		return "2001:4860:4860::8888"
	}); err != nil {
		t.Fatal(err)
	}
	if !called || webApp.GlobalIP() != "2001:4860:4860::8888" {
		t.Fatalf("refreshed global IP = %q, detector called = %t", webApp.GlobalIP(), called)
	}
	for _, value := range []string{"", "192.168.1.2", "127.0.0.1", "fe80::1", "invalid"} {
		if err := refreshPublicIP(context.Background(), webApp, func() string { return value }); err == nil {
			t.Errorf("accepted non-public IP %q", value)
		}
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	called = false
	if err := refreshPublicIP(canceled, webApp, func() string { called = true; return "8.8.8.8" }); err == nil || called {
		t.Fatalf("canceled refresh error = %v, detector called = %t", err, called)
	}
}

func TestSelfHealthCheckRejectsOtherStatusesAndRedirects(t *testing.T) {
	for _, status := range []int{http.StatusFound, http.StatusInternalServerError} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(status)
		}))
		err := selfHealthCheck(context.Background(), server.Listener.Addr(), config.Defaults(), false)
		server.Close()
		if err == nil {
			t.Errorf("self health status %d succeeded", status)
		}
	}
}

func TestSelfHealthCheckUsesLoopbackForWildcardListener(t *testing.T) {
	listener, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.RemoteAddr == "" || !strings.HasPrefix(r.RemoteAddr, "127.0.0.1:") {
			t.Errorf("self health remote address = %q, want IPv4 loopback", r.RemoteAddr)
		}
		w.WriteHeader(http.StatusOK)
	})}
	go func() { _ = server.Serve(listener) }()
	defer func() { _ = server.Close() }()
	if err := selfHealthCheck(context.Background(), listener.Addr(), config.Defaults(), false); err != nil {
		t.Fatalf("wildcard listener self health check failed: %v", err)
	}
}

func TestSelfHealthCheckUsesTLSWithoutCertificateVerification(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/server/healthz" {
			t.Errorf("TLS health path = %q", r.URL.Path)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	if err := selfHealthCheck(context.Background(), server.Listener.Addr(), config.Defaults(), true); err != nil {
		t.Fatalf("TLS self health check failed: %v", err)
	}
}

type shutdownTestListener struct {
	net.Listener
	accepted chan struct{}
	onClose  func()
	once     sync.Once
}

func (listener *shutdownTestListener) Accept() (net.Conn, error) {
	listener.once.Do(func() { close(listener.accepted) })
	return listener.Listener.Accept()
}

func (listener *shutdownTestListener) Close() error {
	listener.onClose()
	return listener.Listener.Close()
}

func TestGracefulShutdownStopsListenersDrainsAndWaits(t *testing.T) {
	events := make([]string, 0, 4)
	httpBase, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	httpListener := &shutdownTestListener{Listener: httpBase, accepted: make(chan struct{}), onClose: func() { events = append(events, "http-listener") }}
	dictBase, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_ = httpBase.Close()
		t.Fatal(err)
	}
	dictListener := &shutdownTestListener{Listener: dictBase, accepted: make(chan struct{}), onClose: func() { events = append(events, "dict-listener") }}
	entered, release := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	defer releaseOnce.Do(func() { close(release) })
	webServer := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(entered)
		<-release
		w.WriteHeader(http.StatusNoContent)
	})}
	serveDone := make(chan error, 1)
	go func() { serveDone <- webServer.Serve(httpListener) }()
	<-httpListener.accepted
	responseDone := make(chan error, 1)
	go func() {
		response, requestErr := http.Get("http://" + httpBase.Addr().String())
		if requestErr == nil {
			_ = response.Body.Close()
		}
		responseDone <- requestErr
	}()
	<-entered
	shutdownDone := make(chan struct{})
	go func() {
		gracefulShutdown(webServer, dictListener, func() { events = append(events, "shutdown-flag") }, func(context.Context) error {
			events = append(events, "dict-drained")
			return nil
		})
		close(shutdownDone)
	}()
	select {
	case <-shutdownDone:
		t.Fatal("graceful shutdown returned before the active request drained")
	case <-time.After(20 * time.Millisecond):
	}
	releaseOnce.Do(func() { close(release) })
	select {
	case <-shutdownDone:
	case <-time.After(2 * time.Second):
		t.Fatal("graceful shutdown did not finish after the request drained")
	}
	if err := <-responseDone; err != nil {
		t.Fatalf("active HTTP request failed during graceful shutdown: %v", err)
	}
	if err := <-serveDone; err != http.ErrServerClosed {
		t.Fatalf("HTTP Serve returned %v", err)
	}
	want := []string{"dict-listener", "shutdown-flag", "http-listener", "dict-drained"}
	if !reflect.DeepEqual(events, want) {
		t.Fatalf("shutdown sequence = %v, want %v", events, want)
	}
}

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

func TestRestartRequiredSettingsTracksOnlyRestartSettings(t *testing.T) {
	initial := config.Values{
		"server":  map[string]any{"address": "127.0.0.1", "port": 2628, "mode": "production"},
		"ssl":     map[string]any{"enabled": false, "letsencrypt": map[string]any{"enabled": false}},
		"db":      map[string]any{"driver": "sqlite"},
		"logging": map[string]any{"level": "info", "dir": "/var/log/dict", "audit_log": map[string]any{"file": "audit.log"}},
	}
	current := config.Values{
		"server":  map[string]any{"address": "0.0.0.0", "port": 2629, "mode": "production"},
		"ssl":     map[string]any{"enabled": true, "letsencrypt": map[string]any{"enabled": true}},
		"db":      map[string]any{"driver": "postgres"},
		"logging": map[string]any{"level": "debug", "dir": "/var/log/dict-new", "audit_log": map[string]any{"file": "audit-new.log"}},
	}
	want := []string{"db.driver", "logging.audit_log.file", "logging.dir", "server.address", "server.port", "ssl.enabled"}
	if got := restartRequiredSettings(initial, current); !reflect.DeepEqual(got, want) {
		t.Fatalf("restartRequiredSettings = %v, want %v", got, want)
	}
	if got := restartRequiredSettings(initial, initial); len(got) != 0 {
		t.Fatalf("restartRequiredSettings after revert = %v, want none", got)
	}
}

func TestRestartRequiredSettingMatchesAISpecification(t *testing.T) {
	tests := []struct {
		setting string
		want    bool
	}{
		{setting: "server.address", want: true},
		{setting: "server.port", want: true},
		{setting: "ssl.enabled", want: true},
		{setting: "ssl.cert", want: true},
		{setting: "ssl.key", want: true},
		{setting: "ssl.min_version", want: true},
		{setting: "ssl.letsencrypt.enabled", want: false},
		{setting: "ssl.letsencrypt.dns.provider", want: false},
		{setting: "server.mode", want: true},
		{setting: "server.daemonize", want: true},
		{setting: "server.pid_file", want: true},
		{setting: "config.dir", want: false},
		{setting: "data.dir", want: true},
		{setting: "cache.dir", want: true},
		{setting: "logging.dir", want: true},
		{setting: "backup.dir", want: true},
		{setting: "db.driver", want: true},
		{setting: "db.pool.max_open", want: true},
		{setting: "logging.audit_log.group", want: true},
		{setting: "logging.audit_log.file", want: true},
		{setting: "branding.title", want: false},
		{setting: "rate_limit.read.requests", want: false},
		{setting: "tor.enabled", want: false},
	}
	for _, test := range tests {
		t.Run(test.setting, func(t *testing.T) {
			if got := restartRequiredSetting(test.setting); got != test.want {
				t.Fatalf("restartRequiredSetting(%q) = %t, want %t", test.setting, got, test.want)
			}
		})
	}
}

func TestLetsEncryptDomainsIncludesResolvedHostAndConfiguredNames(t *testing.T) {
	settings := config.Values{
		"ssl": map[string]any{
			"letsencrypt": map[string]any{"domains": []any{"alt.example.com", "main.example.com"}},
		},
	}
	got := letsEncryptDomains(settings, "main.example.com")
	want := []string{"main.example.com", "alt.example.com", "main.example.com"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Let's Encrypt domains = %#v, want %#v", got, want)
	}
}

func TestImportDNSKeyFilePersistsEncryptedCredentials(t *testing.T) {
	directory := t.TempDir()
	keyPath := filepath.Join(directory, "ssl", "dns.conf")
	if err := os.MkdirAll(filepath.Dir(keyPath), 0700); err != nil {
		t.Fatal(err)
	}
	keyContents := "dns_rfc2136_server = dns.example\ndns_rfc2136_port = 5353\ndns_rfc2136_name = acme.\ndns_rfc2136_secret = c2VjcmV0\ndns_rfc2136_algorithm = HMAC-SHA256\n"
	if err := os.WriteFile(keyPath, []byte(keyContents), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "server.yml"), []byte("ssl:\n  letsencrypt:\n    dns:\n      credentials:\n        DNSUPDATE_TSIG_FILE: dns.conf\n        DNSUPDATE_NAMESERVER: explicit.example:53\n"), 0600); err != nil {
		t.Fatal(err)
	}
	manager, err := config.NewManager(directory, config.Defaults())
	if err != nil {
		t.Fatal(err)
	}
	settings, err := manager.Load()
	if err != nil {
		t.Fatal(err)
	}
	settings, changedKeys := importDNSKeyFile(manager, settings, directory)
	if len(changedKeys) != 3 {
		t.Fatalf("changed DNS setting keys = %#v", changedKeys)
	}
	if got := settings.String("ssl.letsencrypt.dns.credentials.DNSUPDATE_TSIG_KEY", ""); got != "acme." {
		t.Fatalf("imported key = %q", got)
	}
	if got := settings.String("ssl.letsencrypt.dns.credentials.DNSUPDATE_NAMESERVER", ""); got != "explicit.example:53" {
		t.Fatalf("explicit nameserver was replaced: %q", got)
	}
	secretFile, err := os.ReadFile(filepath.Join(directory, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(secretFile), "c2VjcmV0") || !strings.Contains(string(secretFile), "enc:v1:") {
		t.Fatal("imported DNS secret was not encrypted at rest")
	}
	firstSecrets := append([]byte(nil), secretFile...)
	_, changedKeys = importDNSKeyFile(manager, settings, directory)
	if len(changedKeys) != 0 {
		t.Fatalf("unchanged DNS key-file import reported changed keys: %#v", changedKeys)
	}
	secretFile, err = os.ReadFile(filepath.Join(directory, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(secretFile, firstSecrets) {
		t.Fatal("unchanged DNS key-file import rewrote encrypted credentials")
	}
	contents, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(contents) != keyContents {
		t.Fatal("key file was modified")
	}
}

func TestDNSValidationStateClearsAcrossRestartConfigurationChanges(t *testing.T) {
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	settings := config.Defaults()
	credentials := settings["ssl"].(map[string]any)["letsencrypt"].(map[string]any)["dns"].(map[string]any)["credentials"].(map[string]any)
	credentials["DNSUPDATE_TSIG_SECRET"] = "initial-secret"
	if err := syncDNSValidationState(context.Background(), store, settings); err != nil {
		t.Fatal(err)
	}
	if err := store.SetSecret(context.Background(), "dns_validated_at", "2026-12-24T03:00:00Z"); err != nil {
		t.Fatal(err)
	}
	credentials["DNSUPDATE_TSIG_SECRET"] = "changed-secret"
	if err := syncDNSValidationState(context.Background(), store, settings); err != nil {
		t.Fatal(err)
	}
	if _, exists, err := store.GetSecret(context.Background(), "dns_validated_at"); err != nil || exists {
		t.Fatalf("DNS validation state after credential change = exists %t, error %v", exists, err)
	}
	fingerprint, exists, err := store.GetSecret(context.Background(), "dns_provider_fingerprint")
	if err != nil || !exists || strings.Contains(fingerprint, "changed-secret") {
		t.Fatalf("DNS settings fingerprint = %q, exists %t, error %v", fingerprint, exists, err)
	}
}

func TestSwappableHTTPHandlerServesChallengeThenApplication(t *testing.T) {
	challenges := acme.NewChallenges()
	if err := challenges.HTTP01().Present(context.Background(), "dict.example.test", "token", "token.account.thumbprint"); err != nil {
		t.Fatal(err)
	}
	handler := &swappableHTTPHandler{handler: challenges.HTTPHandler(nil)}
	challengeRequest := httptest.NewRequest(http.MethodGet, "http://dict.example.test/.well-known/acme-challenge/token", nil)
	challengeResponse := httptest.NewRecorder()
	handler.ServeHTTP(challengeResponse, challengeRequest)
	if challengeResponse.Code != http.StatusOK || challengeResponse.Body.String() != "token.account.thumbprint" {
		t.Fatalf("challenge response = %d %q", challengeResponse.Code, challengeResponse.Body.String())
	}
	handler.Set(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	applicationResponse := httptest.NewRecorder()
	handler.ServeHTTP(applicationResponse, httptest.NewRequest(http.MethodGet, "http://dict.example.test/server/healthz", nil))
	if applicationResponse.Code != http.StatusNoContent {
		t.Fatalf("application response = %d", applicationResponse.Code)
	}
}

func TestTLSCertificateSwitchServesACMEProtocolAndIssuedFallback(t *testing.T) {
	challenges := acme.NewChallenges()
	if err := challenges.TLSALPN01().Present(context.Background(), "dict.example.test", "token", "token.account.thumbprint"); err != nil {
		t.Fatal(err)
	}
	switcher := &tlsCertificateSwitch{challenges: challenges}
	configuration := switcher.Config(tls.VersionTLS12)
	challengeCertificate, err := configuration.GetCertificate(&tls.ClientHelloInfo{ServerName: "dict.example.test", SupportedProtos: []string{"acme-tls/1"}})
	if err != nil || challengeCertificate == nil || len(challengeCertificate.Certificate) == 0 {
		t.Fatalf("TLS-ALPN challenge certificate = %v, %v", challengeCertificate, err)
	}
	protocolFound := false
	for _, protocol := range configuration.NextProtos {
		if protocol == "acme-tls/1" {
			protocolFound = true
		}
	}
	if !protocolFound {
		t.Fatalf("TLS protocols omitted acme-tls/1: %#v", configuration.NextProtos)
	}
	fallback := tls.Certificate{Certificate: [][]byte{{1, 2, 3}}}
	switcher.Set(fallback)
	selected, err := configuration.GetCertificate(&tls.ClientHelloInfo{ServerName: "dict.example.test", SupportedProtos: []string{"h2"}})
	if err != nil || selected == nil {
		t.Fatalf("issued fallback certificate = %v, %v", selected, err)
	}
	next := tls.Certificate{Certificate: [][]byte{{4, 5, 6}}}
	if !switcher.ReplaceIfCurrent(fallback, next) {
		t.Fatal("active app-managed certificate was not replaced")
	}
	selected, err = configuration.GetCertificate(&tls.ClientHelloInfo{ServerName: "dict.example.test", SupportedProtos: []string{"h2"}})
	if err != nil || selected == nil || selected.Certificate[0][0] != 4 {
		t.Fatalf("renewed fallback certificate = %v, %v", selected, err)
	}
}

func TestCertificateExpiryMonitorUsesActiveExternalCertificate(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		DNSNames:     []string{"external.example.test"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(7 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, publicKey, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	switcher := &tlsCertificateSwitch{}
	switcher.Set(tls.Certificate{Certificate: [][]byte{der}})
	state := newSchedulerEmailState()
	runtime := schedulerACMERuntime{tlsSwitcher: switcher, emailState: state}
	if err := notifyCertificateExpiry(config.Values{}, runtime); err != nil {
		t.Fatal(err)
	}
	if err := notifyCertificateExpiry(config.Values{}, runtime); err != nil {
		t.Fatal(err)
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	if len(state.expirySent) != 1 || !state.expirySent["external.example.test:42"][7] {
		t.Fatalf("external certificate expiry was not tracked once: %#v", state.expirySent)
	}
}

func TestSanitizeAuditErrorRemovesCredentialsAndEmailAddresses(t *testing.T) {
	token := "own_0123456789abcdefghijklmnopqrstuv"
	raw := "password=hunter2 authorization=Bearer " + token + " Authorization: Bearer confidentialcredential notify admin@example.test at https://user:pass@service.example.test" // trufflehog:ignore
	sanitized := sanitizeAuditError(raw)
	for _, secret := range []string{"hunter2", token, "confidentialcredential", "admin@example.test", "user:pass"} {
		if strings.Contains(sanitized, secret) {
			t.Fatalf("sanitized audit error still contains %q: %q", secret, sanitized)
		}
	}
}

func TestRecordAuditEventWritesConfigChangeAndMirror(t *testing.T) {
	directory := t.TempDir()
	store, err := database.OpenSQLite(filepath.Join(directory, "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	logger, err := auditlog.Open(filepath.Join(directory, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	recordAuditEvent(store, logger, auditlog.Event{
		Name: "config.updated", Category: "config", Severity: "info",
		Actor: auditlog.Actor{Type: "system"}, Source: "config_file", Result: "success",
		Target:  map[string]any{"type": "config", "id": "server"},
		Details: map[string]any{"changed_keys": []string{"ssl.letsencrypt.dns.credentials.DNSUPDATE_TSIG_KEY"}},
	})
	if err := logger.Verify(); err != nil {
		t.Fatalf("audit log verification failed: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(directory, "audit.log"))
	if err != nil || !strings.Contains(string(data), "config.updated") || strings.Contains(string(data), "secret-value") {
		t.Fatalf("config audit log entry missing or exposed data: %s, %v", data, err)
	}
	var details string
	if err := store.Read(context.Background(), func(ctx context.Context, db *sql.DB) error {
		return db.QueryRowContext(ctx, `SELECT details FROM audit_log WHERE action = 'config.updated' ORDER BY id DESC LIMIT 1`).Scan(&details)
	}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(details, `"audit_id":"`) || !strings.Contains(details, "DNSUPDATE_TSIG_KEY") {
		t.Fatalf("config audit mirror = %s", details)
	}
}

func TestRecordGeneratedSecretEventsAuditsKeyNamesOnly(t *testing.T) {
	directory := t.TempDir()
	store, err := database.OpenSQLite(filepath.Join(directory, "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	auditPath := filepath.Join(directory, "audit.log")
	logger, err := auditlog.Open(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	recordGeneratedSecretEvents(store, logger, []string{"server.operator_token", "security.encryption_key", "contact.admin.webhooks_generic_secret"})
	if err := logger.Verify(); err != nil {
		t.Fatalf("audit log verification failed: %v", err)
	}
	data, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(data), "config.secret_generated") != 3 || !strings.Contains(string(data), `"key":"server.operator_token"`) || !strings.Contains(string(data), `"key":"security.encryption_key"`) || !strings.Contains(string(data), `"key":"contact.admin.webhooks_generic_secret"`) {
		t.Fatalf("generated secret audit events are incomplete: %s", data)
	}
	var count int
	if err := store.Read(context.Background(), func(ctx context.Context, db *sql.DB) error {
		return db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_log WHERE action = 'config.secret_generated'`).Scan(&count)
	}); err != nil {
		t.Fatal(err)
	}
	if count != 3 {
		t.Fatalf("audit mirror contains %d generated secret events, want 3", count)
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

func TestStartupOverlayURLAcceptsOnlyExpectedHostnames(t *testing.T) {
	for _, test := range []struct {
		address string
		suffix  string
		want    string
	}{
		{address: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaabbbbbbbbbbbbbbbbbbbbbbbb.onion", suffix: ".onion", want: "http://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaabbbbbbbbbbbbbbbbbbbbbbbb.onion"},
		{address: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaabbbbbbbbbbbbbbbbbbbb.b32.i2p", suffix: ".b32.i2p", want: "http://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaabbbbbbbbbbbbbbbbbbbb.b32.i2p"},
		{address: "not-an-onion.example", suffix: ".onion"},
		{address: "evil.onion/path", suffix: ".onion"},
		{address: "short.onion", suffix: ".onion"},
	} {
		if got := startupOverlayURL(test.address, test.suffix); got != test.want {
			t.Errorf("startupOverlayURL(%q, %q) = %q, want %q", test.address, test.suffix, got, test.want)
		}
	}
}

func TestBaseURLFlagOverrideUpdatesEffectiveConfiguration(t *testing.T) {
	values := config.Defaults()
	applyBaseURLOverride(values, "/myproject")
	if got := config.Values(values).String("server.base_path", ""); got != "/myproject" {
		t.Fatalf("effective server.base_path = %q", got)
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
	if got, invalid := displayHostnameForMode(true, "dict"); got != "dict.example.test" || invalid {
		t.Fatalf("displayHostname() = %q", got)
	}
}

func TestNormalizeDomainEntriesMatchesDomainContract(t *testing.T) {
	domains, changes, invalid := normalizeDomainEntries(" HTTPS://MyApp.COM:8443/path?q=x#fragment,api.myapp.com.,https://MYAPP.com/ ")
	if strings.Join(domains, ",") != "myapp.com,api.myapp.com" {
		t.Fatalf("normalized domains = %#v", domains)
	}
	if len(changes) != 3 || len(invalid) != 0 {
		t.Fatalf("normalization changes = %#v, invalid = %#v", changes, invalid)
	}
	for _, test := range []struct {
		value string
		want  string
		valid bool
	}{
		{"https://MyApp.com:8443/path?q=x#fragment", "myapp.com", true},
		{"www.myapp.com.", "www.myapp.com", true},
		{"ftp://myapp.com", "", false},
		{"https://user@myapp.com", "", false},
		{"myapp.com:invalid", "", false},
	} {
		got, valid := NormalizeDomainEntry(test.value)
		if got != test.want || valid != test.valid {
			t.Errorf("NormalizeDomainEntry(%q) = %q, %t; want %q, %t", test.value, got, valid, test.want, test.valid)
		}
	}
}

func TestFQDNValidationFollowsProductionAndDevelopmentRules(t *testing.T) {
	tests := []struct {
		host    string
		devMode bool
		want    bool
	}{
		{"my.server.domain.co.uk", false, true},
		{"app.company.com.au", false, true},
		{"localhost", false, false},
		{"localhost", true, true},
		{"dev.local", false, false},
		{"app.test", true, true},
		{"app.dict", true, true},
		{"myhost", true, false},
		{"192.168.1.1", true, false},
		{"999.999.999.999", true, false},
		{"evil.onion", true, false},
	}
	for _, test := range tests {
		t.Run(test.host+"/dev="+strconv.FormatBool(test.devMode), func(t *testing.T) {
			if got := isValidFQDN(test.host, test.devMode, "dict"); got != test.want {
				t.Fatalf("isValidFQDN(%q, %t) = %t, want %t", test.host, test.devMode, got, test.want)
			}
		})
	}
}

func TestDomainEntriesAreFilteredByRuntimeMode(t *testing.T) {
	input := "dict.example.test,api.example.com,localhost,192.168.1.2,app.dict"
	production, _, productionInvalid := normalizeDomainEntriesForMode(input, false, "dict")
	if strings.Join(production, ",") != "api.example.com" || len(productionInvalid) != 4 {
		t.Fatalf("production domains = %#v, invalid = %#v", production, productionInvalid)
	}
	development, _, developmentInvalid := normalizeDomainEntriesForMode(input, true, "dict")
	if strings.Join(development, ",") != "dict.example.test,api.example.com,localhost,app.dict" || len(developmentInvalid) != 1 {
		t.Fatalf("development domains = %#v, invalid = %#v", development, developmentInvalid)
	}
}

func TestProjectNameFromExecutableHandlesWindowsSuffix(t *testing.T) {
	for _, test := range []struct {
		path string
		want string
	}{
		{"/usr/local/bin/dict", "dict"},
		{`C:\\Program Files\\dict.exe`, "dict"},
	} {
		if got := projectNameFromExecutable(test.path); got != test.want {
			t.Errorf("projectNameFromExecutable(%q) = %q, want %q", test.path, got, test.want)
		}
	}
}

func TestDictPortEnvironmentOverridesDefaultAndIgnoresUnlistedVariables(t *testing.T) {
	t.Setenv("DICT_ADDRESS", "127.0.0.1")
	t.Setenv("DICT_PORT", "1234")
	t.Setenv("DICTD_PORT", "5678")
	settings := config.Values{"dictd": map[string]any{"address": "[::]", "port": 2628}}
	address, port := dictListenerDefaults(settings, "", 0, false, false)
	if address != "[::]" || port != 1234 {
		t.Fatalf("DICT listener values = %q:%d, want [::]:1234", address, port)
	}
	_, port = dictListenerDefaults(settings, "127.0.0.1", 2528, true, true)
	if port != 2528 {
		t.Fatalf("DICT listener port with explicit --dict-port input = %d, want 2528", port)
	}
	t.Setenv("DICT_PORT", "invalid")
	_, port = dictListenerDefaults(settings, "", 0, false, false)
	if port != 2628 {
		t.Fatalf("invalid DICT_PORT fallback = %d, want configured port 2628", port)
	}
}

func TestConfiguredDirectoryPathsFollowFlagAndEnvironmentPrecedence(t *testing.T) {
	values := config.Values{
		"data":    map[string]any{"dir": "/config/data"},
		"cache":   map[string]any{"dir": "/config/cache"},
		"logging": map[string]any{"dir": "/config/log"},
		"backup":  map[string]any{"dir": "/config/backup"},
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

func TestDatabaseLocalityNeverExposesAHostAndRecognizesLocalStores(t *testing.T) {
	for _, test := range []struct {
		driver, endpoint, host, want string
	}{
		{"sqlite", "file:/var/lib/dict/app.db", "", "local"},
		{"libsql", "", "localhost", "local"},
		{"libsql", "http://localhost:8080", "", "local"},
		{"libsql", "http://127.0.0.1:8080", "", "local"},
		{"libsql", "https://db.example.test", "", "remote"},
		{"postgres", "", "10.2.3.4", "remote"},
		{"postgres", "", "[::1]:5432", "local"},
	} {
		if got := databaseLocalityWithHost(test.driver, test.endpoint, test.host); got != test.want {
			t.Errorf("databaseLocalityWithHost(%q, %q, %q) = %q, want %q", test.driver, test.endpoint, test.host, got, test.want)
		}
	}
}

func TestHealthModeUsesEffectiveRuntimeMode(t *testing.T) {
	for _, test := range []struct {
		settings mode.Settings
		want     string
	}{
		{mode.Settings{Mode: mode.Production}, "production"},
		{mode.Settings{Mode: mode.Development}, "development"},
		{mode.Settings{Mode: mode.Production, Debug: true}, "debug"},
		{mode.Settings{}, "production"},
	} {
		if got := healthMode(test.settings); got != test.want {
			t.Errorf("healthMode(%#v) = %q, want %q", test.settings, got, test.want)
		}
	}
}

func TestPageSettingsIncludeConfiguredPrivacyDisclosures(t *testing.T) {
	values := config.Values{
		"branding": map[string]any{"logo": "logo.svg", "favicon": "data:image/png;base64,..."},
		"page":     map[string]any{"help": map[string]any{"content": "Configured general help"}},
		"privacy": map[string]any{
			"data": map[string]any{
				"stored_on_server": true,
				"sharing":          []any{map[string]any{"condition": "user_initiated", "data": "lookup terms", "when": "support requests"}},
			},
			"cookies":     map[string]any{"preferences_enabled": true, "analytics_enabled": false},
			"third_party": map[string]any{"services": []any{map[string]any{"name": "Example", "purpose": "email", "data_sent": "address"}}},
		},
	}
	settings := pageSettings(values, t.TempDir())
	if settings.BrandingLogo != "logo.svg" || settings.BrandingFavicon != "data:image/png;base64,..." || !strings.HasSuffix(settings.BrandingAssetDir, "/assets") || !strings.HasSuffix(settings.BrandingCacheDir, "/cache/branding") {
		t.Fatalf("branding image settings = %+v", settings)
	}
	if settings.MCPHelpContent != "" {
		t.Fatalf("MCP help content = %q", settings.MCPHelpContent)
	}
	if settings.HelpContent != "Configured general help" {
		t.Fatalf("help content = %q", settings.HelpContent)
	}
	if !settings.StoredOnServer || len(settings.Sharing) != 1 || settings.Sharing[0].Condition != "user_initiated" || settings.Sharing[0].When != "support requests" || settings.Sharing[0].Data != "lookup terms" {
		t.Fatalf("privacy sharing settings = %+v", settings)
	}
	if !settings.PreferencesCookiesEnabled || settings.AnalyticsCookiesEnabled {
		t.Fatalf("cookie category settings = preferences %t, analytics %t", settings.PreferencesCookiesEnabled, settings.AnalyticsCookiesEnabled)
	}
	if len(settings.ThirdParty) != 1 || settings.ThirdParty[0].Name != "Example" || settings.ThirdParty[0].Purpose != "email" || settings.ThirdParty[0].DataSent != "address" {
		t.Fatalf("third-party settings = %#v", settings.ThirdParty)
	}
	if settings.ContactDisabled {
		t.Fatal("contact page should be enabled when the setting is absent")
	}
	disabled := pageSettings(config.Values{"page": map[string]any{"contact": map[string]any{"enabled": false}}}, t.TempDir())
	if !disabled.ContactDisabled {
		t.Fatal("page.contact.enabled=false did not disable the contact page")
	}
	clearSiteData := pageSettings(config.Values{"web": map[string]any{"headers": map[string]any{
		"clear_site_data_on_token_revocation":   false,
		"clear_site_data_on_consent_withdrawal": false,
		"clear_site_data_execution_contexts":    true,
	}}}, t.TempDir())
	if !clearSiteData.ClearSiteDataOnTokenRevocation || !clearSiteData.ClearSiteDataOnConsentWithdrawal || clearSiteData.ClearSiteDataExecutionContexts {
		t.Fatalf("Clear-Site-Data settings = %+v", clearSiteData)
	}
}

func TestLLMSSettingsUseProjectDefinedDocumentOptions(t *testing.T) {
	settings := config.Values{
		"web": map[string]any{"llms": map[string]any{
			"include_endpoints": false,
			"include_schemas":   true,
			"custom_sections":   []any{map[string]any{"title": "Notes", "content": "Service details"}},
		}},
		"contact": map[string]any{"security": map[string]any{"email": "security@example.test"}},
	}
	got := llmsSettings(settings)
	if !got.IncludeEndpoints || got.IncludeSchemas || got.SecurityEmail != "security@example.test" || len(got.CustomSections) != 0 {
		t.Fatalf("llms settings = %+v", got)
	}
}

func TestCheckStatus(t *testing.T) {
	httpListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	httpServer := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/server/healthz" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprint(w, `{"status":"healthy","version":"test"}`)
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
	var output bytes.Buffer
	if err := checkStatus(httpPort, dictPort, &output); err != nil {
		t.Fatalf("checkStatus: %v", err)
	}
	if !strings.Contains(output.String(), "Status: Healthy") || !strings.Contains(output.String(), "Version") || strings.Contains(output.String(), `"status"`) {
		t.Fatalf("status report is not human-readable: %s", output.String())
	}
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPort := closed.Addr().(*net.TCPAddr).Port
	if err := closed.Close(); err != nil {
		t.Fatal(err)
	}
	if err := checkStatus(closedPort, dictPort, &output, "fr"); err == nil || err.Error() != "La vérification de santé HTTP a échoué." {
		t.Fatalf("closed HTTP port status error = %v; want localized failure", err)
	}
}

func TestServerStatusHealthPathIncludesConfiguredBaseURL(t *testing.T) {
	for _, test := range []struct{ baseURL, want string }{
		{"", "/api/v1/server/healthz"},
		{"/", "/api/v1/server/healthz"},
		{"/dictionary", "/dictionary/api/v1/server/healthz"},
	} {
		if got := serverStatusHealthPath(test.baseURL); got != test.want {
			t.Errorf("serverStatusHealthPath(%q) = %q; want %q", test.baseURL, got, test.want)
		}
	}
}

func TestCheckStatusPrintsUnhealthyReportAndReturnsFailure(t *testing.T) {
	httpListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	httpServer := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = fmt.Fprint(w, `{"status":"unhealthy","degraded_reasons":["database"]}`)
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
	var output bytes.Buffer
	err = checkStatus(httpListener.Addr().(*net.TCPAddr).Port, dictListener.Addr().(*net.TCPAddr).Port, &output, "fr")
	if err == nil || !strings.Contains(err.Error(), "L’état de santé du serveur est unhealthy.") {
		t.Fatalf("checkStatus error = %v, want unhealthy status failure", err)
	}
	if !strings.Contains(output.String(), "État: Indisponible") || strings.Contains(output.String(), `"status"`) {
		t.Fatalf("unhealthy status report was incomplete: %s", output.String())
	}
}

func TestCheckStatusUsesHealthOnlyForResult(t *testing.T) {
	for _, status := range []string{"degraded", "unhealthy", "maintenance", "shutting_down"} {
		t.Run(status, func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			httpServer := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if status == "unhealthy" || status == "maintenance" || status == "shutting_down" {
					w.WriteHeader(http.StatusServiceUnavailable)
				}
				_, _ = fmt.Fprintf(w, `{"status":%q}`, status)
			})}
			go func() { _ = httpServer.Serve(listener) }()
			defer func() { _ = httpServer.Close() }()
			var output bytes.Buffer
			err = checkStatus(listener.Addr().(*net.TCPAddr).Port, 1, &output, "en")
			if err == nil {
				t.Fatalf("status %q returned success", status)
			}
			if !strings.Contains(output.String(), "Status: "+statusReportLabel("en", "health.status.", status)) {
				t.Fatalf("status report omitted %q: %s", status, output.String())
			}
		})
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	httpServer := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, `{"status":"restart_required"}`)
	})}
	go func() { _ = httpServer.Serve(listener) }()
	defer func() { _ = httpServer.Close() }()
	var output bytes.Buffer
	if err := checkStatus(listener.Addr().(*net.TCPAddr).Port, 1, &output, "en"); err != nil {
		t.Fatalf("restart_required status should be healthy: %v", err)
	}
}

func TestWriteStatusReportFormatsHealthAsLocalizedText(t *testing.T) {
	t.Setenv("TZ", "America/New_York")
	report := map[string]json.RawMessage{}
	for key, value := range map[string]string{
		"project":          `{"name":"dict","tagline":"Offline dictionary","description":"Read-only lexical references."}`,
		"status":           `"degraded"`,
		"version":          `"1.2.3"`,
		"go_version":       `"go1.27.5"`,
		"build":            `{"commit":"abcdef1","date":"2026-12-25T15:00:00Z"}`,
		"uptime":           `"2h 16m"`,
		"mode":             `"production"`,
		"db_type":          `"sqlite"`,
		"db_locality":      `"local"`,
		"timestamp":        `"2026-12-25T16:00:00Z"`,
		"degraded_reasons": `["database_unavailable"]`,
		"pending_restart":  `true`,
		"restart_reason":   `["listener"]`,
		"maintenance":      `{"reason":"database_unavailable","message":"The database is temporarily unavailable.","since":"2026-12-25T15:30:00Z","self_healing":{"enabled":true,"exhausted":true,"attempts":3,"last_attempt":"2026-12-25T15:55:00Z","next_attempt":null}}`,
		"features":         `{"geoip":"active","tor":{"status":"healthy","hostname":""}}`,
		"checks":           `{"database":"ok"}`,
		"stats":            `{"requests_total":123,"requests_24h":12,"active_connections":2}`,
	} {
		report[key] = json.RawMessage(value)
	}
	var output bytes.Buffer
	if err := writeStatusReport(&output, report, nil, "en"); err != nil {
		t.Fatalf("write status report: %v", err)
	}
	for _, expected := range []string{
		"dict — Offline dictionary",
		"Status: Degraded",
		"Version",
		"1.2.3",
		"Build commit",
		"abcdef1 (December 25, 2026 at 10:00:00 EST)",
		"Database unavailable",
		"Restart required",
		"Listener address or port",
		"Maintenance",
		"The database is temporarily unavailable.",
		"Automatic recovery attempts have stopped",
		"3",
		"Features",
		"GeoIP",
		"Tor",
		"healthy",
		"Component status",
		"OK",
		"Server statistics",
		"123",
		"Update status          unknown",
	} {
		if !strings.Contains(output.String(), expected) {
			t.Errorf("status report omitted %q:\n%s", expected, output.String())
		}
	}
	if strings.Contains(output.String(), `"status"`) || strings.Contains(output.String(), "{") {
		t.Fatalf("status report contains raw JSON: %s", output.String())
	}
}

func TestWriteStatusReportShowsI2PLifecycleStateAndAddress(t *testing.T) {
	address := strings.Repeat("a", 52) + ".b32.i2p"
	for _, test := range []struct {
		name, feature, want string
	}{
		{name: "disabled", feature: `{"state":"disabled","status":"disabled"}`, want: "I2P Eepsite:"},
		{name: "no provider", feature: `{"state":"no_provider","status":"disabled"}`, want: "no_provider"},
		{name: "starting", feature: `{"state":"starting","status":"unavailable"}`, want: "starting"},
		{name: "building", feature: `{"state":"building","status":"unavailable"}`, want: "building"},
		{name: "error", feature: `{"state":"error","status":"unavailable"}`, want: "error"},
		{name: "running", feature: `{"state":"running","status":"healthy","provider":"i2pd","hostname":"` + address + `"}`, want: "running (i2pd)\nAddress:"},
	} {
		t.Run(test.name, func(t *testing.T) {
			var output strings.Builder
			writeStatusReportSection(&output, "Features", map[string]json.RawMessage{"i2p": json.RawMessage(test.feature)}, "en", "feature", statusDisplaySettings{})
			if !strings.Contains(output.String(), test.want) || (test.name == "running" && !strings.Contains(output.String(), address)) {
				t.Fatalf("I2P status omitted %q:\n%s", test.want, output.String())
			}
		})
	}
}

func TestStatusReportUsesSharedSemanticPaletteAndHonorsPlainOutput(t *testing.T) {
	report := map[string]json.RawMessage{
		"status":   json.RawMessage(`"healthy"`),
		"features": json.RawMessage(`{"geoip":"active"}`),
		"checks":   json.RawMessage(`{"database":"degraded"}`),
	}
	var decorated bytes.Buffer
	if err := writeStatusReportWithDisplay(&decorated, report, nil, nil, nil, Version, time.Now(), statusDisplaySettings{color: true, emoji: true}, "en"); err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"\x1b[38;5;10m", "\x1b[38;5;11m", "✅ Healthy", "⚠️ Degraded"} {
		if !strings.Contains(decorated.String(), expected) {
			t.Errorf("decorated status omitted %q: %q", expected, decorated.String())
		}
	}
	var plain bytes.Buffer
	if err := writeStatusReportWithDisplay(&plain, report, nil, nil, nil, Version, time.Now(), statusDisplaySettings{}, "en"); err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(plain.String(), "\x1b") || strings.ContainsAny(plain.String(), "✅⚠️❌") {
		t.Fatalf("plain status contains terminal decoration: %q", plain.String())
	}
}

func TestCheckStatusReadsPrivateI2PAddressFromDataDirectory(t *testing.T) {
	address := strings.Repeat("a", 52) + ".b32.i2p"
	dataDirectory := t.TempDir()
	siteDirectory := filepath.Join(dataDirectory, "i2p", "site")
	if err := os.MkdirAll(siteDirectory, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(siteDirectory, "hostname"), []byte(address+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"status":"healthy","features":{"i2p":{"enabled":true,"running":true,"state":"running","status":"healthy","hostname":"","provider":"i2pd"}}}`)
	})}
	go func() { _ = server.Serve(listener) }()
	defer func() { _ = server.Close() }()

	var output bytes.Buffer
	port := listener.Addr().(*net.TCPAddr).Port
	if err := checkStatusWithDetails(port, 0, false, &output, nil, nil, "en", "/", dataDirectory); err != nil {
		t.Fatalf("checkStatusWithDetails: %v", err)
	}
	if !strings.Contains(output.String(), "I2P Eepsite:") || !strings.Contains(output.String(), "running (i2pd)") || !strings.Contains(output.String(), "Address:") || !strings.Contains(output.String(), address) {
		t.Fatalf("status report omitted the private I2P address: %s", output.String())
	}
}

func TestStatusUpdateResultRequiresFreshMatchingVersion(t *testing.T) {
	now := time.Date(2026, time.December, 25, 12, 0, 0, 0, time.UTC)
	health := map[string]json.RawMessage{"status": json.RawMessage(`"healthy"`)}
	for _, test := range []struct {
		name      string
		checkedAt int64
		version   string
		available bool
		want      string
	}{
		{name: "fresh available", checkedAt: now.Add(-24 * time.Hour).Unix(), version: "1.2.3", available: true, want: "available"},
		{name: "fresh current", checkedAt: now.Add(-24 * time.Hour).Unix(), version: "1.2.3", want: "current"},
		{name: "stale", checkedAt: now.Add(-49 * time.Hour).Unix(), version: "1.2.3", want: "unknown"},
		{name: "different running version", checkedAt: now.Add(-time.Hour).Unix(), version: "1.2.2", available: true, want: "unknown"},
	} {
		t.Run(test.name, func(t *testing.T) {
			update := &database.UpdateCheckResult{CurrentVersion: test.version, LatestVersion: "1.2.4", Available: test.available, CheckedAt: test.checkedAt}
			var output bytes.Buffer
			if err := writeStatusReportWithUpdate(&output, health, nil, update, "1.2.3", now, "en"); err != nil {
				t.Fatalf("write status report: %v", err)
			}
			if !strings.Contains(output.String(), "Update status          "+test.want) {
				t.Fatalf("update result does not show %q:\n%s", test.want, output.String())
			}
		})
	}
	update := &database.UpdateCheckResult{CurrentVersion: "1.2.3", LatestVersion: "1.2.4", Available: true, CheckedAt: now.Add(-time.Hour).Unix(), TaskStatus: "failed"}
	var output bytes.Buffer
	if err := writeStatusReportWithUpdate(&output, health, nil, update, "1.2.3", now, "en"); err != nil {
		t.Fatalf("write status report after failed task: %v", err)
	}
	if !strings.Contains(output.String(), "Latest update check failed; showing last successful result") {
		t.Fatalf("failed task state was not included:\n%s", output.String())
	}
}

func TestStatusReportIncludesWindowsServiceFailureWithoutChangingHealth(t *testing.T) {
	var output bytes.Buffer
	status := &svcmgr.ServiceStatus{State: "unknown", FailureClass: "service_not_installed"}
	err := writeStatusReportWithDetails(&output, map[string]json.RawMessage{"status": json.RawMessage(`"healthy"`)}, nil, nil, status, "1.2.3", time.Now(), "en")
	if err != nil {
		t.Fatalf("write healthy status with SCM failure: %v", err)
	}
	if !strings.Contains(output.String(), "Windows service") || !strings.Contains(output.String(), "unknown") || !strings.Contains(output.String(), "Service query failure class service_not_installed") {
		t.Fatalf("SCM failure was not reported clearly:\n%s", output.String())
	}
}

func TestWritePIDStatus(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dict.pid")
	var output bytes.Buffer
	if err := writePIDStatus(&output, path, "renamed-dict", "en"); err != nil {
		t.Fatalf("write missing PID status: %v", err)
	}
	if output.String() != "renamed-dict is not running\n" {
		t.Fatalf("missing PID output = %q", output.String())
	}
	if err := os.WriteFile(path, []byte(strconv.Itoa(os.Getpid())+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	output.Reset()
	if err := writePIDStatus(&output, path, "renamed-dict", "en"); err != nil {
		t.Fatalf("write running PID status: %v", err)
	}
	want := fmt.Sprintf("renamed-dict is running (PID %d)\n", os.Getpid())
	if output.String() != want {
		t.Fatalf("running PID output = %q, want %q", output.String(), want)
	}
}

func TestMetricsSettingsUseProjectDefinedHistogramBuckets(t *testing.T) {
	values := config.Defaults()
	values["metrics"] = map[string]any{"duration_buckets": []any{0.2, 1.0}, "size_buckets": []any{64, 512}}
	settings := metricsSettings(values, "/srv/dict/data")
	if !reflect.DeepEqual(settings.DurationBuckets, []float64{0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10}) || !reflect.DeepEqual(settings.SizeBuckets, []float64{100, 1000, 10000, 100000, 1000000, 10000000}) {
		t.Fatalf("metrics histogram buckets = duration %v, size %v", settings.DurationBuckets, settings.SizeBuckets)
	}
}

func TestRemoteLogSecretsCollectsNestedCredentials(t *testing.T) {
	values := config.Defaults()
	metrics := values["metric"].(map[string]any)
	loki := metrics["loki"].(map[string]any)
	loki["push_token"] = "push-secret-value"
	contact := values["contact"].(map[string]any)
	contact["abuse"].(map[string]any)["webhooks"] = map[string]any{"generic": "https://example.test/hook", "generic_secret": "webhook-secret-value"}
	secrets := remoteLogSecrets(values)
	if !slices.Contains(secrets, "push-secret-value") || !slices.Contains(secrets, "webhook-secret-value") {
		t.Fatalf("nested credentials were not collected for redaction: %#v", secrets)
	}
}

func TestRemoteSyslogReloadReplacesSettingsAndDebugGate(t *testing.T) {
	listener, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	values := config.Defaults()
	syslogSettings := values["logging"].(map[string]any)["syslog"].(map[string]any)
	syslogSettings["address"] = listener.LocalAddr().String()
	app := &server.Server{}
	app.SetMetricsSettings(server.MetricsSettings{Enabled: true, RootEnabled: true, AllowUnauthenticated: true})
	router := remotelog.NewRouter()
	defer router.Close()
	router.Replace(remoteLogSinks(values, t.TempDir(), app, io.Discard))
	if _, err := router.Write([]byte("DEBUG: hidden until enabled\n")); err != nil {
		t.Fatal(err)
	}
	_ = listener.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	buffer := make([]byte, 4096)
	if _, _, err := listener.ReadFrom(buffer); err == nil {
		t.Fatal("syslog forwarded debug while its switch was false")
	}
	syslogSettings["debug"] = true
	router.Replace(remoteLogSinks(values, t.TempDir(), app, io.Discard))
	if _, err := router.Write([]byte("DEBUG: enabled after reload\n")); err != nil {
		t.Fatal(err)
	}
	_ = listener.SetReadDeadline(time.Now().Add(time.Second))
	count, _, err := listener.ReadFrom(buffer)
	if err != nil || !strings.Contains(string(buffer[:count]), "enabled after reload") {
		t.Fatalf("reloaded syslog sink did not forward debug: %q, %v", buffer[:count], err)
	}
	syslogSettings["address"] = ""
	router.Replace(remoteLogSinks(values, t.TempDir(), app, io.Discard))
	if _, err := router.Write([]byte("INFO: disabled after reload\n")); err != nil {
		t.Fatal(err)
	}
	_ = listener.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if _, _, err := listener.ReadFrom(buffer); err == nil {
		t.Fatal("syslog continued forwarding after it was disabled by reload")
	}
}

func TestRemoteLogFactoryRedactsConfiguredSecretsAcrossSinks(t *testing.T) {
	listener, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	lokiBody := make(chan string, 1)
	lokiServer := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		body, readErr := io.ReadAll(request.Body)
		if readErr != nil {
			t.Errorf("read Loki request: %v", readErr)
		}
		lokiBody <- string(body)
		writer.WriteHeader(http.StatusNoContent)
	}))
	defer lokiServer.Close()
	values := config.Defaults()
	secret := "smtp-configured-secret-value"
	values["notify"].(map[string]any)["email"].(map[string]any)["smtp"].(map[string]any)["password"] = secret
	syslogSettings := values["logging"].(map[string]any)["syslog"].(map[string]any)
	syslogSettings["address"] = listener.LocalAddr().String()
	lokiSettings := values["metric"].(map[string]any)["loki"].(map[string]any)
	lokiSettings["url"] = lokiServer.URL + "/loki/api/v1/push"
	app := &server.Server{}
	app.SetMetricsSettings(server.MetricsSettings{Enabled: true, RootEnabled: true, AllowUnauthenticated: true, LokiEnabled: true})
	router := remotelog.NewRouter()
	defer router.Close()
	router.Replace(remoteLogSinks(values, t.TempDir(), app, io.Discard))
	if _, err := router.Write([]byte("INFO: configured password=" + secret + "\n")); err != nil {
		t.Fatal(err)
	}
	_ = listener.SetReadDeadline(time.Now().Add(3 * time.Second))
	udpBuffer := make([]byte, 4096)
	udpCount, _, err := listener.ReadFrom(udpBuffer)
	if err != nil {
		t.Fatalf("read syslog event: %v", err)
	}
	if strings.Contains(string(udpBuffer[:udpCount]), secret) || !strings.Contains(string(udpBuffer[:udpCount]), "[REDACTED]") {
		t.Fatalf("syslog did not redact the configured secret: %q", udpBuffer[:udpCount])
	}
	select {
	case body := <-lokiBody:
		if strings.Contains(body, secret) || !strings.Contains(body, "[REDACTED]") {
			t.Fatalf("Loki did not redact the configured secret: %s", body)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Loki did not receive the configured event")
	}
}

func TestSettingsHTTPSOnlyDistinguishesDualPorts(t *testing.T) {
	for _, test := range []struct {
		name string
		port any
		ssl  bool
		want bool
	}{
		{name: "single 443", port: 443, want: true},
		{name: "dual with HTTP 443", port: "443,8443", want: false},
		{name: "explicit TLS single port", port: 8443, ssl: true, want: true},
		{name: "plain HTTP", port: 8080, want: false},
	} {
		settings := config.Defaults()
		settings["server"].(map[string]any)["port"] = test.port
		settings["ssl"].(map[string]any)["enabled"] = test.ssl
		if got := settingsHTTPSOnly(settings, test.ssl); got != test.want {
			t.Errorf("%s: settingsHTTPSOnly() = %t, want %t", test.name, got, test.want)
		}
	}
}

func TestCacheSettingsPreserveExplicitDisabledTLSMode(t *testing.T) {
	values := config.Defaults()
	databaseValues := values["db"].(map[string]any)
	cacheValues := databaseValues["cache"].(map[string]any)
	tlsValues := cacheValues["tls"].(map[string]any)
	tlsValues["mode"] = "off"
	tlsValues["ca"] = "ca.pem"
	settings, err := cacheSettings(values, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if settings.TLSMode != "off" {
		t.Fatalf("cache TLS mode = %q, want explicit off", settings.TLSMode)
	}
	if _, err := cache.New(settings); err == nil {
		t.Fatal("cache accepted TLS CA material while TLS was explicitly off")
	}
}

func TestSecurityMaintenanceListShowAndExport(t *testing.T) {
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	if err := store.EnsureSchema(context.Background()); err != nil {
		t.Fatal(err)
	}
	body := []byte("-----BEGIN PGP MESSAGE-----\nsecret encrypted bytes\n-----END PGP MESSAGE-----")
	report := database.SecurityReportSubmission{
		TrackingID: "sec_0123456789abcdef", IDWindow: 100, Severity: "high", Component: "API",
		BodyEncrypted: body, BodyAlgorithm: "pgp", ContactEncrypted: make([]byte, 28),
		Language: "en", CreditPreference: "no", TokenHash: strings.Repeat("a", 64),
	}
	if err := store.CreateSecurityReport(context.Background(), report); err != nil {
		t.Fatal(err)
	}
	var listed bytes.Buffer
	if err := runSecurityMaintenance("security list --status received", store, &listed, nil); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(listed.String(), report.TrackingID) || strings.Contains(listed.String(), "secret encrypted bytes") {
		t.Fatalf("list output exposed unexpected content: %q", listed.String())
	}
	var shown bytes.Buffer
	if err := runSecurityMaintenance("security show "+report.TrackingID, store, &shown, nil); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(shown.String(), "Severity: high") || strings.Contains(shown.String(), "secret encrypted bytes") {
		t.Fatalf("show output exposed unexpected content: %q", shown.String())
	}
	path := filepath.Join(t.TempDir(), "report.asc")
	if err := runSecurityMaintenance("security export "+report.TrackingID+" --output "+path, store, &bytes.Buffer{}, nil); err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(contents, body) {
		t.Fatalf("exported content = %q, %v", contents, err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("export mode = %v, %v", info, err)
	}
	if err := runSecurityMaintenance("security export "+report.TrackingID+" --output "+path, store, &bytes.Buffer{}, nil); err == nil {
		t.Fatal("export overwrote an existing file")
	}
	var stdout bytes.Buffer
	if err := runSecurityMaintenance("security export "+report.TrackingID+" --output -", store, &stdout, nil); err != nil || !bytes.Equal(stdout.Bytes(), body) {
		t.Fatalf("stdout export = %q, %v", stdout.Bytes(), err)
	}
}

func TestMaintenanceTokenMatchesConstantTimeInputs(t *testing.T) {
	for _, test := range []struct {
		presented  string
		configured string
		want       bool
	}{
		{presented: "token", configured: "token", want: true},
		{presented: "wrong", configured: "token"},
		{presented: "", configured: "token"},
		{presented: "token", configured: ""},
	} {
		if got := maintenanceTokenMatches(test.presented, test.configured); got != test.want {
			t.Errorf("maintenanceTokenMatches(%q, %q) = %t, want %t", test.presented, test.configured, got, test.want)
		}
	}
}

func TestSchedulerMaintenanceRequiresValidOperatorTokenOrRoot(t *testing.T) {
	for _, command := range []string{
		"scheduler list",
		"scheduler show backup_daily",
		"scheduler history backup_daily",
		"scheduler run backup_daily",
		"scheduler enable backup_daily",
		"scheduler disable backup_daily",
	} {
		if err := maintenanceAuthorizationError(command, false, true, false); err == nil || !strings.Contains(err.Error(), "scheduler maintenance requires") {
			t.Errorf("unauthorized %q error = %v", command, err)
		}
		if err := maintenanceAuthorizationError(command, false, true, true); err != nil {
			t.Errorf("valid token rejected for %q: %v", command, err)
		}
		if err := maintenanceAuthorizationError(command, true, false, false); err != nil {
			t.Errorf("root rejected for %q: %v", command, err)
		}
	}
	if err := maintenanceAuthorizationError("scheduler list", false, false, true); err == nil {
		t.Fatal("token was accepted while server.operator_token was invalid")
	}
	if err := maintenanceAuthorizationError("config show", false, false, false); err != nil {
		t.Fatalf("read-only config show unexpectedly requires authorization: %v", err)
	}
}

func TestOwnerTokenMaintenanceListsOnlySafeMetadata(t *testing.T) {
	t.Setenv("TZ", "America/New_York")
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	issued, err := store.CreateOwnerToken(context.Background(), []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	systemLinked, err := store.CreateLinkedOwnerToken(context.Background(), "system", "ops", "read", nil, 25, []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	settings := config.Values{"server": map[string]any{"operator_token": "adm_1234567890ABC1"}}
	if err := runTokenMaintenance([]string{"token", "list"}, store, settings, &output); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), issued.Prefix) || !strings.Contains(output.String(), issued.OwnerID) || !strings.Contains(output.String(), systemLinked.Prefix) || !strings.Contains(output.String(), "adm_...ABC1") || !strings.Contains(output.String(), " EST") || strings.Contains(output.String(), issued.Value) || strings.Contains(output.String(), systemLinked.Value) || strings.Contains(output.String(), "adm_1234567890ABC1") {
		t.Fatalf("token list output leaked or omitted metadata: %q", output.String())
	}
	if err := runDataMaintenance([]string{"data", "export", "--owner", systemLinked.Prefix}, store, &bytes.Buffer{}); err == nil {
		t.Fatal("system owner data export was accepted")
	}
	var exportOutput bytes.Buffer
	if err := runDataMaintenance([]string{"data", "export", "--owner", issued.Prefix[:8], "--output", "-"}, store, &exportOutput); err != nil {
		t.Fatal(err)
	}
	var exported ownerDataExport
	if err := json.Unmarshal(exportOutput.Bytes(), &exported); err != nil {
		t.Fatalf("decode data export: %v", err)
	}
	if exported.Format != 1 || exported.Owner.ID != issued.OwnerID || len(exported.Tokens) != 1 || exported.Tokens[0].Prefix != issued.Prefix || len(exported.Resources) != 0 || !strings.Contains(exportOutput.String(), `"last_used_at": null`) || !strings.Contains(exportOutput.String(), `"expires_at": null`) || strings.Contains(exportOutput.String(), issued.Value) {
		t.Fatalf("unexpected or unsafe owner data export: %s", exportOutput.String())
	}
	path := filepath.Join(t.TempDir(), "owner-export.json")
	if err := runDataMaintenance([]string{"data", "export", "--owner", issued.Prefix, "--output", path}, store, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("owner export permissions = %v, %v", info, err)
	}
	linked, err := store.CreateLinkedOwnerToken(context.Background(), issued.OwnerID, "ci", "read", nil, 5, []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	var revokeOutput bytes.Buffer
	auditPath := filepath.Join(t.TempDir(), "audit.log")
	auditLogger, err := auditlog.Open(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := runTokenMaintenance([]string{"token", "revoke", linked.Prefix, "--yes"}, store, settings, &revokeOutput, auditLogger); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(revokeOutput.String(), "Revoked linked token") {
		t.Fatalf("linked token revoke output = %q", revokeOutput.String())
	}
	if err := auditLogger.Verify(); err != nil {
		t.Fatalf("token revocation audit chain failed verification: %v", err)
	}
	auditBytes, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(auditBytes), `"event":"token.revoked"`) || !strings.Contains(string(auditBytes), `"token_prefix":"`+linked.Prefix+`"`) || strings.Contains(string(auditBytes), linked.Value) {
		t.Fatalf("token revocation audit event is missing metadata or exposed a credential: %s", auditBytes)
	}
	for _, command := range []string{"token list", "token revoke prefix", "data export --owner prefix", "data delete --owner prefix", "compliance report"} {
		if err := maintenanceAuthorizationError(command, false, true, false); err == nil {
			t.Errorf("unauthorized maintenance command %q was accepted", command)
		}
		if err := maintenanceAuthorizationError(command, false, true, true); err != nil {
			t.Errorf("authorized maintenance command %q was rejected: %v", command, err)
		}
		if err := maintenanceAuthorizationError(command, true, false, false); err != nil {
			t.Errorf("root maintenance command %q was rejected: %v", command, err)
		}
	}
	var deleteOutput bytes.Buffer
	if err := runDataMaintenance([]string{"data", "delete", "--owner", issued.Prefix, "--yes"}, store, &deleteOutput); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(deleteOutput.String(), issued.OwnerID) || !strings.Contains(deleteOutput.String(), "2 tokens") {
		t.Fatalf("owner deletion output = %q", deleteOutput.String())
	}
}

func TestComplianceMaintenanceReportShowsEffectiveSettingsAndAggregateCounts(t *testing.T) {
	t.Setenv("TZ", "America/New_York")
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	if _, err := store.CreateOwnerToken(context.Background(), []byte("0123456789abcdef0123456789abcdef")); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordBackup(context.Background(), "backup.tar.gz", filepath.Join(t.TempDir(), "backup.tar.gz"), 123, "manual", strings.Repeat("a", 64)); err != nil {
		t.Fatal(err)
	}
	settings := config.Defaults()
	settings["compliance"].(map[string]any)["standards"] = []any{"gdpr"}
	var output bytes.Buffer
	if err := runComplianceMaintenance([]string{"compliance", "report"}, store, settings, &output, nil); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"gdpr: enabled", "hipaa: disabled", "owners=1", "active_tokens=1", "resources=0", "Last backup: ", " EST", "Audit log integrity: unavailable"} {
		if !strings.Contains(output.String(), want) {
			t.Errorf("compliance report missing %q: %s", want, output.String())
		}
	}
}

func TestSecurityMaintenanceUpdatePreservesCommentAndAuditsMetadata(t *testing.T) {
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	if err := store.EnsureSchema(context.Background()); err != nil {
		t.Fatal(err)
	}
	encryptionKey := []byte(strings.Repeat("k", 32))
	contact, err := json.Marshal(map[string]string{"email": "researcher@example.test", "researcher_gpg": ""})
	if err != nil {
		t.Fatal(err)
	}
	contactEncrypted, err := encryptTestSecurityContact(encryptionKey, contact)
	if err != nil {
		t.Fatal(err)
	}
	report := database.SecurityReportSubmission{
		TrackingID: "sec_0123456789abcdef", IDWindow: 100, Severity: "high", Component: "API",
		BodyEncrypted: []byte("-----BEGIN PGP MESSAGE-----\nbody\n-----END PGP MESSAGE-----"), BodyAlgorithm: "pgp",
		ContactEncrypted: contactEncrypted, Language: "en", CreditPreference: "no", TokenHash: strings.Repeat("c", 64),
	}
	if err := store.CreateSecurityReport(context.Background(), report); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(t.TempDir(), "audit.log")
	logger, err := auditlog.Open(logPath)
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	mailCapture := &securityStatusMailCapture{}
	notifier := &securityReportNotifier{sender: mailCapture, encryptionKey: encryptionKey, appName: "dict", appURL: "https://dict.example.test"}
	args := []string{"security", "update", report.TrackingID, "--comment", "We are reviewing this report", "--status", "triaged", "--cve", "CVE-2026-12345"}
	if err := runSecurityMaintenanceArgs(args, store, &output, logger, nil, notifier); err != nil {
		t.Fatal(err)
	}
	if len(mailCapture.messages) != 1 || mailCapture.messages[0].To != "researcher@example.test" ||
		!strings.Contains(mailCapture.messages[0].Text, report.TrackingID) ||
		!strings.Contains(mailCapture.messages[0].Text, "triaged") ||
		!strings.Contains(mailCapture.messages[0].Text, "CVE-2026-12345") ||
		strings.Contains(mailCapture.messages[0].Text, "We are reviewing this report") {
		t.Fatalf("security status notification = %#v", mailCapture.messages)
	}
	if err := runSecurityMaintenanceArgs([]string{"security", "update", report.TrackingID, "--comment", "Additional internal note"}, store, &output, logger, nil, notifier); err != nil {
		t.Fatal(err)
	}
	if len(mailCapture.messages) != 1 {
		t.Fatalf("comment-only update sent a researcher notification: %#v", mailCapture.messages)
	}
	updated, err := store.GetSecurityReport(context.Background(), report.TrackingID)
	if err != nil || updated.Status != "triaged" || updated.ResearcherComment != "Additional internal note" || updated.CVEID != "CVE-2026-12345" {
		t.Fatalf("updated report metadata = %#v, %v", updated, err)
	}
	if !strings.Contains(output.String(), "updated: triaged") {
		t.Fatalf("update response = %q", output.String())
	}
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(data, []byte("security.report_updated")) || bytes.Contains(data, []byte("We are reviewing this report")) {
		t.Fatalf("audit log omitted event or included report comment: %s", data)
	}
}

func TestSecurityCleanupSchedulerPurgesOnlyExpiredClosedReports(t *testing.T) {
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	if err := store.EnsureSchema(context.Background()); err != nil {
		t.Fatal(err)
	}
	baseReport := database.SecurityReportSubmission{
		IDWindow: 100, Severity: "high", Component: "api", BodyEncrypted: bytes.Repeat([]byte("b"), 28),
		BodyAlgorithm: "aes-256-gcm", ContactEncrypted: bytes.Repeat([]byte("c"), 28), Language: "en",
		CreditPreference: "no", TokenHash: strings.Repeat("a", 64),
	}
	closedReport := baseReport
	closedReport.TrackingID = "sec_0123456789abcdef"
	if err := store.CreateSecurityReport(context.Background(), closedReport); err != nil {
		t.Fatal(err)
	}
	disclosed := "disclosed"
	if _, err := store.UpdateSecurityReport(context.Background(), database.SecurityReportUpdate{TrackingID: closedReport.TrackingID, Status: &disclosed}); err != nil {
		t.Fatal(err)
	}
	openReport := baseReport
	openReport.TrackingID = "sec_1123456789abcdef"
	if err := store.CreateSecurityReport(context.Background(), openReport); err != nil {
		t.Fatal(err)
	}
	recentClosedReport := baseReport
	recentClosedReport.TrackingID = "sec_2123456789abcdef"
	if err := store.CreateSecurityReport(context.Background(), recentClosedReport); err != nil {
		t.Fatal(err)
	}
	if _, err := store.UpdateSecurityReport(context.Background(), database.SecurityReportUpdate{TrackingID: recentClosedReport.TrackingID, Status: &disclosed}); err != nil {
		t.Fatal(err)
	}
	old := time.Now().UTC().AddDate(0, 0, -2).Format("2006-01-02 15:04:05")
	if err := store.Write(context.Background(), func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(context.Background(), `UPDATE security_reports SET closed_at = ? WHERE tracking_id = ?`, old, closedReport.TrackingID); err != nil {
			return err
		}
		_, err := tx.ExecContext(context.Background(), `INSERT INTO audit_log(timestamp, category, action, success) VALUES(?, 'security', 'security.report_received', 1)`, time.Now().AddDate(0, 0, -100).Unix())
		return err
	}); err != nil {
		t.Fatal(err)
	}
	configDirectory := t.TempDir()
	securityDirectory := filepath.Join(configDirectory, "security")
	if err := os.MkdirAll(securityDirectory, 0700); err != nil {
		t.Fatal(err)
	}
	retiredKey := filepath.Join(securityDirectory, "pgp.priv.old.asc.enc")
	if err := os.WriteFile(retiredKey, []byte("encrypted old key"), 0600); err != nil {
		t.Fatal(err)
	}
	oldTime := time.Now().AddDate(0, 0, -31)
	if err := os.Chtimes(retiredKey, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}
	settings := config.Values{
		"security": map[string]any{"reports": map[string]any{"retention": "1d"}},
		"logging":  map[string]any{"audit_log": map[string]any{"retention": "90d"}},
	}
	definitions := schedulerTaskDefinitions(store, settings, nil, t.TempDir(), schedulerACMERuntime{configDirectory: configDirectory})
	var cleanup *scheduler.TaskDefinition
	for index := range definitions {
		if definitions[index].ID == "security_cleanup" {
			cleanup = &definitions[index]
			break
		}
	}
	if cleanup == nil || !cleanup.Enabled || cleanup.Expression != "30 3 * * *" {
		t.Fatalf("security cleanup definition = %#v", cleanup)
	}
	if err := cleanup.Handler(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := store.GetSecurityReport(context.Background(), closedReport.TrackingID); err != database.ErrSecurityReportNotFound {
		t.Fatalf("expired closed report was retained: %v", err)
	}
	if _, err := store.GetSecurityReport(context.Background(), openReport.TrackingID); err != nil {
		t.Fatalf("open report was removed: %v", err)
	}
	if _, err := store.GetSecurityReport(context.Background(), recentClosedReport.TrackingID); err != nil {
		t.Fatalf("recently closed report was removed: %v", err)
	}
	if _, err := os.Stat(retiredKey); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expired retired key remains or removal failed: %v", err)
	}
	var mirrorRows int
	if err := store.Read(context.Background(), func(ctx context.Context, db *sql.DB) error {
		return db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_log WHERE action = 'security.report_received'`).Scan(&mirrorRows)
	}); err != nil || mirrorRows != 0 {
		t.Fatalf("expired audit mirror rows = %d, %v", mirrorRows, err)
	}
}

type securityStatusMailCapture struct {
	messages []notify.EmailMessage
}

func (capture *securityStatusMailCapture) Send(_ context.Context, message notify.EmailMessage) error {
	capture.messages = append(capture.messages, message)
	return nil
}

func encryptTestSecurityContact(key, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, plaintext, nil), nil
}

func TestEmailTemplateDryRunRendersAllTemplatesAndUsesValidationExitCode(t *testing.T) {
	root := t.TempDir()
	directory := filepath.Join(root, "template", "email")
	if err := os.MkdirAll(directory, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "test.txt"), []byte("Subject: Test {timestamp}\n---\nPreviewed at {timestamp}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	err := runEmailTemplateDryRun(root, config.Values{"server": map[string]any{"branding": map[string]any{"title": "DICT"}}}, "en", &output)
	if err != nil {
		t.Fatalf("valid dry run failed: %v\n%s", err, output.String())
	}
	if got := strings.Count(output.String(), "Template: "); got != 15 {
		t.Fatalf("rendered %d templates, want all fifteen current embedded templates", got)
	}
	if strings.Contains(output.String(), "{") || strings.Contains(output.String(), "}") {
		t.Fatalf("dry run output contains an unresolved placeholder: %s", output.String())
	}
	if !strings.Contains(output.String(), time.Now().Format("January 02, 2006")) {
		t.Fatalf("dry run output omitted the current localized timestamp: %s", output.String())
	}

	if err := os.WriteFile(filepath.Join(directory, "ssl_expiring.txt"), []byte("Subject: {unknown}\n---\nBody\n"), 0600); err != nil {
		t.Fatal(err)
	}
	output.Reset()
	err = runEmailTemplateDryRun(filepath.Dir(filepath.Dir(directory)), config.Values{}, "en", &output)
	var exit exitError
	if !errors.As(err, &exit) || exit.code != 65 || !strings.Contains(output.String(), "Unknown variable: {unknown}") {
		t.Fatalf("invalid template result = %v, output: %s", err, output.String())
	}
	if got := strings.Count(output.String(), "Template: "); got != 15 {
		t.Fatalf("dry run stopped early after %d templates", got)
	}
}

func TestParseEmailTestCommand(t *testing.T) {
	recipient, dryRun, recognized, err := parseEmailTestCommand("email test --to operator@example.test --dry-run")
	if err != nil || !recognized || !dryRun || recipient != "operator@example.test" {
		t.Fatalf("parsed email test command = %q, %t, %t, %v", recipient, dryRun, recognized, err)
	}
	if _, _, _, err := parseEmailTestCommand("email test --to"); err == nil {
		t.Fatal("email test accepted a missing recipient")
	}
	if _, _, _, err := parseEmailTestCommand("email test --unknown"); err == nil {
		t.Fatal("email test accepted an unknown option")
	}
}

func TestSendEmailTestRecordsAuditAndConfirmsDelivery(t *testing.T) {
	root := t.TempDir()
	directory := filepath.Join(root, "template", "email")
	if err := os.MkdirAll(directory, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "test.txt"), []byte("Subject: Test {timestamp}\n---\nSent at {timestamp}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	logger, err := auditlog.Open(filepath.Join(root, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	capture := &securityStatusMailCapture{}
	var output bytes.Buffer
	err = sendEmailTest(context.Background(), capture, root, "en", "operator@example.test", "alerts@example.test", "dict", "https://dict.example.test", "dict.example.test", nil, logger, &output)
	if err != nil {
		t.Fatal(err)
	}
	if len(capture.messages) != 1 || !strings.HasPrefix(capture.messages[0].Subject, "[TEST]") || capture.messages[0].To != "operator@example.test" {
		t.Fatalf("test email message = %#v", capture.messages)
	}
	if !strings.Contains(capture.messages[0].Text, time.Now().Format("January 02, 2006")) {
		t.Fatalf("test email omitted the current localized timestamp: %s", capture.messages[0].Text)
	}
	if !strings.Contains(output.String(), "operator@example.test") || !strings.Contains(output.String(), "template test") || !strings.Contains(output.String(), capture.messages[0].Subject) {
		t.Fatalf("test email confirmation = %q", output.String())
	}
	recorded, err := logger.HasEventDetails("email.test_sent", map[string]any{"template": "test"})
	if err != nil || !recorded {
		t.Fatalf("test email audit event recorded = %t, %v", recorded, err)
	}
}

func TestMaintenanceNotificationsUseOnlyConfiguredAdminRecipient(t *testing.T) {
	capture := &securityStatusMailCapture{}
	settings := config.Values{
		"branding": map[string]any{"title": "DICT"},
		"i18n":     map[string]any{"default_language": "en"},
		"contact": map[string]any{
			"admin":   map[string]any{"email": "admin@example.test"},
			"general": map[string]any{"email": "public@example.test"},
		},
	}
	if err := sendMaintenanceNotification(context.Background(), capture, &server.Server{}, t.TempDir(), settings, []string{"dict.example.test"}, "maintenance_entered", map[string]string{
		"reason": "database_unavailable", "since": "December 25, 2026 at 17:00:00 UTC",
	}); err != nil {
		t.Fatal(err)
	}
	if len(capture.messages) != 1 || capture.messages[0].To != "admin@example.test" {
		t.Fatalf("maintenance email recipients = %#v", capture.messages)
	}
	if !strings.Contains(capture.messages[0].Text, "database_unavailable") || !strings.Contains(capture.messages[0].Text, "DICT") {
		t.Fatalf("maintenance email content = %q", capture.messages[0].Text)
	}

	settings["contact"] = map[string]any{"admin": map[string]any{"email": ""}, "general": map[string]any{"email": "public@example.test"}}
	if err := sendMaintenanceNotification(context.Background(), capture, &server.Server{}, t.TempDir(), settings, []string{"dict.example.test"}, "maintenance_entered", map[string]string{
		"reason": "database_unavailable", "since": "today",
	}); err != nil {
		t.Fatal(err)
	}
	if len(capture.messages) != 1 {
		t.Fatalf("maintenance notification fell back to public contact: %#v", capture.messages)
	}
}

func TestMaintenanceRecoveryAlwaysAuditsAndHonorsExitEmailSwitch(t *testing.T) {
	directory := t.TempDir()
	since := time.Date(2026, 12, 25, 17, 0, 0, 0, time.UTC)
	state, err := newMaintenanceState(since)
	if err != nil {
		t.Fatal(err)
	}
	state.Attempts = 2
	if err := saveMaintenanceState(directory, state); err != nil {
		t.Fatal(err)
	}
	logger, err := auditlog.Open(filepath.Join(t.TempDir(), "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	mail := &securityStatusMailCapture{}
	settings := config.Values{
		"notify":  map[string]any{"email": map[string]any{"events": []any{}}},
		"contact": map[string]any{"admin": map[string]any{"email": "admin@example.test"}},
	}
	if err := finishMaintenanceRecovery(context.Background(), nil, logger, mail, &server.Server{}, t.TempDir(), directory, settings, nil, &state, "operator_restart", "healthy", since); err != nil {
		t.Fatal(err)
	}
	recorded, err := logger.HasEventDetails("server.maintenance_exited", map[string]any{
		"episode_id": state.EpisodeID, "cause": "operator_restart", "duration_seconds": int64(0), "status": "healthy",
	})
	if err != nil || !recorded {
		t.Fatalf("maintenance exit event recorded = %t, %v", recorded, err)
	}
	if len(mail.messages) != 0 {
		t.Fatalf("exit email sent while disabled: %#v", mail.messages)
	}
	if loaded, err := loadMaintenanceState(directory); err != nil || loaded != nil {
		t.Fatalf("state after recovered transition = %#v, %v", loaded, err)
	}
}

func TestMaintenanceRecoveryEmailUsesLocalizedCauseAndStatus(t *testing.T) {
	directory := t.TempDir()
	since := time.Date(2026, 12, 25, 17, 0, 0, 0, time.UTC)
	state, err := newMaintenanceState(since)
	if err != nil {
		t.Fatal(err)
	}
	if err := saveMaintenanceState(directory, state); err != nil {
		t.Fatal(err)
	}
	mail := &securityStatusMailCapture{}
	settings := config.Values{
		"notify":  map[string]any{"email": map[string]any{"events": []any{"maintenance_recovered"}}},
		"contact": map[string]any{"admin": map[string]any{"email": "admin@example.test"}},
		"i18n":    map[string]any{"default_language": "es"},
	}
	logger, err := auditlog.Open(filepath.Join(t.TempDir(), "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	if err := finishMaintenanceRecovery(context.Background(), nil, logger, mail, &server.Server{}, t.TempDir(), directory, settings, []string{"dict.example.test"}, &state, "self_healing", "degraded", since.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if len(mail.messages) != 1 || mail.messages[0].To != "admin@example.test" {
		t.Fatalf("recovery email recipient = %#v", mail.messages)
	}
	if !strings.Contains(mail.messages[0].Text, "recuperación automática") || !strings.Contains(mail.messages[0].Text, "degradado") {
		t.Fatalf("recovery email values were not localized: %q", mail.messages[0].Text)
	}
	if state.Phase != "notification_attempted" {
		t.Fatalf("maintenance notification phase = %q, want terminal attempt", state.Phase)
	}
	if err := saveMaintenanceState(directory, state); err != nil {
		t.Fatal(err)
	}
	restartedState, err := loadMaintenanceState(directory)
	if err != nil || restartedState == nil {
		t.Fatalf("maintenance state after restart = %#v, %v", restartedState, err)
	}
	restartedMail := &securityStatusMailCapture{}
	if err := finishMaintenanceRecovery(context.Background(), nil, logger, restartedMail, &server.Server{}, t.TempDir(), directory, settings, []string{"dict.example.test"}, restartedState, "operator_restart", "healthy", since.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if len(restartedMail.messages) != 0 {
		t.Fatalf("terminal notification phase was sent again after restart: %#v", restartedMail.messages)
	}
}

func TestWaitForChildRuntimesHonorsSharedShutdownDeadline(t *testing.T) {
	first := make(chan struct{})
	second := make(chan struct{})
	close(first)
	close(second)
	if err := waitForChildRuntimes(time.Second, first, second); err != nil {
		t.Fatalf("wait for stopped children: %v", err)
	}

	if err := waitForChildRuntimes(10*time.Millisecond, make(chan struct{})); err == nil {
		t.Fatal("wait for a running child unexpectedly succeeded")
	}
}
