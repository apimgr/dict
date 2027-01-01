package app

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/apimgr/dict/src/config"
)

func TestRunModeMaintenancePersistsNextStartMode(t *testing.T) {
	directory := t.TempDir()
	manager, err := config.NewManager(directory, config.Defaults())
	if err != nil {
		t.Fatal(err)
	}
	settings, err := manager.Load()
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	if err := runModeMaintenance("mode development", manager, settings, "en", &output); err != nil {
		t.Fatal(err)
	}
	updated, err := manager.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got := updated.String("server.mode", ""); got != "development" {
		t.Fatalf("configured server.mode = %q, want development", got)
	}
	if !strings.Contains(output.String(), "restart the server") {
		t.Fatalf("mode command output does not explain restart: %q", output.String())
	}
}

func TestRunModeMaintenanceRejectsUnknownMode(t *testing.T) {
	directory := t.TempDir()
	manager, err := config.NewManager(directory, config.Defaults())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Load(); err != nil {
		t.Fatal(err)
	}
	err = runModeMaintenance("mode testing", manager, config.Values{}, "en", &bytes.Buffer{})
	if err == nil || ExitCode(err) != 2 {
		t.Fatalf("invalid mode error = %v, exit = %d", err, ExitCode(err))
	}
}

func TestRunModeMaintenancePreservesConfigurationComments(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("# operator note\nserver:\n  mode: production\n"), 0600); err != nil {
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
	if err := runModeMaintenance("mode debug", manager, settings, "en", &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "# operator note") || !strings.Contains(string(data), "mode: debug") {
		t.Fatalf("mode update did not preserve text: %s", data)
	}
}
