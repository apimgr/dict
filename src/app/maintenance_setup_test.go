package app

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/apimgr/dict/src/config"
)

func TestSetupMaintenanceFirstRunCreatesOnlyMissingServerConfig(t *testing.T) {
	configDirectory := t.TempDir()
	var output bytes.Buffer
	cfg := config.ServerConfig{Paths: config.Paths{Config: configDirectory, Data: filepath.Join(t.TempDir(), "data")}, Language: "en"}
	err := runSetupMaintenanceWith(cfg, false, strings.NewReader(""), &output, func() (bool, error) {
		return true, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !serverConfigExists(configDirectory) {
		t.Fatal("first-run setup did not create server.yml")
	}
	if _, err := os.Lstat(filepath.Join(configDirectory, "secrets.yml")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("setup touched secrets.yml: %v", err)
	}
	if !strings.Contains(output.String(), "First-run configuration created") {
		t.Fatalf("setup output = %q", output.String())
	}
}

func TestSetupMaintenanceRejectsCompletedSetupForNonRoot(t *testing.T) {
	configDirectory := t.TempDir()
	if _, err := config.CreateServerConfigIfMissing(configDirectory, 80); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(configDirectory, "server.yml")
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	cfg := config.ServerConfig{Paths: config.Paths{Config: configDirectory}, Language: "en"}
	err = runSetupMaintenanceWith(cfg, false, strings.NewReader(""), &output, func() (bool, error) {
		return false, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "Setup complete. Edit server.yml directly and restart the server.") {
		t.Fatalf("setup rejection output = %q", output.String())
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("setup changed the existing server.yml")
	}
}

func TestSetupMaintenanceRootRecoveryDoesNotWriteWhenDatabaseInspectionFails(t *testing.T) {
	configDirectory := t.TempDir()
	var output bytes.Buffer
	cfg := config.ServerConfig{Paths: config.Paths{Config: configDirectory}, Language: "en"}
	err := runSetupMaintenanceWith(cfg, true, strings.NewReader("yes\n"), &output, func() (bool, error) {
		return false, errors.New("database unavailable")
	})
	if err != nil {
		t.Fatal(err)
	}
	if serverConfigExists(configDirectory) {
		t.Fatal("root recovery created a config after database inspection failed")
	}
	if !strings.Contains(output.String(), "configured database could not be inspected") {
		t.Fatalf("root recovery output = %q", output.String())
	}
}

func TestSetupConfirmationRequiresExactYesAndInteractiveInput(t *testing.T) {
	for _, test := range []struct {
		name        string
		answer      string
		interactive bool
		want        bool
	}{
		{name: "affirmative", answer: "yes\n", interactive: true, want: true},
		{name: "case insensitive", answer: "YES\n", interactive: true, want: true},
		{name: "other answer", answer: "y\n", interactive: true},
		{name: "noninteractive", answer: "yes\n"},
	} {
		t.Run(test.name, func(t *testing.T) {
			var output bytes.Buffer
			got := confirmSetupCreationWith(strings.NewReader(test.answer), &output, "en", test.interactive)
			if got != test.want {
				t.Fatalf("confirmation = %t, want %t", got, test.want)
			}
		})
	}
}
