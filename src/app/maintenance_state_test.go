package app

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestMaintenanceStatePersistsAndClears(t *testing.T) {
	directory := t.TempDir()
	state, err := newMaintenanceState(time.Date(2026, 12, 25, 17, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	state.Attempts = 3
	state.Exhausted = true
	if err := saveMaintenanceState(directory, state); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(directory, "maintenance-state.json")
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("maintenance state mode = %o, want 600", info.Mode().Perm())
	}
	loaded, err := loadMaintenanceState(directory)
	if err != nil || loaded == nil || *loaded != state {
		t.Fatalf("loaded maintenance state = %#v, %v", loaded, err)
	}
	if err := clearMaintenanceState(directory); err != nil {
		t.Fatal(err)
	}
	if loaded, err := loadMaintenanceState(directory); err != nil || loaded != nil {
		t.Fatalf("maintenance state after clear = %#v, %v", loaded, err)
	}
}

func TestMaintenanceStateRejectsSymlinkAndInvalidData(t *testing.T) {
	directory := t.TempDir()
	target := filepath.Join(t.TempDir(), "outside.json")
	if err := os.WriteFile(target, []byte(`{"reason":"database_unavailable","since":"2026-12-25T17:00:00Z"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(directory, "maintenance-state.json")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if _, err := loadMaintenanceState(directory); err == nil {
		t.Fatal("symlinked maintenance state was accepted")
	}
	state, err := newMaintenanceState(time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if err := saveMaintenanceState(directory, state); err == nil {
		t.Fatal("save replaced a symlinked maintenance state")
	}
	if err := clearMaintenanceState(directory); err == nil {
		t.Fatal("clear removed a symlinked maintenance state")
	}
}

func TestMaintenanceStateRejectsInvalidTimestamp(t *testing.T) {
	state, err := newMaintenanceState(time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	state.Since = "not-a-time"
	if err := saveMaintenanceState(t.TempDir(), state); err == nil {
		t.Fatal("invalid maintenance state timestamp was accepted")
	}
}

func TestMaintenanceStateUsesUUIDV7AndRejectsTerminalPhaseWithoutRecovery(t *testing.T) {
	state, err := newMaintenanceState(time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if !validMaintenanceEpisodeID(state.EpisodeID) || state.Phase != "open" {
		t.Fatalf("new maintenance episode = %#v", state)
	}
	state.Phase = "notification_attempted"
	if err := saveMaintenanceState(t.TempDir(), state); err == nil {
		t.Fatal("terminal maintenance phase without recovery metadata was accepted")
	}
}
