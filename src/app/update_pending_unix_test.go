//go:build !windows

package app

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReadPendingServerUpdateRejectsSymlinkAndLooseMode(t *testing.T) {
	directory := t.TempDir()
	realPath := filepath.Join(directory, "real.json")
	record := pendingServerUpdate{PreviousVersion: "1.2.3", AttemptedVersion: "1.2.4", InstallPath: filepath.Join(directory, "dict")}
	if err := writePendingServerUpdate(realPath, record); err != nil {
		t.Fatal(err)
	}
	symlinkPath := filepath.Join(directory, "pending.json")
	if err := os.Symlink(realPath, symlinkPath); err != nil {
		t.Fatal(err)
	}
	if _, err := readPendingServerUpdate(symlinkPath, currentStagedUpdateOwner()); err == nil {
		t.Fatal("opened a symlinked pending update record")
	}
	if err := os.Chmod(realPath, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := readPendingServerUpdate(realPath, currentStagedUpdateOwner()); err == nil {
		t.Fatal("opened a pending update record with a loose mode")
	}
}
