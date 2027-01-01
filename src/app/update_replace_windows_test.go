//go:build windows

package app

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/apimgr/dict/src/config"
)

const (
	windowsUpdateChildModeEnv = "DICT_TEST_SERVER_UPDATE_CHILD"
	windowsUpdateDataDirEnv   = "DICT_TEST_SERVER_UPDATE_DATA_DIR"
	windowsUpdateVersion      = "1.2.4"
)

func TestWindowsUpdateAttemptChild(t *testing.T) {
	mode := os.Getenv(windowsUpdateChildModeEnv)
	if mode != "ready" && mode != "unready" {
		return
	}
	dataDirectory := os.Getenv(windowsUpdateDataDirEnv)
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	attempt, markerConsumed, restarted, err := runStartupUpdateStep(
		executable,
		config.Paths{Data: dataDirectory},
		false,
		windowsUpdateVersion,
		"",
		"stable",
	)
	if err != nil {
		t.Fatalf("run startup update step: %v", err)
	}
	if attempt != windowsUpdateVersion || !markerConsumed || restarted {
		t.Fatalf("startup update result = %q, %t, %t; want matching one-shot attempt", attempt, markerConsumed, restarted)
	}
	if mode == "ready" {
		if err := writeServerUpdateReadyMarker(dataDirectory, windowsUpdateVersion); err != nil {
			t.Fatalf("write ready marker: %v", err)
		}
	}
}

func TestWindowsPerUserUpdateHandoffWaitsForCandidateReadiness(t *testing.T) {
	dataDirectory := t.TempDir()
	updateDirectory := filepath.Join(dataDirectory, "update")
	if err := os.Mkdir(updateDirectory, 0700); err != nil {
		t.Fatal(err)
	}
	installDirectory := t.TempDir()
	currentPath := filepath.Join(installDirectory, "dict.exe")
	if err := copyWindowsUpdateTestBinary(t, currentPath); err != nil {
		t.Fatal(err)
	}
	previousPath := currentPath + ".previous"
	if err := os.WriteFile(previousPath, []byte("previous binary"), 0700); err != nil {
		t.Fatal(err)
	}
	pending := pendingServerUpdate{
		PreviousVersion: "1.2.3", AttemptedVersion: windowsUpdateVersion,
		InstallPath: currentPath, Attempt: windowsUpdateVersion,
	}
	if err := writePendingServerUpdate(currentPath+".update-pending.json", pending); err != nil {
		t.Fatal(err)
	}

	originalArgs := os.Args
	os.Args = []string{currentPath, "-test.run=^TestWindowsUpdateAttemptChild$"}
	t.Cleanup(func() { os.Args = originalArgs })
	t.Setenv(windowsUpdateChildModeEnv, "ready")
	t.Setenv(windowsUpdateDataDirEnv, dataDirectory)
	if err := restartUpdatedServerWithTimeout(currentPath, windowsUpdateVersion, dataDirectory, 10*time.Second); err != nil {
		t.Fatalf("restart updated per-user server: %v", err)
	}
	for _, path := range []string{
		filepath.Join(updateDirectory, windowsUpdateVersion+".attempt.consumed"),
		filepath.Join(updateDirectory, windowsUpdateVersion+".ready"),
		currentPath + ".update-pending.json",
		previousPath,
	} {
		if _, err := os.Lstat(path); err != nil {
			t.Errorf("expected update state at %s: %v", path, err)
		}
	}
	if err := finalizePendingServerUpdate(currentPath, dataDirectory, pending, currentStagedUpdateOwner()); err != nil {
		t.Fatalf("finalize ready per-user update: %v", err)
	}
	for _, path := range []string{
		filepath.Join(updateDirectory, windowsUpdateVersion+".ready"),
		filepath.Join(updateDirectory, windowsUpdateVersion+".attempt.consumed"),
		currentPath + ".update-pending.json",
		previousPath,
	} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Errorf("finalized update state remains at %s: %v", path, err)
		}
	}
}

func TestWindowsPerUserUpdateTimeoutCanRestorePreviousBinary(t *testing.T) {
	dataDirectory := t.TempDir()
	updateDirectory := filepath.Join(dataDirectory, "update")
	if err := os.Mkdir(updateDirectory, 0700); err != nil {
		t.Fatal(err)
	}
	installDirectory := t.TempDir()
	currentPath := filepath.Join(installDirectory, "dict.exe")
	if err := copyWindowsUpdateTestBinary(t, currentPath); err != nil {
		t.Fatal(err)
	}
	previousPath := currentPath + ".previous"
	if err := os.WriteFile(previousPath, []byte("previous binary"), 0700); err != nil {
		t.Fatal(err)
	}
	pending := pendingServerUpdate{
		PreviousVersion: "1.2.3", AttemptedVersion: windowsUpdateVersion,
		InstallPath: currentPath, Attempt: windowsUpdateVersion,
	}
	if err := writePendingServerUpdate(currentPath+".update-pending.json", pending); err != nil {
		t.Fatal(err)
	}

	originalArgs := os.Args
	os.Args = []string{currentPath, "-test.run=^TestWindowsUpdateAttemptChild$"}
	t.Cleanup(func() { os.Args = originalArgs })
	t.Setenv(windowsUpdateChildModeEnv, "unready")
	t.Setenv(windowsUpdateDataDirEnv, dataDirectory)
	if err := restartUpdatedServerWithTimeout(currentPath, windowsUpdateVersion, dataDirectory, time.Second); err == nil {
		t.Fatal("unready candidate passed the readiness wait")
	}
	if err := removeServerUpdateAttemptMarkers(dataDirectory, windowsUpdateVersion, currentStagedUpdateOwner()); err != nil {
		t.Fatalf("remove failed update attempt markers: %v", err)
	}
	if err := restorePreviousServerBinary(currentPath, previousPath); err != nil {
		t.Fatalf("restore previous per-user binary: %v", err)
	}
	if contents, err := os.ReadFile(currentPath); err != nil || string(contents) != "previous binary" {
		t.Fatalf("restored binary = %q, %v; want previous binary", contents, err)
	}
	for _, path := range []string{
		previousPath,
		currentPath + ".update-pending.json",
		filepath.Join(updateDirectory, windowsUpdateVersion+".attempt"),
		filepath.Join(updateDirectory, windowsUpdateVersion+".attempt.consumed"),
	} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Errorf("rolled-back update state remains at %s: %v", path, err)
		}
	}
}

func copyWindowsUpdateTestBinary(t *testing.T, destination string) error {
	t.Helper()
	sourcePath, err := os.Executable()
	if err != nil {
		return err
	}
	source, err := os.Open(sourcePath)
	if err != nil {
		return err
	}
	defer source.Close()
	destinationFile, err := os.OpenFile(destination, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0700)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(destinationFile, source)
	syncErr := destinationFile.Sync()
	closeErr := destinationFile.Close()
	return errors.Join(copyErr, syncErr, closeErr)
}
