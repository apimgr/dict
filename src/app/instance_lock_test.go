package app

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestInstanceLockAllowsSharedStartsAndExcludesReset(t *testing.T) {
	directory := t.TempDir()
	first, err := acquireInstanceLock(directory)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Unlock()
	second, err := acquireInstanceLock(directory)
	if err != nil {
		t.Fatalf("second shared instance lock: %v", err)
	}
	defer second.Unlock()
	if err := lockInstanceForReset(first); err == nil || err.Error() != "already running" {
		t.Fatalf("exclusive reset lock with a serving instance = %v", err)
	}
	if err := second.Unlock(); err != nil {
		t.Fatal(err)
	}
	if err := lockInstanceForReset(first); err != nil {
		t.Fatalf("exclusive reset lock after serving instance exits: %v", err)
	}
	if err := lockInstanceForServing(first); err != nil {
		t.Fatalf("downgrade exclusive reset lock: %v", err)
	}
	third, err := acquireInstanceLock(directory)
	if err != nil {
		t.Fatalf("shared lock after reset: %v", err)
	}
	if err := third.Unlock(); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(directory, "instance.lock"))
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("instance lock mode = %v, err=%v", info, err)
	}
}

func TestInstanceLockRejectsUnsafeLockPath(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating a symlink may require elevated Windows privileges")
	}
	directory := t.TempDir()
	target := filepath.Join(t.TempDir(), "outside-lock")
	if err := os.WriteFile(target, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(directory, "instance.lock")); err != nil {
		t.Fatal(err)
	}
	if _, err := acquireInstanceLock(directory); err == nil || errors.Is(err, os.ErrNotExist) {
		t.Fatalf("symlinked instance lock error = %v", err)
	}
	info, err := os.Stat(target)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("outside lock target changed: mode=%v err=%v", info, err)
	}
}
