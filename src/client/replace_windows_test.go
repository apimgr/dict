//go:build windows

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReplaceCLIFilePreservesRunningImageUntilRestartCleanup(t *testing.T) {
	directory := t.TempDir()
	executable := filepath.Join(directory, "dict-cli.exe")
	newPath := filepath.Join(directory, ".dict-cli.exe.new")
	previousPath := executable + ".old"
	if err := os.WriteFile(executable, []byte("old"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(newPath, []byte("new"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := replaceCLIFile(newPath, executable); err != nil {
		t.Fatal(err)
	}
	installed, err := os.ReadFile(executable)
	if err != nil || string(installed) != "new" {
		t.Fatalf("installed binary = %q, err = %v", installed, err)
	}
	previous, err := os.ReadFile(previousPath)
	if err != nil || string(previous) != "old" {
		t.Fatalf("previous binary = %q, err = %v", previous, err)
	}
	if err := os.Remove(previousPath); err != nil {
		t.Fatal(err)
	}
}
