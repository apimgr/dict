package app

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReplaceAndRestoreServerBinary(t *testing.T) {
	directory := t.TempDir()
	currentPath := filepath.Join(directory, "dict")
	protectedPath := filepath.Join(directory, ".dict-update-candidate")
	if err := os.WriteFile(currentPath, []byte("previous"), 0750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(protectedPath, []byte("candidate"), 0600); err != nil {
		t.Fatal(err)
	}
	pending := pendingServerUpdate{PreviousVersion: "1.2.3", AttemptedVersion: "1.2.4", InstallPath: currentPath, Attempt: "1.2.4"}
	previousPath, err := replaceServerBinary(currentPath, protectedPath, pending)
	if err != nil {
		t.Fatalf("replace server binary: %v", err)
	}
	if previousPath != currentPath+".previous" {
		t.Fatalf("previous path = %q, want %q", previousPath, currentPath+".previous")
	}
	if contents, err := os.ReadFile(currentPath); err != nil || string(contents) != "candidate" {
		t.Fatalf("installed contents = %q, %v; want candidate", contents, err)
	}
	if contents, err := os.ReadFile(previousPath); err != nil || string(contents) != "previous" {
		t.Fatalf("previous contents = %q, %v; want previous", contents, err)
	}
	if _, err := os.Stat(currentPath + ".update-pending.json"); err != nil {
		t.Fatalf("pending record was not retained: %v", err)
	}
	if err := restorePreviousServerBinary(currentPath, previousPath); err != nil {
		t.Fatalf("restore previous server binary: %v", err)
	}
	if contents, err := os.ReadFile(currentPath); err != nil || string(contents) != "previous" {
		t.Fatalf("restored contents = %q, %v; want previous", contents, err)
	}
	if _, err := os.Lstat(previousPath); !os.IsNotExist(err) {
		t.Fatalf("previous backup remains after restore: %v", err)
	}
	if _, err := os.Lstat(currentPath + ".update-pending.json"); !os.IsNotExist(err) {
		t.Fatalf("pending record remains after restore: %v", err)
	}
}

func TestReplaceServerBinaryRefusesExistingBackup(t *testing.T) {
	directory := t.TempDir()
	currentPath := filepath.Join(directory, "dict")
	protectedPath := filepath.Join(directory, ".dict-update-candidate")
	if err := os.WriteFile(currentPath, []byte("previous"), 0750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(protectedPath, []byte("candidate"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(currentPath+".previous", []byte("pending backup"), 0600); err != nil {
		t.Fatal(err)
	}
	pending := pendingServerUpdate{PreviousVersion: "1.2.3", AttemptedVersion: "1.2.4", InstallPath: currentPath}
	if _, err := replaceServerBinary(currentPath, protectedPath, pending); err == nil {
		t.Fatal("replacement accepted an existing pending backup")
	}
	if contents, err := os.ReadFile(currentPath); err != nil || string(contents) != "previous" {
		t.Fatalf("current contents changed after refusal: %q, %v", contents, err)
	}
	if _, err := os.Lstat(currentPath + ".update-pending.json"); !os.IsNotExist(err) {
		t.Fatalf("replacement wrote pending state before rejecting the backup: %v", err)
	}
}
