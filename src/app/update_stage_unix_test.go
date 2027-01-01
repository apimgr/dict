//go:build !windows

package app

import (
	"os"
	"path/filepath"
	"testing"
)

func TestStagedUpdateOpensRejectSymlinkedDirectoryAndLeaves(t *testing.T) {
	root := t.TempDir()
	actualDirectory := filepath.Join(root, "actual-update")
	if err := os.Mkdir(actualDirectory, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(actualDirectory, filepath.Join(root, "update")); err != nil {
		t.Fatal(err)
	}
	owner := currentStagedUpdateOwner()
	if directory, err := openStagedUpdateDirectory(filepath.Join(root, "update"), owner); err == nil {
		_ = directory.Close()
		t.Fatal("opened a symlinked staged update directory")
	}
	directory, err := openStagedUpdateDirectory(actualDirectory, owner)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := directory.Close(); err != nil {
			t.Errorf("close staged update directory: %v", err)
		}
	}()
	if err := os.WriteFile(filepath.Join(actualDirectory, "dict.new"), []byte("candidate"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("dict.new", filepath.Join(actualDirectory, "dict.new.version")); err != nil {
		t.Fatal(err)
	}
	if file, err := openStagedUpdateFile(directory, "dict.new.version", owner, 64); err == nil {
		_ = file.Close()
		t.Fatal("opened a symlinked staged update file")
	}
}
