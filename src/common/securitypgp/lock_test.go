package securitypgp

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestAcquireSerializesAcrossCallersAndHonorsCancellation(t *testing.T) {
	directory := t.TempDir()
	if err := os.Chmod(directory, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(directory, "pgp.lock")
	release, err := Acquire(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 || !info.Mode().IsRegular() {
		t.Fatalf("lock file mode = %v, want regular 0600", info.Mode())
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if _, err := Acquire(ctx, path); err == nil {
		t.Fatal("second acquisition succeeded while the first lock was held")
	}
	if err := release(); err != nil {
		t.Fatal(err)
	}
	secondRelease, err := Acquire(context.Background(), path)
	if err != nil {
		t.Fatalf("acquire after release: %v", err)
	}
	if err := secondRelease(); err != nil {
		t.Fatal(err)
	}
}

func TestAcquireRejectsSymlinkAndNonPrivateDirectory(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "pgp.lock")
	if err := os.Symlink(filepath.Join(directory, "target"), path); err != nil {
		t.Skipf("symlink creation unavailable: %v", err)
	}
	if _, err := Acquire(context.Background(), path); err == nil {
		t.Fatal("symlinked lock path was accepted")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(directory, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := Acquire(context.Background(), path); err == nil {
		t.Fatal("non-private lock directory was accepted")
	}
}
