package pid

import (
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
)

func TestCheckRecognizesCurrentProcess(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows process state is owned by the service manager")
	}
	path := filepath.Join(t.TempDir(), "dict.pid")
	if err := os.WriteFile(path, []byte(strconv.Itoa(os.Getpid())+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	running, foundPID, err := Check(path)
	if err != nil {
		t.Fatal(err)
	}
	if !running || foundPID != os.Getpid() {
		t.Fatalf("Check() = (%v, %d), want current process %d", running, foundPID, os.Getpid())
	}
}

func TestCheckRemovesCorruptPIDFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dict.pid")
	if err := os.WriteFile(path, []byte("not-a-pid\n"), 0600); err != nil {
		t.Fatal(err)
	}
	running, foundPID, err := Check(path)
	if err != nil {
		t.Fatal(err)
	}
	if running || foundPID != 0 {
		t.Fatalf("Check() = (%v, %d), want no process", running, foundPID)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("corrupt PID file still exists: %v", err)
	}
}

func TestAcquireWritesRejectsDuplicateAndCleansPIDFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows process state is owned by the service manager")
	}
	path := filepath.Join(t.TempDir(), "dict.pid")
	cleanup, err := acquire(path, false, false)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("user PID file mode = %04o, want 0600", info.Mode().Perm())
	}
	if _, err := acquire(path, false, false); err == nil {
		t.Fatal("second instance was not rejected")
	}
	if err := cleanup(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("PID file remains after cleanup: %v", err)
	}
}

func TestAcquireSkipsContainers(t *testing.T) {
	if !IsContainer() {
		t.Skip("test is running outside a detected container")
	}
	path := filepath.Join(t.TempDir(), "dict.pid")
	cleanup, err := Acquire(path, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := cleanup(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("container PID file exists: %v", err)
	}
}
