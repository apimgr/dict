package pid

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestAcquireSkipsContainers(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows process state is owned by the service manager")
	}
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
