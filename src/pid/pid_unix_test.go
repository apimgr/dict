//go:build !windows

package pid

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

func TestCheckRecognizesCurrentProcess(t *testing.T) {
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

func TestApplicationContainerDetection(t *testing.T) {
	for _, test := range []struct {
		name, environment, cgroup string
		marker, want              bool
	}{
		{name: "docker env", environment: "docker", want: true},
		{name: "podman marker", marker: true, want: true},
		{name: "kubernetes cgroup", cgroup: "kubepods.slice", want: true},
		{name: "system container", environment: "lxc", cgroup: "lxc", want: false},
		{name: "bare host", want: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := applicationContainerFromHints(test.environment, test.marker, test.cgroup); got != test.want {
				t.Fatalf("applicationContainerFromHints() = %t, want %t", got, test.want)
			}
		})
	}
}
