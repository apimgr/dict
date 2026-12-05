//go:build !windows

package pid

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// Check reports whether pidPath belongs to a running instance of this binary.
// Invalid, stale, and reused PID files are removed before returning.
func Check(pidPath string) (bool, int, error) {
	info, err := os.Lstat(pidPath)
	if errors.Is(err, os.ErrNotExist) {
		return false, 0, nil
	}
	if err != nil {
		return false, 0, fmt.Errorf("inspect PID file: %w", err)
	}
	if !info.Mode().IsRegular() {
		if err := os.Remove(pidPath); err != nil {
			return false, 0, fmt.Errorf("remove invalid PID file: %w", err)
		}
		return false, 0, nil
	}
	data, err := os.ReadFile(pidPath)
	if err != nil {
		return false, 0, fmt.Errorf("read PID file: %w", err)
	}
	value, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || value < 1 {
		return removeStale(pidPath)
	}
	process, err := os.FindProcess(value)
	if err != nil {
		return removeStale(pidPath)
	}
	if err := process.Signal(syscall.Signal(0)); err != nil && !errors.Is(err, syscall.EPERM) {
		return removeStale(pidPath)
	}
	if !isOwnProcess(value) {
		return removeStale(pidPath)
	}
	return true, value, nil
}

// Acquire creates a PID file and returns a cleanup function for this process.
func Acquire(pidPath string, system bool) (func() error, error) {
	return acquire(pidPath, system, IsContainer())
}

func acquire(pidPath string, system, container bool) (func() error, error) {
	if container {
		return func() error { return nil }, nil
	}
	running, existing, err := Check(pidPath)
	if err != nil {
		return nil, err
	}
	if running {
		return nil, fmt.Errorf("already running (pid %d)", existing)
	}
	mode := os.FileMode(0600)
	if system {
		mode = 0644
	}
	file, err := os.OpenFile(pidPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if errors.Is(err, os.ErrExist) {
		running, existing, checkErr := Check(pidPath)
		if checkErr != nil {
			return nil, checkErr
		}
		if running {
			return nil, fmt.Errorf("already running (pid %d)", existing)
		}
		file, err = os.OpenFile(pidPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	}
	if err != nil {
		return nil, fmt.Errorf("create PID file: %w", err)
	}
	if _, err := fmt.Fprintln(file, os.Getpid()); err != nil {
		_ = file.Close()
		_ = os.Remove(pidPath)
		return nil, fmt.Errorf("write PID file: %w", err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		_ = os.Remove(pidPath)
		return nil, fmt.Errorf("sync PID file: %w", err)
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(pidPath)
		return nil, fmt.Errorf("close PID file: %w", err)
	}
	return func() error {
		data, err := os.ReadFile(pidPath)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("read PID file during cleanup: %w", err)
		}
		if strings.TrimSpace(string(data)) != strconv.Itoa(os.Getpid()) {
			return nil
		}
		if err := os.Remove(pidPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove PID file: %w", err)
		}
		return nil
	}, nil
}

// IsContainer detects common container markers at runtime.
func IsContainer() bool {
	if os.Getenv("container") != "" || os.Getenv("CONTAINER") != "" {
		return true
	}
	for _, marker := range []string{"/.dockerenv", "/run/.containerenv"} {
		if _, err := os.Stat(marker); err == nil {
			return true
		}
	}
	contents, err := os.ReadFile("/proc/1/cgroup")
	if err == nil {
		value := strings.ToLower(string(contents))
		for _, marker := range []string{"docker", "containerd", "kubepods", "lxc", "libpod"} {
			if strings.Contains(value, marker) {
				return true
			}
		}
	}
	return false
}

// IsApplicationContainer reports Docker, Podman, and Kubernetes containers.
func IsApplicationContainer() bool {
	containerValue := strings.ToLower(os.Getenv("container") + " " + os.Getenv("CONTAINER"))
	markers := false
	for _, marker := range []string{"/.dockerenv", "/run/.containerenv"} {
		if _, err := os.Stat(marker); err == nil {
			markers = true
		}
	}
	cgroup, _ := os.ReadFile("/proc/1/cgroup")
	return applicationContainerFromHints(containerValue, markers, string(cgroup))
}

func applicationContainerFromHints(environment string, marker bool, cgroup string) bool {
	if marker {
		return true
	}
	for _, name := range []string{"docker", "podman", "kubernetes", "containerd", "kubepods", "libpod"} {
		if strings.Contains(environment, name) || strings.Contains(strings.ToLower(cgroup), name) {
			return true
		}
	}
	return false
}

func removeStale(path string) (bool, int, error) {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, 0, fmt.Errorf("remove stale PID file: %w", err)
	}
	return false, 0, nil
}

func isOwnProcess(pid int) bool {
	name, err := os.Executable()
	if err != nil {
		return false
	}
	want := filepath.Base(name)
	if exePath, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid)); err == nil {
		return filepath.Base(strings.TrimSuffix(exePath, " (deleted)")) == want
	}
	output, err := exec.Command("ps", "-p", strconv.Itoa(pid), "-o", "comm=").Output()
	if err != nil {
		return false
	}
	return filepath.Base(strings.TrimSpace(string(output))) == want
}
