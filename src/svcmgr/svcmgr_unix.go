//go:build !windows

package svcmgr

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

// Detect identifies the active host service manager using init-system markers.
func Detect() (Manager, error) {
	if runtime.GOOS == "darwin" {
		return Launchd, nil
	}
	if runtime.GOOS == "freebsd" || runtime.GOOS == "openbsd" || runtime.GOOS == "netbsd" {
		return RCD, nil
	}
	if exists("/run/systemd/system") && available("systemctl") {
		return Systemd, nil
	}
	if exists("/sbin/openrc-run") && exists("/run/openrc") {
		return OpenRC, nil
	}
	if exists("/etc/runit") && available("sv") {
		return Runit, nil
	}
	if available("s6-svc") && processExists("s6-svscan") {
		return S6, nil
	}
	if exists("/etc/init.d") && (available("update-rc.d") || available("chkconfig")) {
		return SysV, nil
	}
	return "", ErrUnavailable
}

func controlCommand(manager Manager, action, service string) (string, []string, error) {
	if !validServiceName(service) {
		return "", nil, errors.New("invalid service name")
	}
	if !actionValid(action) {
		return "", nil, errors.New("service action must be start, stop, restart, or reload")
	}
	switch manager {
	case Systemd:
		return "systemctl", []string{action, service + ".service"}, nil
	case OpenRC:
		return "rc-service", []string{service, action}, nil
	case Runit:
		scanDirectory, err := runitScanDirectory()
		if err != nil {
			return "", nil, err
		}
		command := map[string]string{"start": "up", "stop": "down", "restart": "restart", "reload": "hup"}[action]
		return "sv", []string{command, filepath.Join(scanDirectory, service)}, nil
	case S6:
		scanDirectory, err := s6ScanDirectory()
		if err != nil {
			return "", nil, err
		}
		option := map[string]string{"start": "-u", "stop": "-d", "restart": "-r", "reload": "-h"}[action]
		return "s6-svc", []string{option, filepath.Join(scanDirectory, service)}, nil
	case SysV:
		return filepath.Join("/etc/init.d", service), []string{action}, nil
	case Launchd:
		target := "system/io.github.apimgr." + service
		if action == "stop" {
			return "launchctl", []string{"bootout", target}, nil
		}
		if action == "reload" {
			return "launchctl", []string{"kickstart", "-k", target}, nil
		}
		if action == "restart" {
			return "launchctl", []string{"kickstart", "-k", target}, nil
		}
		return "launchctl", []string{"kickstart", target}, nil
	case RCD:
		return filepath.Join("/usr/local/etc/rc.d", service), []string{action}, nil
	default:
		return "", nil, ErrUnavailable
	}
}

func exists(path string) bool       { _, err := os.Stat(path); return err == nil }
func available(command string) bool { _, err := exec.LookPath(command); return err == nil }
func processExists(name string) bool {
	if runtime.GOOS == "linux" {
		entries, err := os.ReadDir("/proc")
		if err != nil {
			return false
		}
		for _, entry := range entries {
			if _, err := strconv.Atoi(entry.Name()); err != nil || !entry.IsDir() {
				continue
			}
			contents, err := os.ReadFile(filepath.Join("/proc", entry.Name(), "comm"))
			if err == nil && strings.TrimSpace(string(contents)) == name {
				return true
			}
		}
		return false
	}
	return exec.Command("pgrep", "-x", name).Run() == nil
}
