//go:build !windows

package svcmgr

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

func isElevated() bool { return os.Geteuid() == 0 }

func canInstallSystemService(manager Manager, service string) bool {
	if !isElevated() {
		return false
	}
	definitionDirectory := ""
	switch manager {
	case Systemd:
		definitionDirectory = "/etc/systemd/system"
	case OpenRC, SysV:
		definitionDirectory = "/etc/init.d"
	case Runit:
		definitionDirectory = "/etc/sv"
	case S6:
		definitionDirectory = "/etc/s6/sv"
	case RCD:
		definitionDirectory = "/usr/local/etc/rc.d"
	case Launchd:
		definitionDirectory = "/Library/LaunchDaemons"
	default:
		return false
	}
	if !writableInstallDirectory(definitionDirectory) {
		return false
	}
	if account, err := user.Lookup(service); err == nil {
		paths, pathErr := pathsForSystemService(manager, "apimgr", service)
		return pathErr == nil && validateExistingServiceAccount(account, service, paths.data) == nil
	}
	switch manager {
	case Systemd:
		return available("systemctl")
	case OpenRC:
		return available("rc-update") && available("rc-service")
	case SysV:
		return available("update-rc.d") || available("chkconfig")
	case Runit:
		_, err := runitScanDirectory()
		return err == nil && available("sv")
	case S6:
		_, err := s6ScanDirectory()
		return err == nil && available("s6-svc") && available("s6-svscanctl")
	case RCD:
		return true
	case Launchd:
		return available("launchctl")
	default:
		return false
	}
}

func writableInstallDirectory(path string) bool {
	for current := filepath.Clean(path); ; current = filepath.Dir(current) {
		info, err := os.Lstat(current)
		if err == nil {
			return info.IsDir() && info.Mode()&os.ModeSymlink == 0 && unix.Access(current, unix.W_OK) == nil
		}
		if !errors.Is(err, os.ErrNotExist) || current == filepath.Dir(current) {
			return false
		}
	}
}

func ensureDirectory(path string, mode os.FileMode, uid, gid int) error {
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return fmt.Errorf("service directory is not a real directory: %s", path)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.MkdirAll(path, mode); err != nil {
		return err
	}
	if err := os.Chmod(path, mode); err != nil {
		return err
	}
	if uid >= 0 && gid >= 0 {
		if err := os.Chown(path, uid, gid); err != nil {
			return err
		}
	}
	return nil
}

func installUserService(ctx context.Context, manager Manager, service, organization, executable string) (bool, error) {
	if ctx == nil || !validServiceName(service) || !validServiceName(organization) {
		return false, errors.New("invalid user service installation request")
	}
	resolved, err := filepath.EvalSymlinks(executable)
	if err != nil {
		return false, fmt.Errorf("resolve server executable: %w", err)
	}
	resolved, err = filepath.Abs(resolved)
	if err != nil {
		return false, fmt.Errorf("resolve server executable path: %w", err)
	}
	switch {
	case runtime.GOOS == "linux" && manager == Systemd:
		return true, installSystemdUser(ctx, service, organization, resolved)
	case runtime.GOOS == "darwin" && manager == Launchd:
		return true, installLaunchdUser(ctx, service, organization, resolved)
	default:
		return false, nil
	}
}

func installSystemdUser(ctx context.Context, service, organization, executable string) error {
	home, err := os.UserHomeDir()
	if err != nil || !filepath.IsAbs(home) {
		return errors.New("user service home directory is unavailable")
	}
	unitDirectory := filepath.Join(home, ".config", "systemd", "user")
	dataDirectory := filepath.Join(home, ".local", "share", organization, service)
	logDirectory := filepath.Join(home, ".local", "log", organization, service)
	for _, path := range []string{unitDirectory, dataDirectory, filepath.Join(home, ".cache", organization, service), logDirectory} {
		if err := ensureDirectory(path, 0700, -1, -1); err != nil {
			return fmt.Errorf("create user service directory %s: %w", path, err)
		}
	}
	contents := fmt.Sprintf("[Unit]\nDescription=%s user service\nAfter=default.target\n\n[Service]\nType=simple\nExecStart=%s\nRestart=on-failure\nRestartSec=5\nEnvironment=\"HOME=%s\"\nStandardOutput=append:%s\nStandardError=append:%s\n\n[Install]\nWantedBy=default.target\n",
		service, quoteSystemd(executable), systemdEscape(home), systemdEscape(filepath.Join(logDirectory, "server.log")), systemdEscape(filepath.Join(logDirectory, "error.log")))
	unitPath := filepath.Join(unitDirectory, service+".service")
	if err := writeServiceFile(unitPath, contents, false); err != nil {
		return err
	}
	for _, args := range [][]string{{"--user", "daemon-reload"}, {"--user", "enable", service + ".service"}, {"--user", "start", service + ".service"}} {
		if err := runServiceCommand(ctx, "systemctl", args...); err != nil {
			return err
		}
	}
	return nil
}

func installLaunchdUser(ctx context.Context, service, organization, executable string) error {
	label := "io.github." + organization + "." + service
	path, err := launchdUserServicePath(label)
	if err != nil {
		return err
	}
	home, err := os.UserHomeDir()
	if err != nil || !filepath.IsAbs(home) {
		return errors.New("user service home directory is unavailable")
	}
	dataDirectory := filepath.Join(home, "Library", "Application Support", organization, service)
	logDirectory := filepath.Join(home, "Library", "Logs", organization, service)
	for _, directory := range []string{filepath.Dir(path), dataDirectory, filepath.Join(home, "Library", "Caches", organization, service), logDirectory} {
		if err := ensureDirectory(directory, 0700, -1, -1); err != nil {
			return fmt.Errorf("create user service directory %s: %w", directory, err)
		}
	}
	contents := fmt.Sprintf("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\"><dict><key>Label</key><string>%s</string><key>ProgramArguments</key><array><string>%s</string></array><key>EnvironmentVariables</key><dict><key>HOME</key><string>%s</string></dict><key>RunAtLoad</key><true/><key>KeepAlive</key><true/><key>StandardOutPath</key><string>%s</string><key>StandardErrorPath</key><string>%s</string></dict></plist>\n",
		xmlEscape(label), xmlEscape(executable), xmlEscape(home), xmlEscape(filepath.Join(logDirectory, "server.log")), xmlEscape(filepath.Join(logDirectory, "error.log")))
	if err := writeServiceFile(path, contents, false); err != nil {
		return err
	}
	return runServiceCommand(ctx, "launchctl", "load", path)
}

func removeUserService(ctx context.Context, manager Manager, service, organization, launchdLabel string, uninstall bool) error {
	switch manager {
	case Systemd:
		home, err := os.UserHomeDir()
		if err != nil {
			return err
		}
		if err := runServiceCommand(ctx, "systemctl", "--user", "stop", service+".service"); err != nil && !serviceMissing(err) {
			return err
		}
		if uninstall {
			if err := runServiceCommand(ctx, "systemctl", "--user", "disable", service+".service"); err != nil && !serviceMissing(err) {
				return err
			}
			path := filepath.Join(home, ".config", "systemd", "user", service+".service")
			if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			if err := runServiceCommand(ctx, "systemctl", "--user", "daemon-reload"); err != nil {
				return err
			}
			return removeUserServiceData(Systemd, organization, service)
		}
		return runServiceCommand(ctx, "systemctl", "--user", "disable", service+".service")
	}
	if manager == Launchd {
		path, err := launchdUserServicePath(launchdLabel)
		if err != nil {
			return err
		}
		target, err := launchdUserTarget(launchdLabel)
		if err != nil {
			return err
		}
		if err := runServiceCommand(ctx, "launchctl", "bootout", target); err != nil && !serviceMissing(err) {
			return err
		}
		if uninstall {
			if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			return removeUserServiceData(Launchd, organization, service)
		}
		return nil
	}
	return ErrUnavailable
}

func removeUserServiceData(manager Manager, organization, service string) error {
	home, err := os.UserHomeDir()
	if err != nil || !filepath.IsAbs(home) {
		return errors.New("user service home directory is unavailable")
	}
	var paths []string
	switch manager {
	case Systemd:
		paths = []string{
			filepath.Join(home, ".config", organization, service),
			filepath.Join(home, ".local", "share", organization, service),
			filepath.Join(home, ".cache", organization, service),
			filepath.Join(home, ".local", "log", organization, service),
			filepath.Join(home, ".local", "share", "Backups", organization, service),
		}
	case Launchd:
		paths = []string{
			filepath.Join(home, "Library", "Application Support", organization, service),
			filepath.Join(home, "Library", "Caches", organization, service),
			filepath.Join(home, "Library", "Logs", organization, service),
			filepath.Join(home, "Library", "Backups", organization, service),
		}
	default:
		return ErrUnavailable
	}
	for _, path := range paths {
		if err := os.RemoveAll(path); err != nil {
			return fmt.Errorf("remove user service data %s: %w", path, err)
		}
	}
	return nil
}

func runitScanDirectory() (string, error) {
	if runtime.GOOS != "linux" {
		return "", errors.New("runit service scanning is only available on Linux")
	}
	if path := supervisedScanDirectory("runsvdir"); path != "" {
		return path, nil
	}
	for _, path := range []string{"/var/service", "/etc/service", "/service"} {
		if info, err := os.Stat(path); err == nil && info.IsDir() {
			resolved, resolveErr := filepath.EvalSymlinks(path)
			if resolveErr != nil {
				return "", resolveErr
			}
			return resolved, nil
		}
	}
	return "", errors.New("runit scan directory is unavailable")
}

func s6ScanDirectory() (string, error) {
	if runtime.GOOS != "linux" {
		return "", errors.New("s6 service scanning is only available on Linux")
	}
	if path := supervisedScanDirectory("s6-svscan"); path != "" {
		return path, nil
	}
	path := "/run/service"
	if info, err := os.Stat(path); err != nil || !info.IsDir() {
		return "", errors.New("s6 scan directory is unavailable")
	}
	return filepath.EvalSymlinks(path)
}

func supervisedScanDirectory(process string) string {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return ""
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		if _, err := strconv.Atoi(entry.Name()); err != nil {
			continue
		}
		base := filepath.Join("/proc", entry.Name())
		name, err := os.ReadFile(filepath.Join(base, "comm"))
		if err != nil || strings.TrimSpace(string(name)) != process {
			continue
		}
		contents, err := os.ReadFile(filepath.Join(base, "cmdline"))
		if err != nil {
			continue
		}
		arguments := strings.Split(strings.TrimRight(string(contents), "\x00"), "\x00")
		for _, argument := range arguments[1:] {
			if argument == "" || strings.HasPrefix(argument, "-") {
				continue
			}
			if filepath.IsAbs(argument) {
				if info, err := os.Stat(argument); err == nil && info.IsDir() {
					return filepath.Clean(argument)
				}
			}
			break
		}
	}
	return ""
}

func enableServiceLink(source, link string) error {
	if !filepath.IsAbs(source) || !filepath.IsAbs(link) {
		return errors.New("service links must use absolute paths")
	}
	if info, err := os.Lstat(link); err == nil {
		if info.Mode()&os.ModeSymlink == 0 {
			return fmt.Errorf("service scan path is occupied: %s", link)
		}
		current, err := filepath.EvalSymlinks(link)
		if err != nil || current != source {
			return fmt.Errorf("service scan link points to a different service: %s", link)
		}
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return os.Symlink(source, link)
}

func removeServiceLink(link, source string) error {
	info, err := os.Lstat(link)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink == 0 {
		return fmt.Errorf("service scan path is not a symlink: %s", link)
	}
	current, err := filepath.EvalSymlinks(link)
	if err != nil || current != source {
		return fmt.Errorf("service scan link points to a different service: %s", link)
	}
	return os.Remove(link)
}

func waitForServiceControl(path string) error {
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() {
			return nil
		}
		time.Sleep(250 * time.Millisecond)
	}
	return fmt.Errorf("service supervisor did not create %s within 10 seconds", path)
}

func enableSysVService(ctx context.Context, service string) error {
	if _, err := exec.LookPath("update-rc.d"); err == nil {
		return runServiceCommand(ctx, "update-rc.d", service, "defaults")
	}
	if _, err := exec.LookPath("chkconfig"); err == nil {
		if err := runServiceCommand(ctx, "chkconfig", "--add", service); err != nil && !serviceMissing(err) {
			return err
		}
		return runServiceCommand(ctx, "chkconfig", service, "on")
	}
	return errors.New("SysV service enable tool is unavailable")
}

func disableSysVService(ctx context.Context, service string) error {
	if _, err := exec.LookPath("update-rc.d"); err == nil {
		return runServiceCommand(ctx, "update-rc.d", "-f", service, "remove")
	}
	if _, err := exec.LookPath("chkconfig"); err == nil {
		if err := runServiceCommand(ctx, "chkconfig", service, "off"); err != nil && !serviceMissing(err) {
			return err
		}
		return runServiceCommand(ctx, "chkconfig", "--del", service)
	}
	return errors.New("SysV service disable tool is unavailable")
}

func setBSDServiceEnabled(service string, enabled bool) error {
	path := "/etc/rc.conf"
	contents, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	value := "NO"
	if enabled {
		value = "YES"
	}
	updated := updateRCConf(string(contents), service+"_enable", value)
	return writeServiceFile(path, updated, false)
}

func updateRCConf(contents, key, value string) string {
	scanner := bufio.NewScanner(strings.NewReader(contents))
	lines := make([]string, 0)
	replaced := false
	for scanner.Scan() {
		line := scanner.Text()
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, key+"=") {
			if !replaced {
				lines = append(lines, key+"=\""+value+"\"")
				replaced = true
			}
			continue
		}
		lines = append(lines, line)
	}
	if !replaced {
		lines = append(lines, key+"=\""+value+"\"")
	}
	return strings.Join(lines, "\n") + "\n"
}
