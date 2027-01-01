//go:build windows

package svcmgr

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

func isElevated() bool { return windows.GetCurrentProcessToken().IsElevated() }

func installUserService(ctx context.Context, manager Manager, service, organization, executable string) (bool, error) {
	if manager != Windows {
		return false, nil
	}
	if ctx == nil || !validServiceName(service) || !validServiceName(organization) {
		return true, errors.New("invalid Windows user service installation request")
	}
	resolved, err := filepath.EvalSymlinks(executable)
	if err != nil {
		return true, fmt.Errorf("resolve server executable: %w", err)
	}
	resolved, err = filepath.Abs(resolved)
	if err != nil {
		return true, fmt.Errorf("resolve server executable path: %w", err)
	}
	info, err := os.Stat(resolved)
	if err != nil || !info.Mode().IsRegular() {
		return true, errors.New("server executable is unavailable or is not a regular file")
	}
	args := userTaskCreateArgs(service, resolved, false)
	if existing, err := exec.CommandContext(ctx, "schtasks.exe", "/Query", "/TN", service, "/XML").Output(); err == nil {
		if !scheduledTaskMatches(existing, resolved) {
			return true, errors.New("a different task already uses the service task name")
		}
		args = userTaskCreateArgs(service, resolved, true)
	}
	if err := runTaskCommand(ctx, "schtasks.exe", args...); err != nil {
		return true, fmt.Errorf("create per-user logon task: %w", err)
	}
	return true, nil
}

func detectUserService(ctx context.Context, service, _ string) (Manager, bool, error) {
	output, err := exec.CommandContext(ctx, "schtasks.exe", "/Query", "/TN", service, "/XML").Output()
	if err != nil {
		if ctx.Err() != nil {
			return "", false, ctx.Err()
		}
		return "", false, nil
	}
	executable, err := os.Executable()
	if err != nil {
		return "", false, fmt.Errorf("resolve current server executable: %w", err)
	}
	resolved, err := filepath.EvalSymlinks(executable)
	if err != nil {
		return "", false, fmt.Errorf("resolve current server executable: %w", err)
	}
	resolved, err = filepath.Abs(resolved)
	if err != nil || !scheduledTaskMatches(output, resolved) {
		return "", false, nil
	}
	return Windows, true, nil
}

func removeUserService(ctx context.Context, manager Manager, service, organization, _ string, uninstall bool) error {
	if manager != Windows {
		return ErrUnavailable
	}
	if uninstall {
		paths, err := windowsUserServiceDirectories(os.Getenv("APPDATA"), os.Getenv("LOCALAPPDATA"), organization, service)
		if err != nil {
			return err
		}
		if err := runTaskCommand(ctx, "schtasks.exe", "/End", "/TN", service); err != nil && !taskNotRunning(err) {
			return err
		}
		if err := runTaskCommand(ctx, "schtasks.exe", "/Delete", "/TN", service, "/F"); err != nil {
			return err
		}
		for _, path := range paths {
			if err := os.RemoveAll(path); err != nil {
				return fmt.Errorf("remove user service data %s: %w", path, err)
			}
		}
		return nil
	}
	return runTaskCommand(ctx, "schtasks.exe", "/Change", "/TN", service, "/Disable")
}

func windowsUserServiceDirectories(appData, localAppData, organization, service string) ([]string, error) {
	if !filepath.IsAbs(appData) || !filepath.IsAbs(localAppData) || !validServiceName(organization) || !validServiceName(service) {
		return nil, errors.New("invalid Windows user service directory request")
	}
	return []string{
		filepath.Join(appData, organization, service),
		filepath.Join(localAppData, organization, service),
		filepath.Join(localAppData, "Backups", organization, service),
	}, nil
}

func controlWindowsUserService(ctx context.Context, action, service string) error {
	if action == "restart" {
		command, args, err := windowsUserControlCommand("stop", service)
		if err != nil {
			return err
		}
		if err := runTaskCommand(ctx, command, args...); err != nil && !taskNotRunning(err) {
			return err
		}
		command, args, err = windowsUserControlCommand("start", service)
		if err != nil {
			return err
		}
		return runTaskCommand(ctx, command, args...)
	}
	command, args, err := windowsUserControlCommand(action, service)
	if err != nil {
		return err
	}
	return runTaskCommand(ctx, command, args...)
}

func windowsUserControlCommand(action, service string) (string, []string, error) {
	switch action {
	case "start":
		return "schtasks.exe", []string{"/Run", "/TN", service}, nil
	case "stop":
		return "schtasks.exe", []string{"/End", "/TN", service}, nil
	case "reload":
		return "", nil, errors.New("Windows user tasks do not support reload")
	default:
		return "", nil, errors.New("unsupported Windows user service action")
	}
}

func runTaskCommand(ctx context.Context, command string, args ...string) error {
	if ctx == nil {
		return errors.New("task scheduler context is required")
	}
	output, err := exec.CommandContext(ctx, command, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s failed: %w: %s", command, err, strings.TrimSpace(string(output)))
	}
	return nil
}

func taskRunCommand(executable string) string {
	return `"` + strings.ReplaceAll(executable, `"`, `\"`) + `"`
}

func userTaskCreateArgs(service, executable string, replace bool) []string {
	args := []string{"/Create", "/TN", service, "/SC", "ONLOGON", "/TR", taskRunCommand(executable)}
	if replace {
		args = append(args, "/F")
	}
	return args
}

func scheduledTaskMatches(contents []byte, executable string) bool {
	var task struct {
		Actions struct {
			Exec struct {
				Command string `xml:"Command"`
			} `xml:"Exec"`
		} `xml:"Actions"`
	}
	if err := xml.Unmarshal(contents, &task); err != nil || task.Actions.Exec.Command == "" {
		return false
	}
	command := strings.Trim(task.Actions.Exec.Command, `"`)
	return strings.EqualFold(filepath.Clean(command), filepath.Clean(executable))
}

func taskNotRunning(err error) bool {
	return strings.Contains(strings.ToLower(err.Error()), "not currently running")
}

func launchdUserTarget(string) (string, error) {
	return "", errors.New("launchd user service is unavailable on Windows")
}

func launchdUserServicePath(string) (string, error) {
	return "", errors.New("launchd user service is unavailable on Windows")
}

func userServiceProbeCommand(Manager, string, string) (string, []string, error) {
	return "", nil, errors.New("per-user service manager is unavailable on Windows")
}
