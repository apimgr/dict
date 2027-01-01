//go:build !windows

package svcmgr

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

func detectUserService(ctx context.Context, service, launchdLabel string) (Manager, bool, error) {
	switch runtime.GOOS {
	case "linux":
		if !available("systemctl") {
			return "", false, nil
		}
		command, args, err := userServiceProbeCommand(Systemd, service, launchdLabel)
		if err != nil {
			return "", false, err
		}
		output, err := exec.CommandContext(ctx, command, args...).Output()
		if err != nil {
			if ctx.Err() != nil {
				return "", false, ctx.Err()
			}
			return "", false, nil
		}
		return Systemd, strings.TrimSpace(string(output)) == "loaded", nil
	case "darwin":
		if !available("launchctl") {
			return "", false, nil
		}
		command, args, err := userServiceProbeCommand(Launchd, service, launchdLabel)
		if err != nil {
			return "", false, err
		}
		if err := exec.CommandContext(ctx, command, args...).Run(); err != nil {
			if ctx.Err() != nil {
				return "", false, ctx.Err()
			}
			return "", false, nil
		}
		return Launchd, true, nil
	default:
		return "", false, nil
	}
}

func launchdUserTarget(label string) (string, error) {
	uid := os.Getuid()
	if uid < 0 {
		return "", errors.New("launchd user identity is unavailable")
	}
	return fmt.Sprintf("gui/%d/%s", uid, label), nil
}

func launchdUserServicePath(label string) (string, error) {
	home, err := os.UserHomeDir()
	if err != nil || !filepath.IsAbs(home) {
		return "", errors.New("launchd user service home directory is unavailable")
	}
	return filepath.Join(home, "Library", "LaunchAgents", label+".plist"), nil
}

func userServiceProbeCommand(manager Manager, service, launchdLabel string) (string, []string, error) {
	switch manager {
	case Systemd:
		return "systemctl", []string{"--user", "show", service + ".service", "--property=LoadState", "--value"}, nil
	case Launchd:
		target, err := launchdUserTarget(launchdLabel)
		if err != nil {
			return "", nil, err
		}
		return "launchctl", []string{"print", target}, nil
	default:
		return "", nil, errors.New("unsupported user service manager")
	}
}
