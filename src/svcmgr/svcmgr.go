// Package svcmgr provides explicit service-control operations for supported init systems.
package svcmgr

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// Manager names a detected operating-system service manager.
type Manager string

const (
	Systemd Manager = "systemd"
	OpenRC  Manager = "openrc"
	Runit   Manager = "runit"
	S6      Manager = "s6"
	SysV    Manager = "sysv"
	Launchd Manager = "launchd"
	RCD     Manager = "rc.d"
	Windows Manager = "windows"
)

var ErrUnavailable = errors.New("no supported service manager is available")

// Control validates and executes one service-manager action.
func Control(ctx context.Context, manager Manager, action, service string) error {
	if service == "" {
		service = "dict"
	}
	if !validServiceName(service) {
		return errors.New("invalid service name")
	}
	command, args, err := controlCommand(manager, action, service)
	if err != nil {
		return err
	}
	if manager == Windows && action == "restart" {
		return restartWindowsService(ctx, service)
	}
	if _, err := exec.LookPath(command); err != nil {
		return fmt.Errorf("service manager command %q is unavailable: %w", command, err)
	}
	output, err := exec.CommandContext(ctx, command, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s failed: %w: %s", manager, action, err, strings.TrimSpace(string(output)))
	}
	return nil
}

func restartWindowsService(ctx context.Context, service string) error {
	if err := runWindowsCommand(ctx, "stop", service); err != nil {
		return err
	}
	deadline := time.NewTimer(30 * time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for {
		query := exec.CommandContext(ctx, "sc.exe", "query", service)
		output, err := query.CombinedOutput()
		if err != nil {
			return fmt.Errorf("query Windows service state: %w: %s", err, strings.TrimSpace(string(output)))
		}
		if strings.Contains(string(output), "STOPPED") {
			return runWindowsCommand(ctx, "start", service)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline.C:
			return errors.New("timed out waiting for Windows service to stop")
		case <-ticker.C:
		}
	}
}

func runWindowsCommand(ctx context.Context, action, service string) error {
	output, err := exec.CommandContext(ctx, "sc.exe", action, service).CombinedOutput()
	if err != nil {
		return fmt.Errorf("windows service %s failed: %w: %s", action, err, strings.TrimSpace(string(output)))
	}
	return nil
}

func validServiceName(value string) bool {
	if value == "" || len(value) > 128 {
		return false
	}
	for _, r := range value {
		valid := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.'
		if !valid {
			return false
		}
	}
	return true
}

func actionValid(action string) bool {
	switch action {
	case "start", "stop", "restart", "reload":
		return true
	default:
		return false
	}
}
