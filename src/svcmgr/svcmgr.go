// Package svcmgr provides explicit service-control operations for supported init systems.
package svcmgr

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
)

// Manager names a detected operating-system service manager.
type Manager string

type ServiceStatus struct {
	Installed    string
	State        string
	AutoStart    string
	PID          int
	FailureClass string
}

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

// ErrServiceAccountToolsUnavailable reports that a required native account tool is missing.
var ErrServiceAccountToolsUnavailable = errors.New("supported service account tools are unavailable")

// Control validates and executes one service-manager action.
func Control(ctx context.Context, manager Manager, action, service string) error {
	if !validServiceName(service) {
		return errors.New("invalid service name")
	}
	command, args, err := controlCommand(manager, action, service)
	if err != nil {
		return err
	}
	if manager == Windows {
		return controlWindowsService(ctx, action, service)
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

// ValidServiceName reports whether value is safe for an operating-system service identity.
func ValidServiceName(value string) bool {
	return validServiceName(value)
}

// Install creates and starts a system service for supported Unix init systems.
func Install(ctx context.Context, manager Manager, service, organization, executable string) error {
	return install(ctx, manager, service, organization, executable)
}

// EnsureServiceAccount creates the dedicated service group and user when absent.
func EnsureServiceAccount(ctx context.Context, service, organization string) error {
	if ctx == nil || !validServiceName(service) || !validServiceName(organization) {
		return errors.New("invalid service account request")
	}
	return ensureServiceAccount(ctx, service, organization)
}

// Remove disables a service and optionally removes its definition and data.
func Remove(ctx context.Context, manager Manager, service, organization string, uninstall bool) error {
	return remove(ctx, manager, service, organization, uninstall)
}

// DetectUserService reports the supported per-user manager when the named
// service is installed and its user manager is reachable.
func DetectUserService(ctx context.Context, service, launchdLabel string) (Manager, bool, error) {
	if ctx == nil {
		return "", false, errors.New("user service detection context is required")
	}
	if !validServiceName(service) || !validServiceName(launchdLabel) {
		return "", false, errors.New("invalid user service identity")
	}
	return detectUserService(ctx, service, launchdLabel)
}

// ControlUser executes an action against a per-user systemd or launchd job.
func ControlUser(ctx context.Context, manager Manager, action, service, launchdLabel string) error {
	if ctx == nil {
		return errors.New("user service control context is required")
	}
	if !actionValid(action) || !validServiceName(service) || !validServiceName(launchdLabel) {
		return errors.New("invalid user service action or identity")
	}
	if manager == Windows {
		return controlWindowsUserService(ctx, action, service)
	}
	command, args, err := userControlCommand(manager, action, service, launchdLabel)
	if err != nil {
		return err
	}
	if _, err := exec.LookPath(command); err != nil {
		return fmt.Errorf("user service manager command %q is unavailable: %w", command, err)
	}
	output, err := exec.CommandContext(ctx, command, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("user %s %s failed: %w: %s", manager, action, err, strings.TrimSpace(string(output)))
	}
	return nil
}

func userControlCommand(manager Manager, action, service, launchdLabel string) (string, []string, error) {
	if !validServiceName(service) {
		return "", nil, errors.New("invalid service name")
	}
	if !actionValid(action) {
		return "", nil, errors.New("service action must be start, stop, restart, or reload")
	}
	switch manager {
	case Systemd:
		return "systemctl", []string{"--user", action, service + ".service"}, nil
	case Launchd:
		target, err := launchdUserTarget(launchdLabel)
		if err != nil {
			return "", nil, err
		}
		switch action {
		case "stop":
			return "launchctl", []string{"bootout", target}, nil
		case "start":
			servicePath, err := launchdUserServicePath(launchdLabel)
			if err != nil {
				return "", nil, err
			}
			domain := target[:strings.LastIndex(target, "/")]
			return "launchctl", []string{"bootstrap", domain, servicePath}, nil
		case "restart", "reload":
			return "launchctl", []string{"kickstart", "-k", target}, nil
		default:
			return "launchctl", []string{"kickstart", target}, nil
		}
	default:
		return "", nil, ErrUnavailable
	}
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

func unknownServiceStatus(failure string) ServiceStatus {
	return ServiceStatus{Installed: "unknown", State: "unknown", AutoStart: "unknown", FailureClass: failure}
}

func notInstalledServiceStatus() ServiceStatus {
	return ServiceStatus{Installed: "not_installed", State: "stopped", AutoStart: "disabled"}
}
