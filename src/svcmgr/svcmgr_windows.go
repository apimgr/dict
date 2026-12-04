//go:build windows

package svcmgr

import "errors"

// Detect identifies the Windows Service Control Manager.
func Detect() (Manager, error) { return Windows, nil }

func controlCommand(manager Manager, action, service string) (string, []string, error) {
	if manager != Windows {
		return "", nil, ErrUnavailable
	}
	if !actionValid(action) {
		return "", nil, errors.New("service action must be start, stop, restart, or reload")
	}
	switch action {
	case "start":
		return "sc.exe", []string{"start", service}, nil
	case "stop":
		return "sc.exe", []string{"stop", service}, nil
	case "restart":
		return "sc.exe", []string{"stop", service}, nil
	case "reload":
		return "", nil, errors.New("Windows services do not support reload")
	default:
		return "", nil, ErrUnavailable
	}
}
