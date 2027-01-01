//go:build windows

package svcmgr

import "errors"

import (
	"context"
	"fmt"
	"time"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// Detect identifies the Windows Service Control Manager.
func Detect() (Manager, error) { return Windows, nil }

func controlCommand(manager Manager, action, service string) (string, []string, error) {
	if manager != Windows {
		return "", nil, ErrUnavailable
	}
	if !validServiceName(service) {
		return "", nil, errors.New("invalid service name")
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

func controlWindowsService(ctx context.Context, action, serviceName string) error {
	if ctx == nil {
		return errors.New("Windows service control context is required")
	}
	manager, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect to Windows Service Control Manager: %w", err)
	}
	defer manager.Disconnect()
	service, err := manager.OpenService(serviceName)
	if err != nil {
		return fmt.Errorf("open Windows service: %w", err)
	}
	defer service.Close()

	switch action {
	case "start":
		if err := service.Start(); err != nil {
			return fmt.Errorf("start Windows service: %w", err)
		}
		return nil
	case "stop":
		return stopWindowsService(ctx, service)
	case "restart":
		if err := stopWindowsService(ctx, service); err != nil {
			return err
		}
		if err := service.Start(); err != nil {
			return fmt.Errorf("start Windows service after restart: %w", err)
		}
		return nil
	default:
		return errors.New("unsupported Windows service action")
	}
}

func stopWindowsService(ctx context.Context, service *mgr.Service) error {
	status, err := service.Query()
	if err != nil {
		return fmt.Errorf("query Windows service before stop: %w", err)
	}
	if status.State == svc.Stopped {
		return nil
	}
	if status.State != svc.StopPending {
		if _, err := service.Control(svc.Stop); err != nil {
			return fmt.Errorf("stop Windows service: %w", err)
		}
	}
	return waitWindowsServiceStopped(ctx, service)
}

func waitWindowsServiceStopped(ctx context.Context, service *mgr.Service) error {
	deadline := time.NewTimer(30 * time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for {
		status, err := service.Query()
		if err != nil {
			return fmt.Errorf("query Windows service state: %w", err)
		}
		if status.State == svc.Stopped {
			return nil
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
