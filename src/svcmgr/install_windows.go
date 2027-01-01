//go:build windows

package svcmgr

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

func install(ctx context.Context, manager Manager, serviceName, organization, executable string) (returnErr error) {
	if ctx == nil || manager != Windows || !validServiceName(serviceName) || !validServiceName(organization) || strings.TrimSpace(executable) == "" {
		return errors.New("invalid Windows service installation request")
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		return errors.New("Windows service installation requires an elevated administrator process")
	}
	resolved, err := filepath.EvalSymlinks(executable)
	if err != nil {
		return fmt.Errorf("resolve server executable: %w", err)
	}
	resolved, err = filepath.Abs(resolved)
	if err != nil {
		return fmt.Errorf("resolve server executable path: %w", err)
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return fmt.Errorf("inspect server executable: %w", err)
	}
	if !info.Mode().IsRegular() {
		return errors.New("server executable is not a regular file")
	}
	paths, err := windowsServiceDirectories(os.Getenv("ProgramData"), organization, serviceName)
	if err != nil {
		return err
	}
	for _, path := range paths {
		if err := os.MkdirAll(path, 0750); err != nil {
			return fmt.Errorf("create Windows service directory %s: %w", path, err)
		}
	}

	serviceManager, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect to Windows Service Control Manager: %w", err)
	}
	defer func() {
		if err := serviceManager.Disconnect(); returnErr == nil && err != nil {
			returnErr = fmt.Errorf("disconnect from Windows Service Control Manager: %w", err)
		}
	}()
	serviceConfig := mgr.Config{
		DisplayName:      serviceName,
		Description:      serviceName + " server",
		StartType:        mgr.StartAutomatic,
		ServiceStartName: windowsServiceAccountName(serviceName),
	}
	service, err := serviceManager.CreateService(serviceName, resolved, serviceConfig)
	created := err == nil
	var previousConfig *mgr.Config
	if err != nil {
		if !errors.Is(err, windows.ERROR_SERVICE_EXISTS) {
			return fmt.Errorf("create Windows service: %w", err)
		}
		service, err = serviceManager.OpenService(serviceName)
		if err != nil {
			return fmt.Errorf("open existing Windows service: %w", err)
		}
		previous, configErr := service.Config()
		if configErr != nil {
			_ = service.Close()
			return fmt.Errorf("read existing Windows service configuration: %w", configErr)
		}
		previousConfig = &previous
		if err := service.UpdateConfig(serviceConfig); err != nil {
			_ = service.Close()
			return fmt.Errorf("update existing Windows service configuration: %w", err)
		}
	}
	defer func() {
		if returnErr != nil && previousConfig != nil {
			_ = service.UpdateConfig(*previousConfig)
		}
		if err := service.Close(); returnErr == nil && err != nil {
			returnErr = fmt.Errorf("close Windows service handle: %w", err)
		}
	}()
	if err := grantWindowsServiceDirectoryAccess(ctx, paths, windowsServiceAccountName(serviceName)); err != nil {
		if created {
			_ = service.Delete()
		}
		return err
	}
	if err := service.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
		if created {
			_ = service.Delete()
		}
		return fmt.Errorf("start Windows service: %w", err)
	}
	if err := waitWindowsServiceState(ctx, service, svc.Running); err != nil {
		if created {
			_ = service.Delete()
		}
		return err
	}
	return nil
}

func canInstallSystemService(manager Manager, service string) bool {
	if manager != Windows || !validServiceName(service) || !windows.GetCurrentProcessToken().IsElevated() {
		return false
	}
	serviceManager, err := mgr.Connect()
	if err != nil {
		return false
	}
	return serviceManager.Disconnect() == nil
}

func remove(ctx context.Context, manager Manager, serviceName, organization string, uninstall bool) error {
	if ctx == nil || manager != Windows || !validServiceName(serviceName) {
		return errors.New("invalid Windows service removal request")
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		return errors.New("Windows service management requires an elevated administrator process")
	}
	serviceManager, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect to Windows Service Control Manager: %w", err)
	}
	service, err := serviceManager.OpenService(serviceName)
	if err != nil {
		_ = serviceManager.Disconnect()
		if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			return nil
		}
		return fmt.Errorf("open Windows service: %w", err)
	}
	status, err := service.Query()
	if err != nil {
		_ = service.Close()
		_ = serviceManager.Disconnect()
		return fmt.Errorf("query Windows service before removal: %w", err)
	}
	if status.State != svc.Stopped {
		if err := stopWindowsService(ctx, service); err != nil {
			_ = service.Close()
			_ = serviceManager.Disconnect()
			return err
		}
	}
	if uninstall {
		if err := service.Delete(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_MARKED_FOR_DELETE) {
			_ = service.Close()
			_ = serviceManager.Disconnect()
			return fmt.Errorf("delete Windows service: %w", err)
		}
	} else {
		serviceConfig, err := service.Config()
		if err != nil {
			_ = service.Close()
			_ = serviceManager.Disconnect()
			return fmt.Errorf("read Windows service configuration: %w", err)
		}
		serviceConfig.StartType = mgr.StartDisabled
		if err := service.UpdateConfig(serviceConfig); err != nil {
			_ = service.Close()
			_ = serviceManager.Disconnect()
			return fmt.Errorf("disable Windows service: %w", err)
		}
	}
	if err := service.Close(); err != nil {
		_ = serviceManager.Disconnect()
		return fmt.Errorf("close Windows service handle: %w", err)
	}
	if err := serviceManager.Disconnect(); err != nil {
		return fmt.Errorf("disconnect from Windows Service Control Manager: %w", err)
	}
	if uninstall {
		paths, err := windowsServiceDirectories(os.Getenv("ProgramData"), organization, serviceName)
		if err != nil {
			return err
		}
		for _, path := range paths {
			if err := os.RemoveAll(path); err != nil {
				return fmt.Errorf("remove Windows service directory %s: %w", path, err)
			}
		}
	}
	return nil
}

func ensureServiceAccount(ctx context.Context, serviceName, organization string) error {
	if ctx == nil || !validServiceName(serviceName) || !validServiceName(organization) {
		return errors.New("invalid Windows service account request")
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		return errors.New("Windows service account setup requires an elevated administrator process")
	}
	return nil
}

func windowsServiceAccountName(serviceName string) string {
	return `NT SERVICE\` + serviceName
}

func windowsServiceDirectories(programData, organization, serviceName string) ([]string, error) {
	if !filepath.IsAbs(programData) || !validServiceName(organization) || !validServiceName(serviceName) {
		return nil, errors.New("invalid Windows service directory request")
	}
	root := filepath.Join(programData, organization, serviceName)
	dataDir := filepath.Join(root, "data")
	return []string{
		root,
		filepath.Join(root, "config"),
		dataDir,
		filepath.Join(root, "cache"),
		filepath.Join(root, "logs"),
		filepath.Join(programData, "Backups", organization, serviceName),
		filepath.Join(root, "ssl"),
		filepath.Join(dataDir, "security"),
		filepath.Join(dataDir, "db"),
	}, nil
}

func grantWindowsServiceDirectoryAccess(ctx context.Context, paths []string, account string) error {
	if ctx == nil || !strings.HasPrefix(account, `NT SERVICE\`) {
		return errors.New("invalid Windows service directory access request")
	}
	for _, path := range paths {
		output, err := exec.CommandContext(ctx, "icacls.exe", path, "/grant", account+":(OI)(CI)F").CombinedOutput()
		if err != nil {
			return fmt.Errorf("grant Windows service access to %s: %w: %s", path, err, strings.TrimSpace(string(output)))
		}
	}
	return nil
}

func waitWindowsServiceState(ctx context.Context, service *mgr.Service, wanted svc.State) error {
	deadline := time.NewTimer(30 * time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for {
		status, err := service.Query()
		if err != nil {
			return fmt.Errorf("query Windows service state: %w", err)
		}
		if status.State == wanted {
			return nil
		}
		if status.State == svc.Stopped {
			return errors.New("Windows service stopped before reaching the requested state")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline.C:
			return fmt.Errorf("timed out waiting for Windows service state %d", wanted)
		case <-ticker.C:
		}
	}
}
