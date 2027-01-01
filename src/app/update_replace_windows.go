//go:build windows

package app

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"
)

func replaceServerBinary(currentPath, protectedPath string, pending pendingServerUpdate) (string, error) {
	currentPath, err := filepath.Abs(currentPath)
	if err != nil {
		return "", fmt.Errorf("resolve installed server path: %w", err)
	}
	protectedPath, err = filepath.Abs(protectedPath)
	if err != nil {
		return "", fmt.Errorf("resolve protected update path: %w", err)
	}
	if filepath.Dir(currentPath) != filepath.Dir(protectedPath) || currentPath == protectedPath {
		return "", errors.New("protected update must be a sibling of the installed server")
	}
	if err := requireRegularUpdateFile(currentPath, "installed server"); err != nil {
		return "", err
	}
	if err := requireRegularUpdateFile(protectedPath, "protected update"); err != nil {
		return "", err
	}
	previousPath := currentPath + ".previous"
	if _, err := os.Lstat(previousPath); err == nil {
		return "", errors.New("previous server backup already exists")
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("inspect previous server backup: %w", err)
	}
	if pending.InstallPath != currentPath {
		return "", errors.New("pending update install path does not match installed server")
	}
	if err := writePendingServerUpdate(currentPath+".update-pending.json", pending); err != nil {
		return "", err
	}
	if err := os.Rename(currentPath, previousPath); err != nil {
		return "", errors.Join(fmt.Errorf("preserve previous server: %w", err), removePendingServerUpdate(currentPath+".update-pending.json"))
	}
	if err := os.Rename(protectedPath, currentPath); err != nil {
		if restoreErr := os.Rename(previousPath, currentPath); restoreErr != nil {
			return "", errors.Join(fmt.Errorf("install protected update: %w", err), fmt.Errorf("restore previous server: %w", restoreErr))
		}
		return "", errors.Join(fmt.Errorf("install protected update: %w", err), removePendingServerUpdate(currentPath+".update-pending.json"))
	}
	return previousPath, nil
}

func validateManualServerInstall(path string) error {
	if err := requireRegularUpdateFile(path, "installed server"); err != nil {
		return err
	}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return errors.New("installed server path is invalid")
	}
	handle, err := windows.CreateFile(name, windows.READ_CONTROL, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return errors.New("installed server owner cannot be read")
	}
	descriptor, securityErr := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	closeErr := windows.CloseHandle(handle)
	if securityErr != nil || closeErr != nil {
		return errors.Join(errors.New("installed server owner cannot be read"), securityErr, closeErr)
	}
	owner, _, err := descriptor.Owner()
	current, tokenErr := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || owner == nil || tokenErr != nil || current.User.Sid == nil || owner.String() != current.User.Sid.String() {
		return errors.New("manual update requires ownership of the installed server")
	}
	directory := filepath.Dir(path)
	temporary, err := os.CreateTemp(directory, ".dict-update-permission-*")
	if err != nil {
		return errors.New("manual update requires a writable install directory")
	}
	temporaryPath := temporary.Name()
	closeErr = temporary.Close()
	removeErr := os.Remove(temporaryPath)
	if closeErr != nil || removeErr != nil {
		return errors.Join(errors.New("manual update install-directory check failed"), closeErr, removeErr)
	}
	return nil
}

func removePreviousServerBackup(currentPath string) error {
	if err := requireRegularUpdateFile(currentPath, "installed server"); err != nil {
		return err
	}
	previousPath := currentPath + ".previous"
	if err := requireRegularUpdateFile(previousPath, "previous server backup"); err != nil {
		return err
	}
	currentOwner, err := updateFileOwner(currentPath)
	if err != nil {
		return err
	}
	previousOwner, err := updateFileOwner(previousPath)
	if err != nil {
		return err
	}
	if currentOwner != previousOwner {
		return errors.New("previous server backup ownership is invalid")
	}
	if err := os.Remove(previousPath); err != nil {
		return fmt.Errorf("remove previous server backup: %w", err)
	}
	return nil
}

func updateFileOwner(path string) (string, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return "", errors.New("update file path is invalid")
	}
	handle, err := windows.CreateFile(name, windows.READ_CONTROL, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return "", errors.New("update file owner cannot be read")
	}
	descriptor, securityErr := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	closeErr := windows.CloseHandle(handle)
	if securityErr != nil || closeErr != nil {
		return "", errors.Join(errors.New("update file owner cannot be read"), securityErr, closeErr)
	}
	owner, _, err := descriptor.Owner()
	if err != nil || owner == nil {
		return "", errors.New("update file owner is invalid")
	}
	return owner.String(), nil
}

func restartUpdatedServer(path, version, dataDirectory string) error {
	return restartUpdatedServerWithTimeout(path, version, dataDirectory, 90*time.Second)
}

func restartUpdatedServerWithTimeout(path, version, dataDirectory string, readinessTimeout time.Duration) error {
	if readinessTimeout <= 0 {
		return errors.New("updated server readiness timeout must be positive")
	}
	owner := currentStagedUpdateOwner()
	if err := writeServerUpdateAttemptMarker(dataDirectory, version, owner); err != nil {
		return fmt.Errorf("write per-user update attempt marker: %w", err)
	}
	command := exec.Command(path, serverRelaunchArgs(os.Args[1:])...)
	command.Env = make([]string, 0, len(os.Environ()))
	for _, item := range os.Environ() {
		if !strings.HasPrefix(item, "DICT_UPDATE_ATTEMPT=") {
			command.Env = append(command.Env, item)
		}
	}
	command.Stdout = os.Stdout
	command.Stderr = os.Stderr
	command.Stdin = os.Stdin
	if err := command.Start(); err != nil {
		return fmt.Errorf("start updated server: %w", err)
	}
	deadline := time.Now().Add(readinessTimeout)
	for time.Now().Before(deadline) {
		ready, err := matchingServerUpdateReadyMarker(dataDirectory, version, owner)
		if err != nil {
			_ = command.Process.Kill()
			_, _ = command.Process.Wait()
			return fmt.Errorf("check per-user update readiness: %w", err)
		}
		if ready {
			return command.Process.Release()
		}
		pause := 250 * time.Millisecond
		if remaining := time.Until(deadline); remaining < pause {
			pause = remaining
		}
		time.Sleep(pause)
	}
	_ = command.Process.Kill()
	_, _ = command.Process.Wait()
	return fmt.Errorf("updated server did not become ready within %s", readinessTimeout)
}

func restartPreviousServer(path string) error {
	command := exec.Command(path, os.Args[1:]...)
	command.Env = make([]string, 0, len(os.Environ()))
	for _, item := range os.Environ() {
		if !strings.HasPrefix(item, "DICT_UPDATE_ATTEMPT=") {
			command.Env = append(command.Env, item)
		}
	}
	command.Stdout = os.Stdout
	command.Stderr = os.Stderr
	command.Stdin = os.Stdin
	if err := command.Start(); err != nil {
		return fmt.Errorf("start restored server: %w", err)
	}
	return command.Process.Release()
}

func serverUpdateServiceOwner() (string, bool, error) {
	identity, err := currentServiceIdentity()
	if err != nil {
		return "", false, err
	}
	manager, err := mgr.Connect()
	if err != nil {
		return "", false, fmt.Errorf("connect to Windows Service Control Manager: %w", err)
	}
	defer manager.Disconnect()
	service, err := manager.OpenService(identity.name)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return currentStagedUpdateOwner(), false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("inspect %s Windows service: %w", identity.name, err)
	}
	defer service.Close()
	serviceConfig, err := service.Config()
	if err != nil {
		return "", false, fmt.Errorf("read %s Windows service account: %w", identity.name, err)
	}
	if strings.TrimSpace(serviceConfig.ServiceStartName) == "" {
		return "", false, fmt.Errorf("%s Windows service account is unavailable", identity.name)
	}
	owner, _, _, err := windows.LookupSID("", serviceConfig.ServiceStartName)
	if err != nil || owner == nil {
		return "", false, errors.Join(fmt.Errorf("resolve %s Windows service account SID", identity.name), err)
	}
	return owner.String(), true, nil
}

func prepareManualServerUpdateStaging(dataDirectory, owner string) error {
	updateDirectory := filepath.Join(dataDirectory, "update")
	directory, err := openStagedUpdateDirectory(updateDirectory, owner)
	if err != nil {
		return fmt.Errorf("open server update staging directory: %w", err)
	}
	defer directory.Close()
	for _, name := range []string{"dict.new", "dict.new.sha256", "dict.new.version"} {
		file, err := openStagedUpdateFile(directory, name, "", 512<<20)
		if err != nil {
			return err
		}
		if err := file.Close(); err != nil {
			return fmt.Errorf("close staged update file: %w", err)
		}
		if err := setStagedUpdateFileOwner(directory, name, owner); err != nil {
			return fmt.Errorf("assign staged update ownership: %w", err)
		}
		file, err = openStagedUpdateFile(directory, name, owner, 512<<20)
		if err != nil {
			return err
		}
		if err := file.Close(); err != nil {
			return fmt.Errorf("close staged update file: %w", err)
		}
	}
	return nil
}

func writeServerUpdateAttemptMarker(dataDirectory, version, owner string) error {
	if !matchingServerUpdateAttempt(version, version) || strings.ContainsAny(version, `/\\`) {
		return errors.New("update attempt version is invalid")
	}
	updateDirectory := filepath.Join(dataDirectory, "update")
	directory, err := openStagedUpdateDirectory(updateDirectory, owner)
	if err != nil {
		return fmt.Errorf("open update attempt directory: %w", err)
	}
	if err := createStagedUpdateFile(directory, version+".attempt", []byte(version+"\n"), owner); err != nil {
		_ = directory.Close()
		return fmt.Errorf("write update attempt marker: %w", err)
	}
	syncErr := directory.Sync()
	closeErr := directory.Close()
	return errors.Join(syncErr, closeErr)
}

func restorePreviousServerBinary(currentPath, previousPath string) error {
	currentPath, err := filepath.Abs(currentPath)
	if err != nil {
		return fmt.Errorf("resolve installed server path: %w", err)
	}
	previousPath, err = filepath.Abs(previousPath)
	if err != nil {
		return fmt.Errorf("resolve previous server path: %w", err)
	}
	if filepath.Dir(currentPath) != filepath.Dir(previousPath) || currentPath == previousPath {
		return errors.New("previous server must be a sibling of the installed server")
	}
	if err := requireRegularUpdateFile(previousPath, "previous server"); err != nil {
		return err
	}
	failedPath := currentPath + ".failed"
	if _, err := os.Lstat(currentPath); err == nil {
		if _, err := os.Lstat(failedPath); err == nil {
			return errors.New("failed server backup already exists")
		} else if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("inspect failed server backup: %w", err)
		}
		if err := os.Rename(currentPath, failedPath); err != nil {
			return fmt.Errorf("preserve failed server candidate: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect failed server candidate: %w", err)
	}
	if err := os.Rename(previousPath, currentPath); err != nil {
		if _, failedErr := os.Lstat(failedPath); failedErr == nil {
			if restoreErr := os.Rename(failedPath, currentPath); restoreErr != nil {
				return errors.Join(fmt.Errorf("restore previous server: %w", err), fmt.Errorf("restore failed candidate: %w", restoreErr))
			}
		}
		return fmt.Errorf("restore previous server: %w", err)
	}
	removeFailedErr := os.Remove(failedPath)
	if errors.Is(removeFailedErr, os.ErrNotExist) {
		removeFailedErr = nil
	}
	removePendingErr := removePendingServerUpdate(currentPath + ".update-pending.json")
	return errors.Join(removeFailedErr, removePendingErr)
}

func requireRegularUpdateFile(path, label string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("inspect %s: %w", label, err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%s is not a regular file", label)
	}
	return nil
}
