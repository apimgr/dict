//go:build !windows

package app

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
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
	currentInfo, err := os.Lstat(currentPath)
	if err != nil {
		return "", fmt.Errorf("inspect installed server: %w", err)
	}
	if !currentInfo.Mode().IsRegular() || currentInfo.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("installed server is not a regular file")
	}
	protectedInfo, err := os.Lstat(protectedPath)
	if err != nil {
		return "", fmt.Errorf("inspect protected update: %w", err)
	}
	if !protectedInfo.Mode().IsRegular() || protectedInfo.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("protected update is not a regular file")
	}
	currentStat, ok := currentInfo.Sys().(*syscall.Stat_t)
	if !ok {
		return "", errors.New("installed server ownership is unavailable")
	}
	if err := os.Chown(protectedPath, int(currentStat.Uid), int(currentStat.Gid)); err != nil {
		return "", fmt.Errorf("set protected update ownership: %w", err)
	}
	if err := os.Chmod(protectedPath, currentInfo.Mode().Perm()); err != nil {
		return "", fmt.Errorf("set protected update permissions: %w", err)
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
	directory, err := os.Open(filepath.Dir(currentPath))
	if err != nil {
		return previousPath, fmt.Errorf("open installed server directory for sync: %w", err)
	}
	syncErr := directory.Sync()
	closeErr := directory.Close()
	if syncErr != nil || closeErr != nil {
		return previousPath, errors.Join(errors.New("sync installed server directory failed"), syncErr, closeErr)
	}
	return previousPath, nil
}

func validateManualServerInstall(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("inspect installed server: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("manual update requires a regular installed server")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || uint32(stat.Uid) != uint32(os.Geteuid()) {
		return errors.New("manual update requires ownership of the installed server")
	}
	directoryInfo, err := os.Lstat(filepath.Dir(path))
	if err != nil {
		return fmt.Errorf("inspect installed server directory: %w", err)
	}
	directoryStat, ok := directoryInfo.Sys().(*syscall.Stat_t)
	if !directoryInfo.IsDir() || directoryInfo.Mode()&os.ModeSymlink != 0 || !ok || uint32(directoryStat.Uid) != uint32(os.Geteuid()) || directoryInfo.Mode().Perm()&0200 == 0 {
		return errors.New("manual update requires an owner-writable install directory")
	}
	return nil
}

func removePreviousServerBackup(currentPath string) error {
	currentInfo, err := os.Lstat(currentPath)
	if err != nil {
		return fmt.Errorf("inspect installed server before finalizing update: %w", err)
	}
	previousPath := currentPath + ".previous"
	previousInfo, err := os.Lstat(previousPath)
	if err != nil {
		return fmt.Errorf("inspect previous server before finalizing update: %w", err)
	}
	currentStat, currentOK := currentInfo.Sys().(*syscall.Stat_t)
	previousStat, previousOK := previousInfo.Sys().(*syscall.Stat_t)
	if !currentInfo.Mode().IsRegular() || !previousInfo.Mode().IsRegular() || !currentOK || !previousOK || currentStat.Uid != previousStat.Uid || currentStat.Gid != previousStat.Gid {
		return errors.New("previous server backup ownership or type is invalid")
	}
	if err := os.Remove(previousPath); err != nil {
		return fmt.Errorf("remove previous server backup: %w", err)
	}
	return nil
}

func restartUpdatedServer(path, version, dataDirectory string) error {
	arguments := append([]string{path}, serverRelaunchArgs(os.Args[1:])...)
	environment := make([]string, 0, len(os.Environ())+1)
	for _, item := range os.Environ() {
		if !strings.HasPrefix(item, "DICT_UPDATE_ATTEMPT=") {
			environment = append(environment, item)
		}
	}
	environment = append(environment, "DICT_UPDATE_ATTEMPT="+version)
	if err := syscall.Exec(path, arguments, environment); err != nil {
		return fmt.Errorf("re-execute updated server: %w", err)
	}
	return nil
}

func restartPreviousServer(path string) error {
	arguments := append([]string{path}, os.Args[1:]...)
	environment := make([]string, 0, len(os.Environ()))
	for _, item := range os.Environ() {
		if !strings.HasPrefix(item, "DICT_UPDATE_ATTEMPT=") {
			environment = append(environment, item)
		}
	}
	if err := syscall.Exec(path, arguments, environment); err != nil {
		return fmt.Errorf("re-execute restored server: %w", err)
	}
	return nil
}

func serverUpdateServiceOwner() (string, bool, error) {
	return currentStagedUpdateOwner(), false, nil
}

func prepareManualServerUpdateStaging(string, string) error { return nil }

func writeServerUpdateAttemptMarker(dataDirectory, version, owner string) error {
	if !matchingServerUpdateAttempt(version, version) || strings.ContainsAny(version, `/\\`) {
		return errors.New("update attempt version is invalid")
	}
	if owner == "" {
		owner = currentStagedUpdateOwner()
	}
	updateDirectory := filepath.Join(dataDirectory, "update")
	directory, err := openStagedUpdateDirectory(updateDirectory, owner)
	if err != nil {
		return fmt.Errorf("open update attempt directory: %w", err)
	}
	markerPath := filepath.Join(updateDirectory, version+".attempt")
	writeErr := writeExclusiveUpdateFile(markerPath, []byte(version+"\n"), 0600)
	var syncErr error
	if writeErr == nil {
		syncErr = directory.Sync()
	}
	closeErr := directory.Close()
	return errors.Join(writeErr, syncErr, closeErr)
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
	previousInfo, err := os.Lstat(previousPath)
	if err != nil {
		return fmt.Errorf("inspect previous server: %w", err)
	}
	if !previousInfo.Mode().IsRegular() || previousInfo.Mode()&os.ModeSymlink != 0 {
		return errors.New("previous server is not a regular file")
	}
	if err := os.Rename(previousPath, currentPath); err != nil {
		return fmt.Errorf("restore previous server: %w", err)
	}
	directory, err := os.Open(filepath.Dir(currentPath))
	if err != nil {
		return fmt.Errorf("open restored server directory for sync: %w", err)
	}
	syncErr := directory.Sync()
	closeErr := directory.Close()
	if syncErr != nil || closeErr != nil {
		return errors.Join(errors.New("sync restored server directory failed"), syncErr, closeErr)
	}
	return removePendingServerUpdate(currentPath + ".update-pending.json")
}
