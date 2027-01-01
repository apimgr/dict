//go:build windows

package main

import (
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

func replaceClientConfigFile(newPath, target string) error {
	sourcePointer, err := windows.UTF16PtrFromString(newPath)
	if err != nil {
		return err
	}
	targetPointer, err := windows.UTF16PtrFromString(target)
	if err != nil {
		return err
	}
	return windows.MoveFileEx(sourcePointer, targetPointer, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH)
}

func replaceCLIFile(newPath, executable string) error {
	previousPath := executable + ".old"
	if err := os.Remove(previousPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Rename(executable, previousPath); err != nil {
		return err
	}
	if err := os.Rename(newPath, executable); err != nil {
		if restoreErr := os.Rename(previousPath, executable); restoreErr != nil {
			return errors.Join(err, restoreErr)
		}
		return err
	}
	return nil
}

func cleanupCLIUpdateBackup() {
	executable, err := os.Executable()
	if err != nil {
		return
	}
	previousPath := filepath.Clean(executable) + ".old"
	if info, err := os.Lstat(previousPath); err == nil && info.Mode().IsRegular() && info.Mode()&os.ModeSymlink == 0 {
		_ = os.Remove(previousPath)
	}
}
