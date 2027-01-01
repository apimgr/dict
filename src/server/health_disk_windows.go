//go:build windows

package server

import (
	"fmt"

	"golang.org/x/sys/windows"
)

func checkDiskFreeSpace(path string, minimum uint64) error {
	directory, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	var available uint64
	if err := windows.GetDiskFreeSpaceEx(directory, &available, nil, nil); err != nil {
		return err
	}
	if available < minimum {
		return fmt.Errorf("data volume has less than %d bytes available", minimum)
	}
	return nil
}
