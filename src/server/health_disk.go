package server

import (
	"errors"
	"os"
	"strings"
)

const minimumHealthDiskSpace = uint64(64 << 20)

func checkDisk(dataDirectory string) error {
	if strings.TrimSpace(dataDirectory) == "" {
		return errors.New("data directory is unavailable")
	}
	info, err := os.Stat(dataDirectory)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return errors.New("data path is not a directory")
	}
	probe, err := os.CreateTemp(dataDirectory, ".healthz-probe-*")
	if err != nil {
		return err
	}
	probePath := probe.Name()
	closeErr := probe.Close()
	removeErr := os.Remove(probePath)
	if closeErr != nil {
		return closeErr
	}
	if removeErr != nil {
		return removeErr
	}
	return checkDiskFreeSpace(dataDirectory, minimumHealthDiskSpace)
}

// CheckDisk validates that the configured data volume is writable and has room.
func CheckDisk(dataDirectory string) error {
	return checkDisk(dataDirectory)
}
