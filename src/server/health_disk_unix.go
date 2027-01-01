//go:build aix || darwin || dragonfly || freebsd || linux || netbsd || openbsd || solaris

package server

import (
	"fmt"

	"golang.org/x/sys/unix"
)

func checkDiskFreeSpace(path string, minimum uint64) error {
	var stat unix.Statfs_t
	if err := unix.Statfs(path, &stat); err != nil {
		return err
	}
	available := uint64(stat.Bavail) * uint64(stat.Bsize)
	if available < minimum {
		return fmt.Errorf("data volume has less than %d bytes available", minimum)
	}
	return nil
}
