//go:build !aix && !darwin && !dragonfly && !freebsd && !linux && !netbsd && !openbsd && !solaris && !windows

package backup

import "errors"

func volumeTotalSize(string) (int64, error) {
	return 0, errors.New("backup volume size is unavailable on this platform")
}

func volumeFreeSize(string) (int64, error) {
	return 0, errors.New("backup volume free space is unavailable on this platform")
}
