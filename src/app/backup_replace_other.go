//go:build !aix && !darwin && !dragonfly && !freebsd && !linux && !netbsd && !openbsd && !solaris && !windows

package app

import "os"

func replaceRollingBackup(source, destination string) error {
	return os.Rename(source, destination)
}
