//go:build !windows

package app

import (
	"errors"
	"io"
	"os"
	"strconv"

	"golang.org/x/sys/unix"
)

func readPendingServerUpdate(path, expectedOwner string) (pendingServerUpdate, error) {
	expectedUID, err := strconv.ParseUint(expectedOwner, 10, 32)
	if err != nil {
		return pendingServerUpdate{}, errors.New("pending update owner is invalid")
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return pendingServerUpdate{}, errors.New("pending update record cannot be opened safely")
	}
	file := os.NewFile(uintptr(fd), "pending-server-update")
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		_ = file.Close()
		return pendingServerUpdate{}, errors.New("pending update record metadata cannot be read")
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFREG || uint64(stat.Uid) != expectedUID || stat.Mode&0777 != 0600 || stat.Size < 0 || stat.Size > 4096 {
		_ = file.Close()
		return pendingServerUpdate{}, errors.New("pending update record owner, type, mode, or size is invalid")
	}
	contents, readErr := io.ReadAll(io.LimitReader(file, 4097))
	closeErr := file.Close()
	if readErr != nil || closeErr != nil || len(contents) > 4096 {
		return pendingServerUpdate{}, errors.New("pending update record cannot be read safely")
	}
	return decodePendingServerUpdate(path, contents)
}

func pendingServerUpdateModeValid(info os.FileInfo) bool {
	return info.Mode().Perm() == 0600
}

func writeServerUpdateRollbackNotice(string, serverUpdateRollbackNotice, string) error {
	return errors.New("windows server update rollback notices are unavailable on this platform")
}

func takeServerUpdateRollbackNotices(string) ([]consumedServerUpdateRollbackNotice, error) {
	return nil, nil
}

func finishServerUpdateRollbackNotice(string, serverUpdateRollbackNotice, bool) error {
	return errors.New("windows server update rollback notices are unavailable on this platform")
}
