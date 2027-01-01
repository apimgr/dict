//go:build !windows

package app

import (
	"errors"
	"os"
	"os/user"
	"strconv"

	"golang.org/x/sys/unix"
)

func openStagedUpdateDirectory(path, expectedOwner string) (*os.File, error) {
	expectedUID, err := strconv.ParseUint(expectedOwner, 10, 32)
	if err != nil {
		return nil, errors.New("staged update directory owner is invalid")
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_DIRECTORY, 0)
	if err != nil {
		return nil, errors.New("staged update directory cannot be opened safely")
	}
	directory := os.NewFile(uintptr(fd), "staged-update-directory")
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		_ = directory.Close()
		return nil, errors.New("staged update directory metadata cannot be read")
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFDIR || uint64(stat.Uid) != expectedUID || stat.Mode&0077 != 0 {
		_ = directory.Close()
		return nil, errors.New("staged update directory owner or type is invalid")
	}
	return directory, nil
}

func openStagedUpdateFile(directory *os.File, name, expectedOwner string, maximum int64) (*os.File, error) {
	if directory == nil || (name != "dict.new" && name != "dict.new.version" && !validUpdateAttemptName(name)) {
		return nil, errors.New("staged update file name is invalid")
	}
	expectedUID, err := strconv.ParseUint(expectedOwner, 10, 32)
	if err != nil {
		return nil, errors.New("staged update owner is invalid")
	}
	fd, err := unix.Openat(int(directory.Fd()), name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, errors.New("staged update file cannot be opened safely")
	}
	file := os.NewFile(uintptr(fd), "staged-update")
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		_ = file.Close()
		return nil, errors.New("staged update file metadata cannot be read")
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFREG || uint64(stat.Uid) != expectedUID || stat.Mode&0077 != 0 || stat.Size < 0 || stat.Size > maximum {
		_ = file.Close()
		return nil, errors.New("staged update file owner, type, or size is invalid")
	}
	return file, nil
}

func removeStagedUpdateEntries(directory *os.File, names ...string) error {
	if directory == nil {
		return errors.New("staged update directory is unavailable")
	}
	for _, name := range names {
		if name != "dict.new" && name != "dict.new.sha256" && name != "dict.new.version" && !validUpdateAttemptName(name) {
			return errors.New("staged update file name is invalid")
		}
		if err := unix.Unlinkat(int(directory.Fd()), name, 0); err != nil && !errors.Is(err, unix.ENOENT) {
			return errors.New("staged update file cleanup failed")
		}
	}
	return nil
}

func currentStagedUpdateOwner() string {
	return strconv.Itoa(os.Geteuid())
}

func serviceStagedUpdateOwner() (string, error) {
	identity, err := currentServiceIdentity()
	if err != nil {
		return "", err
	}
	serviceUser, err := user.Lookup(identity.accountName)
	if err != nil {
		return "", errors.New("server service account cannot be resolved")
	}
	if _, err := strconv.ParseUint(serviceUser.Uid, 10, 32); err != nil {
		return "", errors.New("server service account identifier is invalid")
	}
	return serviceUser.Uid, nil
}
