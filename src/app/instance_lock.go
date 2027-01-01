package app

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/gofrs/flock"
)

func acquireInstanceLock(configDirectory string) (*flock.Flock, error) {
	path := filepath.Join(configDirectory, "instance.lock")
	info, err := os.Lstat(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("inspect server instance lock %s: %w", path, err)
	}
	if err == nil && (info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular()) {
		return nil, fmt.Errorf("server instance lock %s is not a regular file", path)
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, fmt.Errorf("create server instance lock %s: %w", path, err)
	}
	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("secure server instance lock %s: %w", path, err)
	}
	if err := file.Close(); err != nil {
		return nil, fmt.Errorf("close server instance lock %s: %w", path, err)
	}
	lock := flock.New(path, flock.SetFlag(os.O_RDWR), flock.SetPermissions(0600))
	ok, err := lock.TryRLock()
	if err != nil {
		return nil, fmt.Errorf("lock server instance file %s: %w", path, err)
	}
	if !ok {
		return nil, errors.New("already running")
	}
	return lock, nil
}

func lockInstanceForReset(lock *flock.Flock) error {
	if err := lock.Unlock(); err != nil {
		return fmt.Errorf("release shared server instance lock: %w", err)
	}
	ok, err := lock.TryLock()
	if err != nil {
		return fmt.Errorf("acquire exclusive server instance lock: %w", err)
	}
	if !ok {
		return errors.New("already running")
	}
	return nil
}

func lockInstanceForServing(lock *flock.Flock) error {
	if err := lock.Unlock(); err != nil {
		return fmt.Errorf("release exclusive server instance lock: %w", err)
	}
	ok, err := lock.TryRLock()
	if err != nil {
		return fmt.Errorf("acquire shared server instance lock: %w", err)
	}
	if !ok {
		return errors.New("already running")
	}
	return nil
}
