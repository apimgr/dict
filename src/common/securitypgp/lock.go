package securitypgp

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/gofrs/flock"
)

// Acquire locks one PGP key directory across processes until the returned
// release function is called.
func Acquire(ctx context.Context, path string) (func() error, error) {
	if ctx == nil || !filepath.IsAbs(path) {
		return nil, errors.New("PGP lock path must be absolute and have a context")
	}
	directory := filepath.Dir(path)
	directoryInfo, err := os.Lstat(directory)
	if err != nil {
		return nil, fmt.Errorf("inspect PGP lock directory: %w", err)
	}
	if !directoryInfo.IsDir() || directoryInfo.Mode()&os.ModeSymlink != 0 || directoryInfo.Mode().Perm()&0077 != 0 {
		return nil, errors.New("PGP lock directory must be a private real directory")
	}
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return nil, errors.New("PGP lock path must be a regular file")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("inspect PGP lock file: %w", err)
	}
	lock := flock.New(path)
	for {
		locked, err := lock.TryLock()
		if err != nil {
			return nil, fmt.Errorf("acquire PGP lock: %w", err)
		}
		if locked {
			if err := os.Chmod(path, 0600); err != nil {
				_ = lock.Unlock()
				return nil, fmt.Errorf("secure PGP lock file: %w", err)
			}
			return lock.Unlock, nil
		}
		timer := time.NewTimer(10 * time.Millisecond)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				<-timer.C
			}
			return nil, fmt.Errorf("wait for PGP lock: %w", ctx.Err())
		case <-timer.C:
		}
	}
}
