//go:build aix || darwin || dragonfly || freebsd || linux || netbsd || openbsd || solaris

package backup

import "golang.org/x/sys/unix"

func volumeTotalSize(path string) (int64, error) {
	var stat unix.Statfs_t
	if err := unix.Statfs(path, &stat); err != nil {
		return 0, err
	}
	if stat.Blocks > uint64(^uint64(0)>>1)/uint64(stat.Bsize) {
		return int64(^uint64(0) >> 1), nil
	}
	return int64(stat.Blocks * uint64(stat.Bsize)), nil
}

func volumeFreeSize(path string) (int64, error) {
	var stat unix.Statfs_t
	if err := unix.Statfs(path, &stat); err != nil {
		return 0, err
	}
	if stat.Bavail <= 0 || stat.Bsize <= 0 {
		return 0, nil
	}
	available := uint64(stat.Bavail)
	blockSize := uint64(stat.Bsize)
	if available > uint64(^uint64(0)>>1)/blockSize {
		return int64(^uint64(0) >> 1), nil
	}
	return int64(available * blockSize), nil
}
