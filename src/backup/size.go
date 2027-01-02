package backup

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/apimgr/dict/src/config"
)

// SizeTarget resolves an absolute byte value or a percentage of volumeTotal.
func SizeTarget(value string, volumeTotal int64) (int64, error) {
	value = strings.TrimSpace(strings.ToLower(value))
	if value == "" || config.IsFalsy(value) {
		return 0, nil
	}
	if strings.HasSuffix(value, "%") {
		percentage, err := strconv.ParseUint(strings.TrimSpace(strings.TrimSuffix(value, "%")), 10, 8)
		if err != nil || percentage > 100 {
			return 0, fmt.Errorf("invalid backup size percentage %q", value)
		}
		if volumeTotal < 1 {
			return 0, fmt.Errorf("backup volume size is unavailable")
		}
		amount := int64(percentage)
		return volumeTotal/100*amount + volumeTotal%100*amount/100, nil
	}
	size, err := config.ParseSize(value, "MB")
	if err != nil {
		return 0, fmt.Errorf("invalid backup size: %w", err)
	}
	return size, nil
}

// VolumeTotalSize returns the capacity of the filesystem containing path.
func VolumeTotalSize(path string) (int64, error) {
	return volumeTotalSize(path)
}

// VolumeFreeSize returns the space available to the current process on path's filesystem.
func VolumeFreeSize(path string) (int64, error) {
	return volumeFreeSize(path)
}
