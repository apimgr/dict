package backup

import (
	"fmt"
	"math"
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
	unit := int64(1)
	for _, suffix := range []struct {
		name string
		unit int64
	}{{"kib", 1 << 10}, {"kb", 1 << 10}, {"mib", 1 << 20}, {"mb", 1 << 20}, {"gib", 1 << 30}, {"gb", 1 << 30}, {"tib", 1 << 40}, {"tb", 1 << 40}, {"b", 1}} {
		if strings.HasSuffix(value, suffix.name) {
			unit = suffix.unit
			value = strings.TrimSpace(strings.TrimSuffix(value, suffix.name))
			break
		}
	}
	amount, err := strconv.ParseUint(value, 10, 64)
	if err != nil || amount > uint64(math.MaxInt64/unit) {
		return 0, fmt.Errorf("invalid backup size %q", value)
	}
	return int64(amount) * unit, nil
}

// VolumeTotalSize returns the capacity of the filesystem containing path.
func VolumeTotalSize(path string) (int64, error) {
	return volumeTotalSize(path)
}

// VolumeFreeSize returns the space available to the current process on path's filesystem.
func VolumeFreeSize(path string) (int64, error) {
	return volumeFreeSize(path)
}
