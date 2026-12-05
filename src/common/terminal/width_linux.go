//go:build linux

package terminal

import (
	"os"
	"syscall"
	"unsafe"
)

type windowSize struct {
	row, column, xpixel, ypixel uint16
}

func widthFromTTY(output *os.File) int {
	var size windowSize
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, output.Fd(), uintptr(syscall.TIOCGWINSZ), uintptr(unsafe.Pointer(&size)))
	if errno != 0 {
		return 0
	}
	return int(size.column)
}
