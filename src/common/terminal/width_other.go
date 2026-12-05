//go:build !linux

package terminal

import "os"

func widthFromTTY(*os.File) int {
	return 0
}
