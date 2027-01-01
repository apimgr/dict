//go:build !windows

package main

import (
	"os"
	"syscall"
)

func restartClientProcess(path string, args []string) error {
	return syscall.Exec(path, args, os.Environ())
}
