//go:build darwin || freebsd || openbsd || netbsd || dragonfly

package i2p

import (
	"os"
	"os/exec"
	"syscall"
)

func configureProcess(*exec.Cmd) {}

func terminateProcess(process *os.Process) error {
	return process.Signal(syscall.SIGTERM)
}
