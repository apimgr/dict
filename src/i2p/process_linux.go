//go:build linux

package i2p

import (
	"os"
	"os/exec"
	"syscall"
)

func configureProcess(command *exec.Cmd) {
	command.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGTERM}
}

func terminateProcess(process *os.Process) error {
	return process.Signal(syscall.SIGTERM)
}
