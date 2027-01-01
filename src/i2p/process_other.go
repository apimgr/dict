//go:build windows || (!linux && !darwin && !freebsd && !openbsd && !netbsd && !dragonfly)

package i2p

import (
	"os"
	"os/exec"
)

func configureProcess(*exec.Cmd) {}

func terminateProcess(process *os.Process) error {
	return process.Kill()
}
