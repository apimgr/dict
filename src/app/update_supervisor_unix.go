//go:build !windows

package app

import (
	"context"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"
)

func updateRestartAfterExit75() bool {
	if os.Getenv("INVOCATION_ID") != "" || os.Getenv("LAUNCH_JOBKEY_LABEL") != "" || os.Getenv("LAUNCH_JOBKEY_NAME") != "" {
		return true
	}
	return supervisedUpdateParentName(updateRestartParentProcessName(os.Getppid()))
}

func updateRestartParentProcessName(pid int) string {
	if pid <= 0 {
		return ""
	}
	if runtime.GOOS == "linux" {
		contents, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/comm")
		if err == nil {
			return strings.TrimSpace(string(contents))
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, "ps", "-o", "comm=", "-p", strconv.Itoa(pid)).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(output))
}
