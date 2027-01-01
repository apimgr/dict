//go:build !windows

package app

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"

	"github.com/apimgr/dict/src/common/i18n"
	"github.com/apimgr/dict/src/pid"
	"github.com/apimgr/dict/src/svcmgr"
)

func daemonChildProcess() bool {
	return os.Getenv("_DAEMON_CHILD") == "1"
}

func daemonExecutionContext() (bool, bool) {
	manager, managerErr := svcmgr.Detect()
	container := managerErr != nil && pid.IsContainer()
	managed := os.Getenv("INVOCATION_ID") != "" || os.Getenv("RC_SVCNAME") != "" ||
		os.Getenv("LAUNCH_JOBKEY_LABEL") != "" || os.Getenv("LAUNCH_JOBKEY_NAME") != ""
	if !managed {
		parent := updateRestartParentProcessName(os.Getppid())
		switch parent {
		case "daemon", "init", "launchd", "openrc-run", "runsv", "runsvdir", "s6-supervise", "s6-svscan", "start-stop-daemon", "systemd":
			managed = true
		}
	}
	if manager == svcmgr.Systemd || manager == svcmgr.OpenRC {
		container = false
	}
	return managed, container
}

func startServerDaemon(args []string, language string) (bool, error) {
	if os.Getppid() == 1 {
		return false, nil
	}
	executable, err := os.Executable()
	if err != nil {
		return false, fmt.Errorf("resolve server executable: %w", err)
	}
	command := exec.Command(executable, filterDaemonFlag(args)...)
	command.Env = daemonChildEnvironment(os.Environ())
	command.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := command.Start(); err != nil {
		return false, fmt.Errorf("start detached server: %w", err)
	}
	processID := command.Process.Pid
	if err := command.Process.Release(); err != nil {
		return true, fmt.Errorf("release detached server process: %w", err)
	}
	message := strings.ReplaceAll(i18n.Text(language, "cli.daemon_started"), "{pid}", fmt.Sprint(processID))
	if _, err := fmt.Fprintln(os.Stdout, message); err != nil {
		return true, fmt.Errorf("write daemon start message: %w", err)
	}
	return true, nil
}

func daemonChildEnvironment(environment []string) []string {
	filtered := make([]string, 0, len(environment)+1)
	for _, value := range environment {
		if strings.HasPrefix(value, "_DAEMON_CHILD=") {
			continue
		}
		filtered = append(filtered, value)
	}
	return append(filtered, "_DAEMON_CHILD=1")
}
