//go:build windows

package app

import (
	"os"

	"github.com/apimgr/dict/src/common/i18n"
)

func daemonChildProcess() bool { return os.Getenv("_DAEMON_CHILD") == "1" }

func daemonExecutionContext() (bool, bool) { return false, false }

func startServerDaemon(_ []string, language string) (bool, error) {
	_, err := os.Stderr.WriteString(i18n.Text(language, "cli.daemon_unsupported_windows") + "\n")
	return false, err
}
