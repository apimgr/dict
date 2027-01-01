//go:build aix || darwin || dragonfly || freebsd || linux || netbsd || openbsd || solaris

package terminal

import (
	"context"
	"os"
	"os/signal"
	"syscall"
)

func watchTerminalSize(ctx context.Context, _ *os.File, refresh func()) {
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGWINCH)
	defer signal.Stop(signals)
	refresh()
	for {
		select {
		case <-ctx.Done():
			return
		case <-signals:
			refresh()
		}
	}
}
