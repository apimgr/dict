//go:build !windows

// Package signal coordinates graceful shutdown and Unix maintenance signals.
package signal

import (
	"context"
	"log"
	"os"
	"os/signal"
	"runtime"
	"sync"
	"syscall"
)

// Handlers receives process signals that do not stop the application.
type Handlers struct {
	ReopenLogs func()
	DumpStatus func()
}

// Context returns a context canceled by a termination signal and a stop function.
func Context(parent context.Context, handlers Handlers) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(parent)
	signals := make(chan os.Signal, 4)
	stopSignals := make(chan struct{})
	var stopOnce sync.Once
	registered := []os.Signal{syscall.SIGTERM, syscall.SIGINT, syscall.SIGQUIT, syscall.SIGUSR1, syscall.SIGUSR2}
	if runtime.GOOS == "linux" {
		registered = append(registered, syscall.Signal(37))
	}
	signal.Notify(signals, registered...)
	signal.Ignore(syscall.SIGHUP)
	stop := func() {
		stopOnce.Do(func() {
			signal.Stop(signals)
			close(stopSignals)
			cancel()
		})
	}
	go func() {
		defer signal.Stop(signals)
		for {
			select {
			case <-stopSignals:
				return
			case sig := <-signals:
				switch sig {
				case syscall.SIGUSR1:
					if handlers.ReopenLogs != nil {
						handlers.ReopenLogs()
					} else {
						log.Print("received SIGUSR1; log reopening is not configured")
					}
				case syscall.SIGUSR2:
					if handlers.DumpStatus != nil {
						handlers.DumpStatus()
					} else {
						log.Print("received SIGUSR2; status dump is not configured")
					}
				default:
					log.Printf("received %v; starting graceful shutdown", sig)
					cancel()
					return
				}
			}
		}
	}()
	return ctx, stop
}
