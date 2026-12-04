//go:build windows

package signal

import (
	"context"
	"log"
	"os"
	"os/signal"
	"sync"
)

// Handlers receives platform-specific maintenance signals when available.
type Handlers struct {
	ReopenLogs func()
	DumpStatus func()
}

// Context returns a context canceled by Ctrl+C and a stop function.
func Context(parent context.Context, _ Handlers) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(parent)
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt)
	stop := make(chan struct{})
	var stopOnce sync.Once
	stopFunc := func() { stopOnce.Do(func() { signal.Stop(signals); close(stop); cancel() }) }
	go func() {
		defer signal.Stop(signals)
		select {
		case sig := <-signals:
			log.Printf("received %v; starting graceful shutdown", sig)
			cancel()
		case <-stop:
		}
	}()
	return ctx, stopFunc
}
