package remotelog

import (
	"context"
	"io"
	"sync"
)

type Sink interface {
	io.Writer
	Close()
}

// Router dispatches each event to the current remote sink set.
type Router struct {
	mu      sync.RWMutex
	sinks   []Sink
	closed  bool
	closing sync.WaitGroup
}

func NewRouter() *Router { return &Router{} }

func (router *Router) Write(data []byte) (int, error) {
	router.mu.RLock()
	defer router.mu.RUnlock()
	for _, sink := range router.sinks {
		if _, err := sink.Write(data); err != nil {
			return 0, err
		}
	}
	return len(data), nil
}

// Replace swaps sink configuration without blocking request handlers on old queues.
func (router *Router) Replace(sinks []Sink) {
	router.mu.Lock()
	if router.closed {
		router.mu.Unlock()
		for _, sink := range sinks {
			sink.Close()
		}
		return
	}
	old := router.sinks
	router.sinks = append([]Sink(nil), sinks...)
	for _, sink := range old {
		router.closeLater(sink)
	}
	router.mu.Unlock()
}

func (router *Router) closeLater(sink Sink) {
	router.closing.Add(1)
	go func() {
		defer router.closing.Done()
		sink.Close()
	}()
}

func (router *Router) Close() {
	router.closeSinks()
	router.closing.Wait()
}

// CloseContext stops routing and waits until the current sinks have drained.
func (router *Router) CloseContext(ctx context.Context) error {
	router.closeSinks()
	done := make(chan struct{})
	go func() {
		router.closing.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (router *Router) closeSinks() {
	router.mu.Lock()
	if !router.closed {
		router.closed = true
		for _, sink := range router.sinks {
			router.closeLater(sink)
		}
		router.sinks = nil
	}
	router.mu.Unlock()
}
