package remotelog

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

type routerTestSink struct {
	writes chan string
	closed chan struct{}
	once   sync.Once
}

type blockingCloseSink struct {
	release chan struct{}
	closed  chan struct{}
}

func (sink *blockingCloseSink) Write(value []byte) (int, error) {
	return len(value), nil
}

func (sink *blockingCloseSink) Close() {
	close(sink.closed)
	<-sink.release
}

func newRouterTestSink() *routerTestSink {
	return &routerTestSink{writes: make(chan string, 2), closed: make(chan struct{})}
}

func (sink *routerTestSink) Write(value []byte) (int, error) {
	sink.writes <- string(value)
	return len(value), nil
}

func (sink *routerTestSink) Close() {
	sink.once.Do(func() { close(sink.closed) })
}

func TestRouterReplacesAndClosesRemoteSinks(t *testing.T) {
	router := NewRouter()
	first := newRouterTestSink()
	second := newRouterTestSink()
	router.Replace([]Sink{first})
	if _, err := router.Write([]byte("before")); err != nil {
		t.Fatal(err)
	}
	if got := <-first.writes; got != "before" {
		t.Fatalf("first sink wrote %q", got)
	}
	router.Replace([]Sink{second})
	select {
	case <-first.closed:
	case <-time.After(time.Second):
		t.Fatal("replaced sink was not closed")
	}
	if _, err := router.Write([]byte("after")); err != nil {
		t.Fatal(err)
	}
	if got := <-second.writes; got != "after" {
		t.Fatalf("current sink wrote %q", got)
	}
	router.Close()
	select {
	case <-second.closed:
	default:
		t.Fatal("active sink was not closed")
	}
}

func TestRouterCloseContextBoundsRemoteFlush(t *testing.T) {
	router := NewRouter()
	sink := &blockingCloseSink{release: make(chan struct{}), closed: make(chan struct{})}
	router.Replace([]Sink{sink})

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if err := router.CloseContext(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("CloseContext error = %v, want deadline exceeded", err)
	}
	select {
	case <-sink.closed:
	case <-time.After(time.Second):
		t.Fatal("CloseContext did not start closing the sink")
	}
	close(sink.release)
	router.Close()
}
