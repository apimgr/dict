package tor

import (
	"context"
	"testing"
	"time"
)

func TestRequestRestartQueuesWithoutWaitingForManager(t *testing.T) {
	runtime := NewRuntime(Config{})

	started := time.Now()
	if err := runtime.RequestRestart(context.Background()); err != nil {
		t.Fatalf("queue restart request: %v", err)
	}
	if elapsed := time.Since(started); elapsed > 100*time.Millisecond {
		t.Fatalf("restart request waited for manager: %s", elapsed)
	}
	if got := len(runtime.restart); got != 1 {
		t.Fatalf("queued restart requests = %d, want 1", got)
	}
	if err := runtime.RequestRestart(context.Background()); err != nil {
		t.Fatalf("coalesce restart request: %v", err)
	}
	if got := len(runtime.restart); got != 1 {
		t.Fatalf("queued restart requests after coalescing = %d, want 1", got)
	}
}

func TestRequestRestartRejectsCancelledContext(t *testing.T) {
	runtime := NewRuntime(Config{})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if err := runtime.RequestRestart(ctx); err != context.Canceled {
		t.Fatalf("cancelled restart request error = %v, want %v", err, context.Canceled)
	}
	if got := len(runtime.restart); got != 0 {
		t.Fatalf("queued restart requests after cancellation = %d, want 0", got)
	}
}

func TestManagerRetryDelayIsInterruptedByRestartRequest(t *testing.T) {
	requests := make(chan struct{}, 1)
	requests <- struct{}{}
	retries := 0
	started := time.Now()

	if !waitRuntimeRetry(context.Background(), []time.Duration{time.Hour}, &retries, requests) {
		t.Fatal("restart request did not interrupt manager retry delay")
	}
	if elapsed := time.Since(started); elapsed > 100*time.Millisecond {
		t.Fatalf("restart request waited for retry delay: %s", elapsed)
	}
}
