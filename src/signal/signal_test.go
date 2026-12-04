package signal

import (
	"context"
	"testing"
)

func TestContextStopIsIdempotent(t *testing.T) {
	ctx, stop := Context(context.Background(), Handlers{})
	stop()
	stop()
	if ctx.Err() == nil {
		t.Fatal("stop did not cancel context")
	}
}
