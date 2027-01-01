package banner

import (
	"sync"
	"testing"
	"time"
)

type blockedConsoleOutput struct {
	entered chan struct{}
	release chan struct{}
}

func (output *blockedConsoleOutput) Write(contents []byte) (int, error) {
	output.entered <- struct{}{}
	<-output.release
	return len(contents), nil
}

func TestConsoleWriterSerializesWithBannerPrint(t *testing.T) {
	output := &blockedConsoleOutput{
		entered: make(chan struct{}, 2),
		release: make(chan struct{}),
	}
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(output.release) }) }
	defer release()

	logDone := make(chan error, 1)
	go func() {
		_, err := ConsoleWriter(output).Write([]byte("log line\n"))
		logDone <- err
	}()
	<-output.entered

	bannerStarted := make(chan struct{})
	bannerDone := make(chan error, 1)
	go func() {
		close(bannerStarted)
		bannerDone <- Print(output, Banner{Groups: [][]Line{{{Plain: "server started"}}}}, RenderOptions{Width: 80})
	}()
	<-bannerStarted
	select {
	case <-output.entered:
		t.Fatal("banner write overlapped the console log write")
	case <-time.After(20 * time.Millisecond):
	}

	release()
	if err := <-logDone; err != nil {
		t.Fatalf("console log write failed: %v", err)
	}
	if err := <-bannerDone; err != nil {
		t.Fatalf("banner write failed: %v", err)
	}
	select {
	case <-output.entered:
	default:
		t.Fatal("banner did not write after the console log")
	}
}
