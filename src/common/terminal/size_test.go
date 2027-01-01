package terminal

import (
	"os"
	"testing"
)

func TestCalculateSizeModeUsesDocumentedBreakpoints(t *testing.T) {
	for _, test := range []struct {
		cols int
		rows int
		want SizeMode
	}{
		{39, 24, SizeModeMicro},
		{40, 10, SizeModeMinimal},
		{60, 16, SizeModeCompact},
		{80, 24, SizeModeStandard},
		{120, 40, SizeModeWide},
		{200, 60, SizeModeUltrawide},
		{400, 80, SizeModeMassive},
		{120, 15, SizeModeMinimal},
	} {
		if got := ModeForSize(test.cols, test.rows); got != test.want {
			t.Errorf("ModeForSize(%d, %d) = %d, want %d", test.cols, test.rows, got, test.want)
		}
	}
}

func TestSizeWatcherTracksValidDimensionsAndKeepsLastKnownSize(t *testing.T) {
	watcher := &SizeWatcher{size: TerminalSize{Cols: 80, Rows: 24, Mode: SizeModeStandard}}
	if !watcher.update(121, 41) {
		t.Fatal("valid terminal dimensions were rejected")
	}
	if got := watcher.Current(); got.Cols != 121 || got.Rows != 41 || got.Mode != SizeModeWide {
		t.Fatalf("updated terminal size = %+v", got)
	}
	if watcher.update(0, 40) {
		t.Fatal("invalid terminal dimensions were accepted")
	}
	if got := watcher.Current(); got.Cols != 121 || got.Rows != 41 || got.Mode != SizeModeWide {
		t.Fatalf("invalid dimensions replaced last known size: %+v", got)
	}
}

func TestNilSizeWatcherReturnsStandardFallback(t *testing.T) {
	var watcher *SizeWatcher
	if got := watcher.Current(); got.Cols != 80 || got.Rows != 24 || got.Mode != SizeModeStandard {
		t.Fatalf("nil watcher size = %+v", got)
	}
}

func TestSizeWatcherCurrentRefreshesTheSizeAtReadTime(t *testing.T) {
	watcher := &SizeWatcher{
		output: os.Stdout,
		readSize: func(*os.File) (int, int, error) {
			return 61, 20, nil
		},
		size: TerminalSize{Cols: 80, Rows: 24, Mode: SizeModeStandard},
	}
	if got := watcher.Current(); got.Cols != 61 || got.Rows != 20 || got.Mode != SizeModeCompact {
		t.Fatalf("Current() = %+v, want latest terminal dimensions", got)
	}
}
