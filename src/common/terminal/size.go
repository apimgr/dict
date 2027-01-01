package terminal

import (
	"context"
	"os"
	"sync"

	"golang.org/x/term"
)

type SizeMode int

const (
	SizeModeMicro SizeMode = iota
	SizeModeMinimal
	SizeModeCompact
	SizeModeStandard
	SizeModeWide
	SizeModeUltrawide
	SizeModeMassive
)

type TerminalSize struct {
	Cols int
	Rows int
	Mode SizeMode
}

// SizeWatcher keeps the most recently observed terminal dimensions.
type SizeWatcher struct {
	mu       sync.RWMutex
	output   *os.File
	readSize func(*os.File) (int, int, error)
	size     TerminalSize
}

// StartSizeWatcher reads the current terminal size and tracks resizes until ctx is canceled.
func StartSizeWatcher(ctx context.Context, output *os.File) *SizeWatcher {
	watcher := &SizeWatcher{
		output: output, readSize: func(file *os.File) (int, int, error) { return term.GetSize(int(file.Fd())) },
		size: TerminalSize{Cols: 80, Rows: 24, Mode: ModeForSize(80, 24)},
	}
	if watcher.refresh() {
		go watchTerminalSize(ctx, output, func() { watcher.refresh() })
	}
	return watcher
}

// Current returns the latest terminal dimensions, or the standard fallback when unavailable.
func (watcher *SizeWatcher) Current() TerminalSize {
	if watcher == nil {
		return TerminalSize{Cols: 80, Rows: 24, Mode: ModeForSize(80, 24)}
	}
	watcher.refresh()
	watcher.mu.RLock()
	defer watcher.mu.RUnlock()
	return watcher.size
}

func (watcher *SizeWatcher) refresh() bool {
	if watcher.output == nil || watcher.readSize == nil {
		return false
	}
	cols, rows, err := watcher.readSize(watcher.output)
	if err != nil || cols <= 0 || rows <= 0 {
		return false
	}
	return watcher.update(cols, rows)
}

func (watcher *SizeWatcher) update(cols, rows int) bool {
	if cols <= 0 || rows <= 0 {
		return false
	}
	watcher.mu.Lock()
	watcher.size = TerminalSize{Cols: cols, Rows: rows, Mode: ModeForSize(cols, rows)}
	watcher.mu.Unlock()
	return true
}

func GetTerminalSize() TerminalSize {
	cols, rows, _ := term.GetSize(int(os.Stdout.Fd()))
	if cols <= 0 {
		cols = 80
	}
	if rows <= 0 {
		rows = 24
	}
	return TerminalSize{Cols: cols, Rows: rows, Mode: ModeForSize(cols, rows)}
}

func ModeForSize(cols, rows int) SizeMode {
	switch {
	case cols < 40 || rows < 10:
		return SizeModeMicro
	case cols < 60 || rows < 16:
		return SizeModeMinimal
	case cols < 80 || rows < 24:
		return SizeModeCompact
	case cols < 120 || rows < 40:
		return SizeModeStandard
	case cols < 200 || rows < 60:
		return SizeModeWide
	case cols < 400 || rows < 80:
		return SizeModeUltrawide
	default:
		return SizeModeMassive
	}
}

func (mode SizeMode) ShowBorders() bool {
	return mode >= SizeModeCompact
}

func (mode SizeMode) ShowSidebar() bool {
	return mode >= SizeModeWide
}

func (mode SizeMode) ShowIcons() bool {
	return mode >= SizeModeMinimal
}
