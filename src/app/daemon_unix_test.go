//go:build !windows

package app

import "testing"

func TestDaemonChildEnvironmentSetsOneMarker(t *testing.T) {
	got := daemonChildEnvironment([]string{"PATH=/bin", "_DAEMON_CHILD=0", "HOME=/tmp"})
	markers := 0
	for _, value := range got {
		if value == "_DAEMON_CHILD=1" {
			markers++
		}
		if value == "_DAEMON_CHILD=0" {
			t.Fatal("old daemon child marker was retained")
		}
	}
	if markers != 1 {
		t.Fatalf("daemon child markers = %d, want one: %#v", markers, got)
	}
}
