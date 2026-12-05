//go:build windows

package pid

// Check is unused on Windows because the Service Control Manager owns process state.
func Check(string) (bool, int, error) { return false, 0, nil }

// Acquire is a no-op on Windows because the Service Control Manager tracks the process.
func Acquire(string, bool) (func() error, error) { return func() error { return nil }, nil }

// IsContainer reports false because Windows service lifecycle is managed by SCM.
func IsContainer() bool { return false }

// IsApplicationContainer reports false because Windows container defaults are configured by the host.
func IsApplicationContainer() bool { return false }
