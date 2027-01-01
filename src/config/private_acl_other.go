//go:build !windows

package config

func windowsSystemMode() bool { return false }

func enforcePrivateACL(string, bool) error { return nil }
