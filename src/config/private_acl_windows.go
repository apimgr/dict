//go:build windows

package config

import (
	"fmt"
	"os/exec"
	"os/user"
	"strings"

	"golang.org/x/sys/windows"
)

const windowsServiceAccount = `NT SERVICE\dict`

func windowsSystemMode() bool {
	identity, err := user.Current()
	username := ""
	if err == nil {
		username = identity.Username
	}
	return windowsSystemModeFor(username, windows.GetCurrentProcessToken().IsElevated())
}

func windowsSystemModeFor(username string, elevated bool) bool {
	return elevated || strings.EqualFold(username, windowsServiceAccount)
}

func enforcePrivateACL(path string, directory bool) error {
	if !windowsSystemMode() {
		return nil
	}
	return enforcePrivateACLWith(path, directory, runICACLS)
}

func enforcePrivateACLWith(path string, directory bool, run func(...string) error) error {
	permission := "F"
	if directory {
		permission = "(OI)(CI)F"
	}
	if err := run(path, "/reset"); err != nil {
		return fmt.Errorf("reset private ACL: %w", err)
	}
	arguments := []string{
		path, "/inheritance:r", "/grant:r",
		windowsServiceAccount + ":" + permission,
		`NT AUTHORITY\SYSTEM:` + permission,
		`BUILTIN\Administrators:` + permission,
	}
	if err := run(arguments...); err != nil {
		return fmt.Errorf("protect private ACL: %w", err)
	}
	return nil
}

func runICACLS(arguments ...string) error {
	output, err := exec.Command("icacls.exe", arguments...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("icacls failed: %w: %s", err, strings.TrimSpace(string(output)))
	}
	return nil
}
