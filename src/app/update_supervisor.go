package app

import "strings"

func supervisedUpdateParentName(name string) bool {
	switch strings.TrimSpace(name) {
	case "daemon", "launchd", "runsv", "s6-supervise", "systemd":
		return true
	default:
		return false
	}
}
