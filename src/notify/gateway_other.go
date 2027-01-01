//go:build !linux

package notify

import (
	"context"
	"os/exec"
	"runtime"
	"time"
)

func defaultGatewayIPv4() string {
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()

	switch runtime.GOOS {
	case "darwin", "freebsd":
		output, err := exec.CommandContext(ctx, "route", "-n", "get", "-inet", "default").Output()
		if err != nil {
			return ""
		}
		return parseRouteGetGateway(string(output))
	case "windows":
		output, err := exec.CommandContext(ctx, "route.exe", "print", "-4").Output()
		if err != nil {
			return ""
		}
		return parseWindowsRouteGateway(string(output))
	default:
		return ""
	}
}
