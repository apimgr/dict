package notify

import (
	"net/netip"
	"strings"
)

func parseRouteGetGateway(output string) string {
	for _, line := range strings.Split(output, "\n") {
		key, value, found := strings.Cut(strings.TrimSpace(line), ":")
		if !found || !strings.EqualFold(strings.TrimSpace(key), "gateway") {
			continue
		}
		return validIPv4(strings.TrimSpace(value))
	}
	return ""
}

func parseWindowsRouteGateway(output string) string {
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 || fields[0] != "0.0.0.0" || fields[1] != "0.0.0.0" {
			continue
		}
		if gateway := validIPv4(fields[2]); gateway != "" && gateway != "0.0.0.0" {
			return gateway
		}
	}
	return ""
}

func validIPv4(value string) string {
	address, err := netip.ParseAddr(value)
	if err != nil || !address.Is4() || address.IsUnspecified() {
		return ""
	}
	return address.String()
}
