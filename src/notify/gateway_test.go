package notify

import "testing"

func TestParseRouteGetGateway(t *testing.T) {
	output := "   route to: default\n destination: default\n    gateway: 192.168.1.1\n  interface: en0\n"
	if got := parseRouteGetGateway(output); got != "192.168.1.1" {
		t.Fatalf("gateway = %q, want 192.168.1.1", got)
	}
	for _, invalid := range []string{"gateway: fe80::1", "gateway: 0.0.0.0", "gateway: invalid"} {
		if got := parseRouteGetGateway(invalid); got != "" {
			t.Errorf("gateway for %q = %q, want empty", invalid, got)
		}
	}
}

func TestParseWindowsRouteGateway(t *testing.T) {
	output := "IPv4 Route Table\nNetwork Destination Netmask Gateway Interface Metric\n          0.0.0.0          0.0.0.0     10.0.2.2      10.0.2.15     25\n"
	if got := parseWindowsRouteGateway(output); got != "10.0.2.2" {
		t.Fatalf("gateway = %q, want 10.0.2.2", got)
	}
	if got := parseWindowsRouteGateway("0.0.0.0 0.0.0.0 On-link 10.0.2.15 25"); got != "" {
		t.Fatalf("on-link route gateway = %q, want empty", got)
	}
}
