//go:build linux

package notify

import "testing"

func TestParseLinuxDefaultGateway(t *testing.T) {
	contents := "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\n" +
		"eth0 00000000 0102A8C0 0003 0 0 100 00000000 0 0 0\n" +
		"eth1 00000000 0100000A 0001 0 0 100 00000000 0 0 0\n"
	if got := parseLinuxDefaultGateway(contents); got != "192.168.2.1" {
		t.Fatalf("gateway = %q, want 192.168.2.1", got)
	}
	if got := parseLinuxDefaultGateway("header only\neth0 00000000 00000000 0003 0 0 100 00000000 0 0 0"); got != "" {
		t.Fatalf("zero gateway = %q, want empty", got)
	}
}
