package server

import (
	"net/netip"
	"testing"
)

func TestSelectGlobalPublicIPPrioritizesWiredAndIPv6(t *testing.T) {
	addresses := []interfaceAddress{
		{name: "wlan0", priority: networkInterfacePriority("wlan0"), address: netip.MustParseAddr("2001:4860:4860::8888")},
		{name: "eth0", priority: networkInterfacePriority("eth0"), address: netip.MustParseAddr("8.8.8.8")},
		{name: "eth0", priority: networkInterfacePriority("eth0"), address: netip.MustParseAddr("2001:4860:4860::8844")},
	}
	if got := selectGlobalPublicIP(addresses); got != "2001:4860:4860::8844" {
		t.Fatalf("selected global IP = %q, want wired IPv6 address", got)
	}
}

func TestSelectGlobalPublicIPUsesStableInterfaceOrdering(t *testing.T) {
	addresses := []interfaceAddress{
		{name: "eth1", priority: networkInterfacePriority("eth1"), address: netip.MustParseAddr("198.51.100.2")},
		{name: "eth0", priority: networkInterfacePriority("eth0"), address: netip.MustParseAddr("203.0.113.2")},
	}
	if got := selectGlobalPublicIP(addresses); got != "203.0.113.2" {
		t.Fatalf("selected global IP = %q, want first wired interface address", got)
	}
}

func TestVirtualInterfaceNamesAreExcluded(t *testing.T) {
	for _, name := range []string{"lo0", "docker0", "br-test", "veth1", "incusbr0", "lxc0", "lxdbr0", "virbr0", "vnet0", "tun0", "tap0", "wg0", "tailscale0", "utun2", "podman0", "cni0", "flannel.1", "calico123"} {
		if !virtualInterface(name) {
			t.Errorf("virtual interface %q was not excluded", name)
		}
	}
	for _, name := range []string{"eth0", "enp2s0", "wlan0", "wifi0"} {
		if virtualInterface(name) {
			t.Errorf("physical interface %q was excluded", name)
		}
	}
}

func TestGlobalPublicAddressRejectsPrivateAndLocalRanges(t *testing.T) {
	for _, value := range []string{"10.0.0.1", "172.16.0.1", "192.168.0.1", "127.0.0.1", "169.254.1.1", "::1", "fc00::1", "fe80::1", "224.0.0.1"} {
		if globalPublicAddress(netip.MustParseAddr(value)) {
			t.Errorf("accepted non-public address %q", value)
		}
	}
	for _, value := range []string{"8.8.8.8", "2001:4860:4860::8888"} {
		if !globalPublicAddress(netip.MustParseAddr(value)) {
			t.Errorf("rejected public address %q", value)
		}
	}
}
