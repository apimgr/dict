package server

import (
	"net"
	"net/netip"
	"sort"
	"strings"
)

type interfaceAddress struct {
	name     string
	priority int
	address  netip.Addr
}

func GlobalPublicIP() string {
	interfaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	addresses := make([]interfaceAddress, 0)
	for _, networkInterface := range interfaces {
		if networkInterface.Flags&net.FlagUp == 0 || virtualInterface(networkInterface.Name) {
			continue
		}
		interfacePriority := networkInterfacePriority(networkInterface.Name)
		interfaceAddresses, addressErr := networkInterface.Addrs()
		if addressErr != nil {
			continue
		}
		for _, value := range interfaceAddresses {
			prefix, parseErr := netip.ParsePrefix(value.String())
			if parseErr != nil {
				continue
			}
			address := prefix.Addr().Unmap()
			if globalPublicAddress(address) {
				addresses = append(addresses, interfaceAddress{name: networkInterface.Name, priority: interfacePriority, address: address})
			}
		}
	}
	return selectGlobalPublicIP(addresses)
}

func globalPublicAddress(address netip.Addr) bool {
	return address.IsValid() && address.IsGlobalUnicast() && !address.IsPrivate() && !address.IsLoopback() && !address.IsLinkLocalUnicast()
}

func selectGlobalPublicIP(addresses []interfaceAddress) string {
	sort.Slice(addresses, func(i, j int) bool {
		if addresses[i].priority != addresses[j].priority {
			return addresses[i].priority < addresses[j].priority
		}
		left, right := strings.ToLower(addresses[i].name), strings.ToLower(addresses[j].name)
		if left != right {
			return left < right
		}
		if addresses[i].address.Is6() != addresses[j].address.Is6() {
			return addresses[i].address.Is6()
		}
		return addresses[i].address.Compare(addresses[j].address) < 0
	})
	if len(addresses) == 0 {
		return ""
	}
	return addresses[0].address.String()
}

func networkInterfacePriority(name string) int {
	name = strings.ToLower(name)
	if strings.HasPrefix(name, "eth") || strings.HasPrefix(name, "en") || strings.HasPrefix(name, "em") {
		return 0
	}
	if strings.HasPrefix(name, "wlan") || strings.HasPrefix(name, "wl") || strings.HasPrefix(name, "wifi") {
		return 1
	}
	return 2
}

func virtualInterface(name string) bool {
	name = strings.ToLower(name)
	for _, prefix := range []string{
		"lo", "docker", "br-", "veth", "incus", "lxc", "lxd", "virbr", "vnet", "tun", "tap", "wg",
		"tailscale", "utun", "podman", "cni", "flannel", "calico",
	} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}
