package tor

import (
	"net"
	"strings"
	"testing"

	"github.com/pires/go-proxyproto"
)

func TestRenderTorrcUsesDedicatedBackendAndDisablesUnusedSOCKS(t *testing.T) {
	config := Config{ConfigDir: "/config", DataDir: "/data"}
	torrc := renderTorrc(config, "/data/tor", "/data/tor/control_port", 64017)
	for _, required := range []string{
		"ControlPort 127.0.0.1:auto",
		"ControlPortWriteToFile \"/data/tor/control_port\"",
		"DisableNetwork 1",
		"SocksPort 0",
		"HiddenServiceDir \"/data/tor/site\"",
		"HiddenServicePort 80 127.0.0.1:64017",
		"HiddenServiceExportCircuitID haproxy",
	} {
		if !strings.Contains(torrc, required) {
			t.Errorf("torrc missing %q", required)
		}
	}
	if strings.Contains(torrc, "9050") || strings.Contains(torrc, "9051") {
		t.Fatal("torrc contains a fixed default Tor port")
	}
}

func TestTorProxyListenerRequiresLoopbackPeerAndProxyProtocol(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := listener.Close(); err != nil {
			t.Errorf("close listener: %v", err)
		}
	}()
	proxyListener, ok := newProxyListener(listener).(*proxyproto.Listener)
	if !ok {
		t.Fatal("Tor backend listener is not PROXY-protocol aware")
	}
	local, err := proxyListener.ConnPolicy(proxyproto.ConnPolicyOptions{Upstream: &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 1234}})
	if err != nil || local != proxyproto.REQUIRE {
		t.Fatalf("loopback policy = %v, %v; want REQUIRE", local, err)
	}
	remote, err := proxyListener.ConnPolicy(proxyproto.ConnPolicyOptions{Upstream: &net.TCPAddr{IP: net.ParseIP("203.0.113.10"), Port: 1234}})
	if err != nil || remote != proxyproto.REJECT {
		t.Fatalf("remote policy = %v, %v; want REJECT", remote, err)
	}
}

func TestRenderTorrcEnablesOnlyLoopbackSOCKSWhenRequested(t *testing.T) {
	config := Config{DataDir: "/data", UseNetwork: true}
	torrc := renderTorrc(config, "/data/tor", "/data/tor/control_port", 64018)
	if !strings.Contains(torrc, "SocksPort 127.0.0.1:auto") {
		t.Fatal("outbound Tor networking did not select an automatic loopback SOCKS port")
	}
	if strings.Contains(torrc, "SocksPort 0") {
		t.Fatal("outbound Tor networking was disabled")
	}
}

func TestParseControlPortRequiresExactLoopbackRecord(t *testing.T) {
	for _, test := range []struct {
		input string
		valid bool
	}{
		{input: "PORT=127.0.0.1:49152\n", valid: true},
		{input: "PORT=127.0.0.1:0\n"},
		{input: "PORT=0.0.0.0:49152\n"},
		{input: "PORT=127.0.0.1:49152\nextra\n"},
	} {
		_, valid := parseControlPort([]byte(test.input))
		if valid != test.valid {
			t.Errorf("parseControlPort(%q) valid = %t, want %t", test.input, valid, test.valid)
		}
	}
}
