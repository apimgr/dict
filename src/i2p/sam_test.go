package i2p

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestI2PBase64UsesSAMAlphabet(t *testing.T) {
	value := []byte{0xfb, 0xff, 0xff}
	encoded := encodeI2PBase64(value)
	if encoded != "-~~~" {
		t.Fatalf("I2P base64 = %q, want -~~~", encoded)
	}
	decoded, err := decodeI2PBase64(encoded)
	if err != nil || string(decoded) != string(value) {
		t.Fatalf("I2P base64 round trip = %x, %v", decoded, err)
	}
}

func TestDecodeDestinationUsesCertificateLength(t *testing.T) {
	key := make([]byte, 600)
	binary.BigEndian.PutUint16(key[385:387], 4)
	encoded := encodeI2PBase64(key)
	destination, err := decodeDestination(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if len(destination) != 391 {
		t.Fatalf("destination length = %d, want 391", len(destination))
	}
}

func TestParseSAMReplyHandlesQuotedFields(t *testing.T) {
	reply, err := parseSAMReply(`SESSION STATUS RESULT=I2P_ERROR MESSAGE="router is starting"`)
	if err != nil {
		t.Fatal(err)
	}
	if reply.topic != "SESSION" || reply.action != "STATUS" || reply.values["RESULT"] != "I2P_ERROR" || reply.values["MESSAGE"] != "router is starting" {
		t.Fatalf("unexpected SAM reply: %#v", reply)
	}
}

func TestParseSAMReplyRejectsMalformedQuotedField(t *testing.T) {
	if _, err := parseSAMReply(`SESSION STATUS MESSAGE="unfinished`); err == nil || !strings.Contains(err.Error(), "malformed") {
		t.Fatalf("malformed reply error = %v", err)
	}
}

func TestB32AddressShape(t *testing.T) {
	destination := make([]byte, 391)
	binary.BigEndian.PutUint16(destination[385:387], 4)
	address := b32Address(destination)
	if address != "2gqojishy4iphofa32eliw6kouz3g7myvxlshvq5vb6m3u24hxvq.b32.i2p" {
		t.Fatalf("derived I2P address = %q, want known vector", address)
	}
}

func TestI2PDConfigDisablesUnneededServices(t *testing.T) {
	config := renderI2PDConfig(43210, "/var/log/dict/i2pd.log", "/usr/share/i2pd/certificates")
	for _, expected := range []string{
		"port = 43210", "certsdir = /usr/share/i2pd/certificates", "notransit = true", "floodfill = false",
		"[http]\nenabled = false", "[httpproxy]\nenabled = false", "[socksproxy]\nenabled = false",
		"[bob]\nenabled = false", "[i2cp]\nenabled = false", "[i2pcontrol]\nenabled = false", "[upnp]\nenabled = false",
	} {
		if !strings.Contains(config, expected) {
			t.Errorf("i2pd config missing %q", expected)
		}
	}
	for _, forbidden := range []string{"port = 7070", "port = 4444", "port = 4447", "port = 7654", "port = 7656"} {
		if strings.Contains(config, forbidden) {
			t.Errorf("i2pd config contains forbidden service %q", forbidden)
		}
	}
}

func TestLoadExistingKeyReusesItAndRepairsPermissions(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "i2p", "site")
	if err := os.MkdirAll(directory, 0755); err != nil {
		t.Fatal(err)
	}
	key := make([]byte, 600)
	binary.BigEndian.PutUint16(key[385:387], 4)
	privateKey := encodeI2PBase64(key)
	path := filepath.Join(directory, "site-keys.dat")
	if err := os.WriteFile(path, []byte(privateKey), 0644); err != nil {
		t.Fatal(err)
	}
	got, err := loadOrCreateKey(nil, nil, path)
	if err != nil || got != privateKey {
		t.Fatalf("reused I2P key = %t, %v", got == privateKey, err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("key mode = %v", info.Mode().Perm())
	}
	dirInfo, err := os.Stat(directory)
	if err != nil {
		t.Fatal(err)
	}
	if dirInfo.Mode().Perm() != 0700 {
		t.Fatalf("key directory mode = %v", dirInfo.Mode().Perm())
	}
}

func TestLoadCorruptExistingKeyDoesNotRegenerate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "site-keys.dat")
	if err := os.WriteFile(path, []byte("corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOrCreateKey(nil, nil, path); err == nil {
		t.Fatal("corrupt key was accepted or regenerated")
	}
	value, err := os.ReadFile(path)
	if err != nil || string(value) != "corrupt" {
		t.Fatalf("corrupt key contents changed: %q, %v", value, err)
	}
}

func TestCreateSAMForwardPersistsKeyBeforeSessionAndUsesSecondSilentSocket(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	keyBytes := make([]byte, 600)
	binary.BigEndian.PutUint16(keyBytes[385:387], 4)
	privateKey := encodeI2PBase64(keyBytes)
	keysPath := filepath.Join(t.TempDir(), "i2p", "site", "site-keys.dat")
	var accepted atomic.Int32
	var sessionID atomic.Value
	serverErr := make(chan error, 1)
	go func() {
		for {
			connection, acceptErr := listener.Accept()
			if acceptErr != nil {
				serverErr <- acceptErr
				return
			}
			accepted.Add(1)
			go func() {
				defer func() { _ = connection.Close() }()
				reader := bufio.NewReader(connection)
				if _, readErr := reader.ReadString('\n'); readErr != nil {
					serverErr <- readErr
					return
				}
				_, _ = fmt.Fprintln(connection, "HELLO REPLY RESULT=OK VERSION=3.3")
				for {
					command, readErr := reader.ReadString('\n')
					if readErr != nil {
						serverErr <- readErr
						return
					}
					switch {
					case strings.HasPrefix(command, "DEST GENERATE "):
						_, _ = fmt.Fprintf(connection, "DEST REPLY RESULT=OK PUB=public PRIV=%s\n", privateKey)
					case strings.HasPrefix(command, "SESSION CREATE "):
						contents, fileErr := os.ReadFile(keysPath)
						info, statErr := os.Stat(keysPath)
						if fileErr != nil || statErr != nil || string(contents) != privateKey || info.Mode().Perm() != 0600 {
							serverErr <- fmt.Errorf("destination key was not persisted privately before SESSION CREATE")
							return
						}
						fields := strings.Fields(command)
						for _, field := range fields {
							if strings.HasPrefix(field, "ID=") {
								sessionID.Store(strings.TrimPrefix(field, "ID="))
							}
						}
						_, _ = fmt.Fprintln(connection, "SESSION STATUS RESULT=OK")
						return
					case strings.HasPrefix(command, "STREAM FORWARD "):
						if !strings.Contains(command, "SILENT=true") || !strings.Contains(command, "HOST=127.0.0.1") {
							serverErr <- fmt.Errorf("forward command omitted required loopback or SILENT option")
							return
						}
						if !strings.Contains(command, "ID="+sessionID.Load().(string)) {
							serverErr <- fmt.Errorf("forward command did not use the session identifier")
							return
						}
						_, _ = fmt.Fprintln(connection, "STREAM STATUS RESULT=OK")
						return
					default:
						serverErr <- fmt.Errorf("unexpected SAM command")
						return
					}
				}
			}()
		}
	}()

	service := &Service{connectionDone: make(chan struct{}, 1)}
	address, err := createSAMForward(context.Background(), listener.Addr().String(), keysPath, 12345, service)
	if err != nil {
		t.Fatal(err)
	}
	if len(address) != 60 || accepted.Load() != 2 {
		t.Fatalf("I2P address/socket count = %q/%d, want 60 characters/two sockets", address, accepted.Load())
	}
	select {
	case err := <-serverErr:
		t.Fatal(err)
	case <-time.After(20 * time.Millisecond):
	}
	if err := service.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestI2PTransportHeadersAreStripped(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.Header.Set("X-I2P-Peer", "untrusted")
	request.Header.Set("X-Request-Id", "retained")
	var peerHeader, requestID string
	handler := stripI2PHeaders(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		peerHeader = r.Header.Get("X-I2P-Peer")
		requestID = r.Header.Get("X-Request-Id")
	}))
	handler.ServeHTTP(httptest.NewRecorder(), request)
	if peerHeader != "" || requestID != "retained" {
		t.Fatalf("I2P header filtering left %q and retained %q", peerHeader, requestID)
	}
}

func TestRuntimeAppliesConfigChangesAfterStartup(t *testing.T) {
	states := make(chan string, 4)
	runtime := NewRuntime(Config{Enabled: false, OnState: func(state string, _ *Service, _ error) { states <- state }})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		runtime.Run(ctx, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	}()
	select {
	case state := <-states:
		if state != "disabled" {
			t.Fatalf("initial I2P state = %q", state)
		}
	case <-time.After(time.Second):
		t.Fatal("runtime did not report disabled state")
	}
	root := t.TempDir()
	runtime.UpdateConfig(Config{
		Enabled: true, Binary: filepath.Join(root, "missing-i2pd"), ConfigDir: root,
		DataDir: root, LogDir: root, OnState: func(state string, _ *Service, _ error) { states <- state },
	})
	select {
	case state := <-states:
		if state != "no_provider" {
			t.Fatalf("reloaded I2P state = %q, want no_provider", state)
		}
	case <-time.After(time.Second):
		t.Fatal("runtime did not apply the enabled configuration")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("runtime did not stop after context cancellation")
	}
}

func TestRuntimeHealthCheckRequestsRecoveryWhenServiceIsMissing(t *testing.T) {
	runtime := NewRuntime(Config{Enabled: true})
	if err := runtime.HealthCheck(context.Background()); err != nil {
		t.Fatal(err)
	}
	select {
	case <-runtime.recover:
	default:
		t.Fatal("health check did not request provider recovery")
	}
}

func TestRuntimeHealthCheckDoesNotInterruptProviderStartup(t *testing.T) {
	runtime := NewRuntime(Config{Enabled: true})
	runtime.setStarting(true)
	if err := runtime.HealthCheck(context.Background()); err != nil {
		t.Fatal(err)
	}
	select {
	case <-runtime.recover:
		t.Fatal("health check requested recovery during provider startup")
	default:
	}
}

func TestRuntimeRegenerationRequiresEnabledI2PAndQueuesRequest(t *testing.T) {
	disabled := NewRuntime(Config{})
	if err := disabled.RegenerateAddress(context.Background()); err == nil {
		t.Fatal("disabled I2P runtime accepted address regeneration")
	}
	enabled := NewRuntime(Config{Enabled: true})
	if err := enabled.RegenerateAddress(context.Background()); err != nil {
		t.Fatal(err)
	}
	select {
	case <-enabled.regenerate:
	default:
		t.Fatal("address regeneration request was not queued")
	}
}

func TestRemoveSiteDataRemovesOnlyTheManagedSiteDirectory(t *testing.T) {
	root := t.TempDir()
	siteDir := filepath.Join(root, "i2p", "site")
	otherDir := filepath.Join(root, "i2p", "router")
	if err := os.MkdirAll(siteDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(otherDir, 0700); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(siteDir, "site-keys.dat")
	otherPath := filepath.Join(otherDir, "router.dat")
	if err := os.WriteFile(keyPath, []byte("private"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(otherPath, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := removeSiteData(root); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(siteDir); !os.IsNotExist(err) {
		t.Fatalf("managed site directory remains: %v", err)
	}
	if contents, err := os.ReadFile(otherPath); err != nil || string(contents) != "keep" {
		t.Fatalf("unrelated I2P data changed: %q, %v", contents, err)
	}
}

func TestRemoveSiteDataRejectsSymlinkedSiteDirectory(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(t.TempDir(), "external")
	if err := os.Mkdir(target, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "i2p"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(root, "i2p", "site")); err != nil {
		t.Skipf("symlink creation is unavailable: %v", err)
	}
	if err := removeSiteData(root); err == nil {
		t.Fatal("symlinked I2P site path was accepted")
	}
	if info, err := os.Stat(target); err != nil || !info.IsDir() {
		t.Fatalf("external symlink target changed: %v", err)
	}
}

func TestRemoveSiteDataRejectsSymlinkedI2PParent(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(t.TempDir(), "external")
	if err := os.MkdirAll(filepath.Join(target, "site"), 0700); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(target, "site", "site-keys.dat")
	if err := os.WriteFile(keyPath, []byte("private"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(root, "i2p")); err != nil {
		t.Skipf("symlink creation is unavailable: %v", err)
	}
	if err := removeSiteData(root); err == nil {
		t.Fatal("symlinked I2P parent was accepted")
	}
	if contents, err := os.ReadFile(keyPath); err != nil || string(contents) != "private" {
		t.Fatalf("external I2P key changed: %q, %v", contents, err)
	}
}

func TestRuntimeAddressRegenerationRestartsWithANewSAMDestination(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	var generated atomic.Uint32
	go func() {
		for {
			connection, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			go func() {
				defer func() { _ = connection.Close() }()
				reader := bufio.NewReader(connection)
				if _, readErr := reader.ReadString('\n'); readErr != nil {
					return
				}
				_, _ = fmt.Fprintln(connection, "HELLO REPLY RESULT=OK VERSION=3.3")
				for {
					command, readErr := reader.ReadString('\n')
					if readErr != nil {
						return
					}
					switch {
					case strings.HasPrefix(command, "DEST GENERATE "):
						key := make([]byte, 600)
						key[0] = byte(generated.Add(1))
						binary.BigEndian.PutUint16(key[385:387], 4)
						_, _ = fmt.Fprintf(connection, "DEST REPLY RESULT=OK PUB=public PRIV=%s\n", encodeI2PBase64(key))
					case strings.HasPrefix(command, "SESSION CREATE "):
						_, _ = fmt.Fprintln(connection, "SESSION STATUS RESULT=OK")
					case strings.HasPrefix(command, "STREAM FORWARD "):
						_, _ = fmt.Fprintln(connection, "STREAM STATUS RESULT=OK")
					case strings.HasPrefix(command, "QUIT"):
						_, _ = fmt.Fprintln(connection, "QUIT REPLY RESULT=OK")
						return
					default:
						return
					}
				}
			}()
		}
	}()

	root := t.TempDir()
	addresses := make(chan string, 4)
	runtime := NewRuntime(Config{
		Enabled: true, Binary: filepath.Join(root, "missing-i2pd"), SAMAddress: listener.Addr().String(),
		ConfigDir: root, DataDir: root, LogDir: root,
		OnState: func(state string, service *Service, _ error) {
			if state == "running" && service != nil {
				addresses <- service.Address()
			}
		},
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		runtime.Run(ctx, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	}()
	readAddress := func() string {
		t.Helper()
		select {
		case address := <-addresses:
			return address
		case <-time.After(5 * time.Second):
			t.Fatal("I2P runtime did not become ready")
			return ""
		}
	}
	firstAddress := readAddress()
	if err := runtime.RegenerateAddress(context.Background()); err != nil {
		t.Fatal(err)
	}
	secondAddress := readAddress()
	if firstAddress == secondAddress {
		t.Fatalf("I2P address did not change after regeneration: %s", firstAddress)
	}
	contents, err := os.ReadFile(filepath.Join(root, "i2p", "site", "site-keys.dat"))
	if err != nil {
		t.Fatal(err)
	}
	if generated.Load() != 2 || len(contents) == 0 {
		t.Fatalf("destination generation count and persisted key = %d/%d", generated.Load(), len(contents))
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("I2P runtime did not stop")
	}
}
