package remotelog

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSyslogAddressTransportDefaultsAndUnixRules(t *testing.T) {
	for _, test := range []struct {
		address   string
		transport string
		want      string
		wantError bool
	}{
		{address: "collector.example", transport: "udp", want: "collector.example:514"},
		{address: "collector.example", transport: "tcp", want: "collector.example:514"},
		{address: "collector.example", transport: "tls", want: "collector.example:6514"},
		{address: "[::1]", transport: "udp", want: "[::1]:514"},
		{address: "127.0.0.1:1514", transport: "tcp", want: "127.0.0.1:1514"},
		{address: "/tmp/dict.sock", transport: "udp", want: "/tmp/dict.sock"},
		{address: "/tmp/dict.sock", transport: "tcp", want: "/tmp/dict.sock"},
		{address: "/tmp/dict.sock", transport: "tls", wantError: true},
		{address: "collector.example:0", transport: "tcp", wantError: true},
	} {
		got, err := syslogAddress(test.address, test.transport)
		if (err != nil) != test.wantError || !test.wantError && got != test.want {
			t.Errorf("syslogAddress(%q, %q) = (%q, %v), want (%q, error=%t)", test.address, test.transport, got, err, test.want, test.wantError)
		}
	}
}

func TestSyslogFacilityAndTLSDefaults(t *testing.T) {
	for _, test := range []struct {
		value string
		want  int
	}{{"user", 1}, {"local7", 23}, {"10", 10}} {
		got, err := syslogFacility(test.value)
		if err != nil || got != test.want {
			t.Errorf("syslogFacility(%q) = (%d, %v), want %d", test.value, got, err, test.want)
		}
	}
	if _, err := syslogFacility("24"); err == nil {
		t.Fatal("out-of-range syslog facility was accepted")
	}
	config, err := syslogTLSConfig(SyslogOptions{Address: "collector.example:6514", TLSVerifyPeer: true})
	if err != nil || config.MinVersion != 0x0303 || config.InsecureSkipVerify || config.ServerName != "collector.example" {
		t.Fatalf("default syslog TLS config = %#v, %v", config, err)
	}
	sink, err := NewSyslog(SyslogOptions{Address: "collector.example", Transport: "tls"})
	if err != nil {
		t.Fatal(err)
	}
	if sink.tlsConfig.InsecureSkipVerify {
		t.Fatal("syslog peer verification did not default to enabled")
	}
	sink.Close()
	insecureSink, err := NewSyslog(SyslogOptions{Address: "collector.example", Transport: "tls", TLSVerifyPeerSet: true})
	if err != nil {
		t.Fatal(err)
	}
	if !insecureSink.tlsConfig.InsecureSkipVerify {
		t.Fatal("explicitly disabled syslog peer verification was ignored")
	}
	insecureSink.Close()
}

func TestSyslogUDPEmitsRFC5424AndRedactsSecrets(t *testing.T) {
	listener, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	sink, err := NewSyslog(SyslogOptions{
		Address: listener.LocalAddr().String(), Transport: "udp", AppName: "dict", Facility: "user",
		TLSVerifyPeer: true, Secrets: []string{"secret-value"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sink.Write([]byte("ERROR: secret-value\n")); err != nil {
		t.Fatal(err)
	}
	if err := listener.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	buffer := make([]byte, 4096)
	count, _, err := listener.ReadFrom(buffer)
	if err != nil {
		t.Fatalf("read syslog datagram: %v", err)
	}
	message := string(buffer[:count])
	for _, want := range []string{"<11>1 ", " dict ", " DICT [dict@32473 level=\"error\"] ", "[REDACTED]"} {
		if !strings.Contains(message, want) {
			t.Errorf("RFC 5424 message %q omitted %q", message, want)
		}
	}
	if strings.Contains(message, "secret-value") {
		t.Fatal("syslog message included a configured secret")
	}
	sink.Close()
}

func TestSyslogTCPUsesOctetCounting(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	message := make(chan string, 1)
	go func() {
		connection, acceptErr := listener.Accept()
		if acceptErr != nil {
			return
		}
		defer func() { _ = connection.Close() }()
		_ = connection.SetReadDeadline(time.Now().Add(2 * time.Second))
		read, readErr := readSyslogFrame(bufio.NewReader(connection))
		if readErr == nil {
			message <- read
		}
	}()
	sink, err := NewSyslog(SyslogOptions{Address: listener.Addr().String(), Transport: "tcp", AppName: "dict", Facility: "user"})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = sink.Write([]byte("INFO: tcp event\n"))
	select {
	case got := <-message:
		if !strings.Contains(got, "<14>1 ") || !strings.HasSuffix(got, "INFO: tcp event") {
			t.Fatalf("unexpected RFC 5424 TCP message: %q", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("RFC 6587 message was not delivered")
	}
	sink.Close()
}

func TestSyslogTLSFilesStayInsideConfigSSLDirectory(t *testing.T) {
	root := t.TempDir()
	sslDir := filepath.Join(root, "ssl")
	if err := os.Mkdir(sslDir, 0700); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(sslDir, "client.key")
	if err := os.WriteFile(keyPath, []byte("key material"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := syslogTLSFile(root, "../outside.key", true); err == nil {
		t.Fatal("syslog TLS path traversal was accepted")
	}
	resolved, err := syslogTLSFile(root, "client.key", true)
	if err != nil || resolved != keyPath {
		t.Fatalf("resolve client key = %q, %v", resolved, err)
	}
	info, err := os.Stat(keyPath)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("client key mode = %v, %v; want 0600", info.Mode().Perm(), err)
	}
}

func TestSyslogTLSVerifiesPeerAndSendsMutualCertificate(t *testing.T) {
	configDirectory := t.TempDir()
	sslDirectory := filepath.Join(configDirectory, "ssl")
	if err := os.Mkdir(sslDirectory, 0700); err != nil {
		t.Fatal(err)
	}
	caPEM, clientCertPEM, clientKeyPEM, caKey, caCert := testSyslogCertificates(t)
	for name, value := range map[string][]byte{
		"ca.pem": caPEM, "client.pem": clientCertPEM, "client.key": clientKeyPEM,
	} {
		mode := os.FileMode(0600)
		if name != "client.key" {
			mode = 0644
		}
		if err := os.WriteFile(filepath.Join(sslDirectory, name), value, mode); err != nil {
			t.Fatal(err)
		}
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	rootPool := x509.NewCertPool()
	if !rootPool.AppendCertsFromPEM(caPEM) {
		t.Fatal("test CA PEM was not parsed")
	}
	serverKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serverTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "localhost"},
		DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	serverDER, err := x509.CreateCertificate(rand.Reader, serverTemplate, caCert, &serverKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	serverCertPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: serverDER})
	serverKeyDER, err := x509.MarshalPKCS8PrivateKey(serverKey)
	if err != nil {
		t.Fatal(err)
	}
	serverKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: serverKeyDER})
	serverCert, err := tls.X509KeyPair(serverCertPEM, serverKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	tlsListener := tls.NewListener(listener, &tls.Config{
		Certificates: []tls.Certificate{serverCert}, ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs: rootPool, MinVersion: tls.VersionTLS12,
	})
	received := make(chan string, 1)
	go func() {
		connection, acceptErr := tlsListener.Accept()
		if acceptErr != nil {
			return
		}
		defer func() { _ = connection.Close() }()
		_ = connection.SetReadDeadline(time.Now().Add(3 * time.Second))
		message, readErr := readSyslogFrame(bufio.NewReader(connection))
		if readErr == nil {
			received <- message
		}
	}()
	sink, err := NewSyslog(SyslogOptions{
		Address: listener.Addr().String(), Transport: "tls", AppName: "dict", Facility: "user",
		TLSVerifyPeer: true, ConfigDir: configDirectory, TLSCAFile: "ca.pem",
		TLSClientCertFile: "client.pem", TLSClientKeyFile: "client.key",
	})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = sink.Write([]byte("INFO: verified TLS event\n"))
	select {
	case message := <-received:
		if !strings.Contains(message, "verified TLS event") {
			t.Fatalf("TLS syslog message = %q", message)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("verified mutual TLS syslog event was not received")
	}
	sink.Close()
	info, err := os.Stat(filepath.Join(sslDirectory, "client.key"))
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("mTLS client key mode = %v, %v; want 0600", info.Mode().Perm(), err)
	}
}

func testSyslogCertificates(t *testing.T) ([]byte, []byte, []byte, *ecdsa.PrivateKey, *x509.Certificate) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "dict test CA"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	clientKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clientTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "dict syslog client"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	clientDER, err := x509.CreateCertificate(rand.Reader, clientTemplate, caTemplate, &clientKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	clientCertPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: clientDER})
	clientKeyDER, err := x509.MarshalPKCS8PrivateKey(clientKey)
	if err != nil {
		t.Fatal(err)
	}
	return caPEM, clientCertPEM, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: clientKeyDER}), caKey, caTemplate
}
