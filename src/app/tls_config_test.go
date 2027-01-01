package app

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/apimgr/dict/src/config"
)

func TestLoadServerTLSConfigFindsAndValidatesLocalCertificate(t *testing.T) {
	configDirectory := t.TempDir()
	certificateDirectory := filepath.Join(configDirectory, "ssl", "local", "dict.example.test")
	if err := os.MkdirAll(certificateDirectory, 0700); err != nil {
		t.Fatal(err)
	}
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "dict.example.test"},
		DNSNames:     []string{"dict.example.test"},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	certificateDER, err := x509.CreateCertificate(rand.Reader, template, template, &privateKey.PublicKey, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	certificatePEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificateDER})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(privateKey)})
	if err := os.WriteFile(filepath.Join(certificateDirectory, "cert.pem"), certificatePEM, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(certificateDirectory, "key.pem"), keyPEM, 0600); err != nil {
		t.Fatal(err)
	}
	if !configuredSSLEnabled(config.Defaults(), configDirectory, []string{"dict.example.test"}) {
		t.Fatal("automatic TLS did not enable HTTPS for a matching local certificate")
	}
	if configuredSSLEnabled(config.Defaults(), configDirectory, []string{"other.example.test"}) {
		t.Fatal("automatic TLS enabled HTTPS for a certificate that does not match the host")
	}
	settings, err := loadServerTLSConfig(config.Defaults(), configDirectory, []string{"dict.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	if len(settings.Certificates) != 1 || settings.Certificates[0].Leaf == nil {
		t.Fatalf("loaded TLS certificates = %+v", settings.Certificates)
	}
	if _, err := loadServerTLSConfig(config.Defaults(), configDirectory, []string{"other.example.test"}); err == nil {
		t.Fatal("certificate for another host was accepted")
	}
	manualValues := config.Defaults()
	ssl := manualValues["ssl"].(map[string]any)
	ssl["cert"] = filepath.Join(certificateDirectory, "cert.pem")
	ssl["key"] = filepath.Join(certificateDirectory, "key.pem")
	ssl["min_version"] = "TLS1.3"
	manualTLS, err := loadServerTLSConfig(manualValues, configDirectory, []string{"dict.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	if manualTLS.MinVersion != tls.VersionTLS13 {
		t.Fatalf("manual TLS minimum version = %d, want TLS 1.3", manualTLS.MinVersion)
	}
	ssl["cert"] = "missing/cert.pem"
	ssl["key"] = ""
	fallbackTLS, err := loadServerTLSConfig(manualValues, configDirectory, []string{"dict.example.test"})
	if err != nil {
		t.Fatalf("invalid manual certificate prevented automatic lookup: %v", err)
	}
	if fallbackTLS.MinVersion != tls.VersionTLS13 {
		t.Fatalf("automatic TLS minimum version = %d, want TLS 1.3", fallbackTLS.MinVersion)
	}
}

func TestConfiguredSSLEnabledAutomaticallyUsesLetsEncryptSetting(t *testing.T) {
	settings := config.Defaults()
	ssl := settings["ssl"].(map[string]any)
	letsencrypt := ssl["letsencrypt"].(map[string]any)
	letsencrypt["enabled"] = true
	if !configuredSSLEnabled(settings, t.TempDir(), []string{"dict.example.test"}) {
		t.Fatal("automatic TLS did not enable HTTPS when Let's Encrypt was enabled")
	}
}
