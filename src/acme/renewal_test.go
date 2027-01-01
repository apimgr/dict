package acme

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"path/filepath"
	"testing"
	"time"
)

func TestManagedCertificateRenewalWindow(t *testing.T) {
	now := time.Date(2026, time.December, 24, 12, 0, 0, 0, time.UTC)
	for _, test := range []struct {
		name      string
		notAfter  time.Time
		wantRenew bool
	}{
		{name: "inside window", notAfter: now.Add(29 * 24 * time.Hour), wantRenew: true},
		{name: "boundary", notAfter: now.Add(30 * 24 * time.Hour), wantRenew: true},
		{name: "outside window", notAfter: now.Add(31 * 24 * time.Hour), wantRenew: false},
		{name: "expired", notAfter: now.Add(-time.Hour), wantRenew: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			configDirectory := t.TempDir()
			certificatePEM, keyPEM := renewalTestPair(t, now.Add(-time.Minute), test.notAfter)
			if err := saveManagedCertificate(configDirectory, "dict.example.test", certificatePEM, keyPEM); err != nil {
				t.Fatal(err)
			}
			pair, renew, err := ManagedCertificateForRenewal(configDirectory, "dict.example.test", now)
			if err != nil {
				t.Fatal(err)
			}
			if renew != test.wantRenew || pair.Leaf == nil {
				t.Fatalf("renew = %t, leaf = %v; want renew %t", renew, pair.Leaf, test.wantRenew)
			}
		})
	}
}

func renewalTestPair(t *testing.T, notBefore, notAfter time.Time) ([]byte, []byte) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(100),
		Subject:      pkix.Name{CommonName: "dict.example.test"},
		DNSNames:     []string{"dict.example.test"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certificatePEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	return certificatePEM, keyPEM
}

func TestManagedCertificateRenewalRejectsUnsafeDomainPath(t *testing.T) {
	if _, _, err := ManagedCertificateForRenewal(t.TempDir(), filepath.Join("..", "escape"), time.Now()); err == nil {
		t.Fatal("unsafe certificate domain was accepted")
	}
}
