package acme

import (
	"crypto/rsa"
	"os"
	"path/filepath"
	"testing"
)

func TestLoadOrCreateAccountPersistsPrivateKey(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "account")
	first, err := loadOrCreateAccount(directory, "admin@example.com")
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(directory, "account.key")
	firstKey, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	second, err := loadOrCreateAccount(directory, "admin@example.com")
	if err != nil {
		t.Fatal(err)
	}
	secondKey, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(firstKey) != string(secondKey) || first.GetPrivateKey().Public().(*rsa.PublicKey).N.Cmp(second.GetPrivateKey().Public().(*rsa.PublicKey).N) != 0 {
		t.Fatal("ACME account key changed between loads")
	}
	info, err := os.Stat(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("account key mode = %04o, want 0600", info.Mode().Perm())
	}
}

func TestSaveManagedCertificateUsesPrivateFiles(t *testing.T) {
	configDirectory := t.TempDir()
	if err := saveManagedCertificate(configDirectory, "dict.example.com", []byte("certificate"), []byte("private-key")); err != nil {
		t.Fatal(err)
	}
	directory := filepath.Join(configDirectory, "ssl", "letsencrypt", "dict.example.com")
	for _, name := range []string{"fullchain.pem", "privkey.pem"} {
		info, err := os.Stat(filepath.Join(directory, name))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0600 {
			t.Errorf("%s mode = %04o, want 0600", name, info.Mode().Perm())
		}
	}
	if err := saveManagedCertificate(configDirectory, "../escape", []byte("certificate"), []byte("private-key")); err == nil {
		t.Fatal("certificate path traversal was accepted")
	}
}
