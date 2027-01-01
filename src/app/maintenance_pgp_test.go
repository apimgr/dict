package app

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/apimgr/dict/src/config"
	"github.com/apimgr/dict/src/database"
)

func TestPGPGenerateWritesEncryptedKeyAndMetadata(t *testing.T) {
	configDirectory := t.TempDir()
	manager, err := config.NewManager(configDirectory, config.Defaults())
	if err != nil {
		t.Fatal(err)
	}
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	installationSecret := bytes.Repeat([]byte{0x42}, 32)
	if err := store.SetSecret(context.Background(), "installation_secret", base64.RawStdEncoding.EncodeToString(installationSecret)); err != nil {
		t.Fatal(err)
	}
	settings := config.Values{
		"branding": map[string]any{"title": "Dictionary"},
		"web":      map[string]any{"security": map[string]any{"keyservers": []any{}}},
		"contact": map[string]any{
			"security": map[string]any{"email": "security@example.test"},
		},
	}
	var output bytes.Buffer
	if err := runMaintenance("pgp generate", store, manager, settings, configDirectory, &output); err != nil {
		t.Fatal("run PGP generation maintenance:", err)
	}
	if !strings.Contains(output.String(), "Generated the security PGP key ") {
		t.Fatalf("generation output = %q", output.String())
	}
	securityDirectory := filepath.Join(configDirectory, "security")
	publicPath := filepath.Join(securityDirectory, "pgp.pub.asc")
	privatePath := filepath.Join(securityDirectory, "pgp.priv.asc.enc")
	publicInfo, err := os.Stat(publicPath)
	if err != nil {
		t.Fatal("stat public key:", err)
	}
	if publicInfo.Mode().Perm() != 0600 {
		t.Fatalf("public key mode = %04o, want 0600", publicInfo.Mode().Perm())
	}
	privateInfo, err := os.Stat(privatePath)
	if err != nil {
		t.Fatal("stat encrypted private key:", err)
	}
	if privateInfo.Mode().Perm() != 0600 {
		t.Fatalf("private key mode = %04o, want 0600", privateInfo.Mode().Perm())
	}
	privateBytes, err := os.ReadFile(privatePath)
	if err != nil {
		t.Fatal("read encrypted private key:", err)
	}
	if !bytes.HasPrefix(privateBytes, []byte("enc:v1:")) || bytes.Contains(privateBytes, installationSecret) {
		t.Fatal("private key is not stored in the authenticated encrypted form")
	}
	decryptedPrivateKey, err := decryptPGPPrivateKey(installationSecret, privateBytes)
	if err != nil {
		t.Fatal("decrypt generated private key:", err)
	}
	privateEntities, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(decryptedPrivateKey))
	if err != nil || len(privateEntities) != 1 || privateEntities[0].PrivateKey == nil {
		t.Fatalf("decrypted private key is invalid: identities=%d err=%v", len(privateEntities), err)
	}
	tamperedPrivateKey := append([]byte(nil), privateBytes...)
	tamperedPrivateKey[len(tamperedPrivateKey)-1] ^= 1
	if _, err := decryptPGPPrivateKey(installationSecret, tamperedPrivateKey); err == nil {
		t.Fatal("tampered encrypted private key passed authentication")
	}
	publicBytes, err := os.ReadFile(publicPath)
	if err != nil {
		t.Fatal("read public key:", err)
	}
	entities, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(publicBytes))
	if err != nil {
		t.Fatal("parse generated public key:", err)
	}
	if len(entities) != 1 || entities[0].PrimaryKey == nil || entities[0].PrivateKey != nil {
		t.Fatalf("generated public key identities = %d, want one public identity", len(entities))
	}
	entity := entities[0]
	if entity.PrimaryKey.PubKeyAlgo != packet.PubKeyAlgoEd25519 || len(entity.Subkeys) != 1 || entity.Subkeys[0].PublicKey.PubKeyAlgo != packet.PubKeyAlgoX25519 {
		t.Fatalf("generated key algorithms = primary %v, subkeys %d; want Ed25519 and one Curve25519 encryption subkey", entity.PrimaryKey.PubKeyAlgo, len(entity.Subkeys))
	}
	identityFound := false
	for _, identity := range entity.Identities {
		if identity.UserId.Name == "Dictionary Security" && identity.UserId.Email == "security@example.test" {
			identityFound = true
		}
	}
	if !identityFound {
		t.Fatalf("generated PGP identity does not match configured app and security contact: %#v", entity.Identities)
	}
	primarySignature, _ := entity.PrimarySelfSignature()
	createdAt := entity.PrimaryKey.CreationTime.UTC()
	wantLifetime := uint32(createdAt.AddDate(2, 0, 0).Sub(createdAt) / time.Second)
	if primarySignature == nil || primarySignature.KeyLifetimeSecs == nil || *primarySignature.KeyLifetimeSecs != wantLifetime {
		t.Fatal("generated PGP key does not expire two years after creation")
	}
	status, err := store.PGPKeyStatus(context.Background())
	if err != nil {
		t.Fatal("read generated key metadata:", err)
	}
	wantFingerprint := fmt.Sprintf("%X", entities[0].PrimaryKey.Fingerprint)
	if !status.Exists || status.Revoked || status.Fingerprint != wantFingerprint {
		t.Fatalf("generated PGP metadata = %+v", status)
	}
	if err := runMaintenance("pgp generate", store, manager, settings, configDirectory, &output); err == nil {
		t.Fatal("a second generation replaced an active PGP key")
	}
}

func TestPGPStartupAdoptsExistingPublicKeyMetadata(t *testing.T) {
	configDirectory := t.TempDir()
	manager, err := config.NewManager(configDirectory, config.Defaults())
	if err != nil {
		t.Fatal(err)
	}
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	if err := store.SetSecret(context.Background(), "installation_secret", base64.RawStdEncoding.EncodeToString(bytes.Repeat([]byte{0x24}, 32))); err != nil {
		t.Fatal(err)
	}
	settings := config.Values{
		"branding": map[string]any{"title": "Dictionary"},
		"web":      map[string]any{"security": map[string]any{"keyservers": []any{}}},
		"contact": map[string]any{
			"security": map[string]any{"email": "security@example.test"},
		},
	}
	var output bytes.Buffer
	if err := runMaintenance("pgp generate", store, manager, settings, configDirectory, &output); err != nil {
		t.Fatal("generate PGP key for adoption test:", err)
	}
	if err := store.Write(context.Background(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(context.Background(), `DELETE FROM security_pgp_key_metadata WHERE id = 1`)
		return err
	}); err != nil {
		t.Fatal("remove metadata fixture:", err)
	}
	if err := adoptSecurityPGPMetadata(context.Background(), store, manager.Directory()); err != nil {
		t.Fatal("adopt public key metadata during startup:", err)
	}
	status, err := store.PGPKeyStatus(context.Background())
	if err != nil {
		t.Fatal("read adopted key metadata:", err)
	}
	if !status.Exists || status.Fingerprint == "" || status.Revoked {
		t.Fatalf("adopted PGP metadata = %+v", status)
	}
}

func TestPGPRotationPromotesSignedKeyAndPreservesPreviousPrivateKey(t *testing.T) {
	configDirectory := t.TempDir()
	manager, err := config.NewManager(configDirectory, config.Defaults())
	if err != nil {
		t.Fatal(err)
	}
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	installationSecret := bytes.Repeat([]byte{0x42}, 32)
	if err := store.SetSecret(context.Background(), "installation_secret", base64.RawStdEncoding.EncodeToString(installationSecret)); err != nil {
		t.Fatal(err)
	}
	settings := config.Values{
		"branding": map[string]any{"title": "Dictionary"},
		"web":      map[string]any{"security": map[string]any{"keyservers": []any{}}},
		"contact":  map[string]any{"security": map[string]any{"email": "security@example.test"}},
	}
	var output bytes.Buffer
	if err := runMaintenance("pgp generate", store, manager, settings, configDirectory, &output); err != nil {
		t.Fatal("generate initial PGP key:", err)
	}
	securityDirectory := filepath.Join(configDirectory, "security")
	privatePath := filepath.Join(securityDirectory, "pgp.priv.asc.enc")
	publicPath := filepath.Join(securityDirectory, "pgp.pub.asc")
	oldPrivate, err := os.ReadFile(privatePath)
	if err != nil {
		t.Fatal(err)
	}
	oldStatus, err := store.PGPKeyStatus(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	output.Reset()
	if err := runMaintenance("pgp rotate", store, manager, settings, configDirectory, &output); err != nil {
		t.Fatal("rotate PGP key:", err)
	}
	if !strings.Contains(output.String(), "Rotated the security PGP key to ") {
		t.Fatalf("rotation output = %q", output.String())
	}
	newStatus, err := store.PGPKeyStatus(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !newStatus.Exists || newStatus.Revoked || newStatus.Fingerprint == oldStatus.Fingerprint {
		t.Fatalf("rotation metadata did not move to a new key: old=%+v new=%+v", oldStatus, newStatus)
	}
	newPrivate, err := os.ReadFile(privatePath)
	if err != nil {
		t.Fatal(err)
	}
	oldPath := filepath.Join(securityDirectory, "pgp.priv.old.asc.enc")
	retiredPrivate, err := os.ReadFile(oldPath)
	if err != nil {
		t.Fatal("read retired private key:", err)
	}
	retiredInfo, err := os.Stat(oldPath)
	if err != nil || time.Since(retiredInfo.ModTime()) > time.Minute {
		t.Fatalf("retired private key did not receive a fresh 30-day retention timestamp: info=%v err=%v", retiredInfo, err)
	}
	if !bytes.Equal(retiredPrivate, oldPrivate) || bytes.Equal(newPrivate, oldPrivate) {
		t.Fatal("rotation did not preserve the old encrypted key and install a distinct active key")
	}
	privatePlaintext, err := decryptPGPPrivateKey(installationSecret, newPrivate)
	if err != nil {
		t.Fatal("decrypt rotated private key:", err)
	}
	privateEntity, err := parsePrivateSecurityPGPKey(privatePlaintext)
	if err != nil || fmt.Sprintf("%X", privateEntity.PrimaryKey.Fingerprint) != newStatus.Fingerprint {
		t.Fatalf("active private key does not match metadata: entity=%v err=%v", privateEntity, err)
	}
	publicKey, err := os.ReadFile(publicPath)
	if err != nil {
		t.Fatal(err)
	}
	publicEntity, err := parsePublicSecurityPGPKey(publicKey)
	if err != nil || fmt.Sprintf("%X", publicEntity.PrimaryKey.Fingerprint) != newStatus.Fingerprint {
		t.Fatalf("active public key does not match metadata: entity=%v err=%v", publicEntity, err)
	}
	if !bytes.Contains(publicKey, []byte("-----BEGIN PGP SIGNATURE-----")) {
		t.Fatal("rotated public key does not include its previous-key signature")
	}
}
