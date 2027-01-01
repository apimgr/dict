package app

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"golang.org/x/crypto/hkdf"

	"github.com/apimgr/dict/src/audit"
	"github.com/apimgr/dict/src/common/i18n"
	"github.com/apimgr/dict/src/common/securitypgp"
	"github.com/apimgr/dict/src/config"
	"github.com/apimgr/dict/src/database"
)

const pgpPrivateKeyKDFInfo = "apimgr/dict/security/pgp-private-key/v1"

func runPGPMaintenance(parts []string, store *database.Store, manager *config.Manager, settings config.Values, output io.Writer) error {
	language := settings.String("i18n.default_language", "en")
	if store == nil || manager == nil {
		return errors.New("PGP maintenance requires the configured database and configuration directory")
	}
	if len(parts) != 2 || parts[0] != "pgp" {
		return usageError{message: i18n.Text(language, "maintenance.pgp.usage")}
	}
	switch parts[1] {
	case "generate":
		if err := generateSecurityPGPKey(context.Background(), store, manager.Directory(), settings, output); err != nil {
			return err
		}
		return publishPGPKeyserversForMaintenance(context.Background(), store, manager.Directory(), settings, output)
	case "rotate":
		if err := rotateSecurityPGPKey(context.Background(), store, manager.Directory(), settings, output); err != nil {
			return err
		}
		return publishPGPKeyserversForMaintenance(context.Background(), store, manager.Directory(), settings, output)
	case "publish":
		return publishPGPKeyserversForMaintenance(context.Background(), store, manager.Directory(), settings, output)
	default:
		return usageError{message: i18n.Text(language, "maintenance.pgp.usage")}
	}
}

func runPGPMaintenanceAuthorized(parts []string, store *database.Store, manager *config.Manager, settings config.Values, output io.Writer, auditLogger *audit.Logger, authorization pgpMaintenanceAuthorization, input io.Reader) error {
	if len(parts) > 1 {
		switch parts[1] {
		case "export", "import", "delete":
			return runPGPSensitiveMaintenance(parts, store, manager, settings, output, auditLogger, authorization, input)
		}
	}
	return runPGPMaintenance(parts, store, manager, settings, output)
}

func publishPGPKeyserversForMaintenance(ctx context.Context, store *database.Store, configDirectory string, settings config.Values, output io.Writer) error {
	if err := publishSecurityPGPKeyservers(ctx, store, configDirectory, settings, output, true); err != nil {
		return errors.New(i18n.Text(settings.String("i18n.default_language", "en"), "maintenance.pgp.keyserver.failure"))
	}
	return nil
}

func generateSecurityPGPKey(ctx context.Context, store *database.Store, configDirectory string, settings config.Values, output io.Writer) error {
	if store == nil || strings.TrimSpace(configDirectory) == "" {
		return errors.New("PGP key generation requires the configured database and configuration directory")
	}
	securityDirectory := filepath.Join(configDirectory, "security")
	if err := preparePGPSecurityDirectory(configDirectory, securityDirectory); err != nil {
		return err
	}
	lockPath, err := filepath.Abs(filepath.Join(securityDirectory, "pgp.lock"))
	if err != nil {
		return fmt.Errorf("resolve PGP lock path: %w", err)
	}
	unlock, err := securitypgp.Acquire(ctx, lockPath)
	if err != nil {
		return err
	}
	defer func() { _ = unlock() }()
	if err := adoptSecurityPGPMetadata(ctx, store, configDirectory); err != nil {
		return fmt.Errorf("adopt existing security PGP key: %w", err)
	}
	status, err := store.PGPKeyStatus(ctx)
	if err != nil {
		return err
	}
	if status.Exists && !status.Revoked {
		return errors.New("a security PGP key already exists; use --maintenance pgp rotate")
	}

	publicPath := filepath.Join(securityDirectory, "pgp.pub.asc")
	privatePath := filepath.Join(securityDirectory, "pgp.priv.asc.enc")
	if err := ensurePGPFileAbsent(publicPath); err != nil {
		return err
	}
	if err := ensurePGPFileAbsent(privatePath); err != nil {
		return err
	}

	appName := strings.TrimSpace(settings.String("branding.title", ""))
	if appName == "" {
		appName = projectNameFromExecutable(os.Args[0])
	}
	contact := strings.TrimSpace(settings.String("contact.security.email", ""))
	if contact == "" {
		return errors.New("contact.security.email must be configured before generating the security PGP key")
	}
	createdAt := time.Now().UTC().Truncate(time.Second)
	expiresAt := createdAt.AddDate(2, 0, 0)
	keyConfig := &packet.Config{
		Algorithm:       packet.PubKeyAlgoEd25519,
		Curve:           packet.Curve25519,
		Time:            func() time.Time { return createdAt },
		KeyLifetimeSecs: uint32(expiresAt.Sub(createdAt) / time.Second),
	}
	entity, err := openpgp.NewEntity(appName+" Security", "", contact, keyConfig)
	if err != nil {
		return fmt.Errorf("generate security PGP keypair: %w", err)
	}
	publicKey, err := marshalSecurityPGPPublicKey(entity)
	if err != nil {
		return err
	}
	privateKey, err := marshalSecurityPGPPrivateKey(entity, keyConfig)
	if err != nil {
		return err
	}
	installationSecret, found, err := store.GetSecret(ctx, "installation_secret")
	if err != nil {
		return fmt.Errorf("read installation secret for PGP key encryption: %w", err)
	}
	if !found {
		return errors.New("installation secret is unavailable for PGP key encryption")
	}
	secretBytes, err := base64.RawStdEncoding.DecodeString(installationSecret)
	if err != nil || len(secretBytes) != 32 {
		return errors.New("installation secret is invalid for PGP key encryption")
	}
	encryptedPrivateKey, err := encryptPGPPrivateKey(secretBytes, privateKey)
	if err != nil {
		return err
	}
	if err := createPGPPrivateFile(privatePath, encryptedPrivateKey); err != nil {
		return fmt.Errorf("write encrypted security PGP private key: %w", err)
	}
	if err := createPGPPrivateFile(publicPath, publicKey); err != nil {
		_ = os.Remove(privatePath)
		return fmt.Errorf("write security PGP public key: %w", err)
	}

	metadata := database.PGPKeyMetadata{
		Fingerprint:         fmt.Sprintf("%X", entity.PrimaryKey.Fingerprint),
		CreatedAt:           createdAt,
		ExpiresAt:           &expiresAt,
		KeyserversPublished: "[]",
	}
	if err := store.SetPGPKeyMetadata(ctx, metadata); err != nil {
		return fmt.Errorf("PGP key files were written, but metadata persistence failed; startup will adopt the public key: %w", err)
	}
	message := formatPGPMessage(settings.String("i18n.default_language", "en"), "maintenance.pgp.generated", "{fingerprint}", metadata.Fingerprint, "{expires_at}", i18n.FormatTimeInZone(expiresAt, settings.String("i18n.default_language", "en"), cliTimeLocation()))
	if _, err := fmt.Fprintln(output, message); err != nil {
		return err
	}
	return nil
}

func formatPGPMessage(language, key string, replacements ...string) string {
	values := make([]string, 0, len(replacements))
	for index := 0; index+1 < len(replacements); index += 2 {
		values = append(values, replacements[index], replacements[index+1])
	}
	return strings.NewReplacer(values...).Replace(i18n.Text(language, key))
}

func marshalSecurityPGPPublicKey(entity *openpgp.Entity) ([]byte, error) {
	var buffer bytes.Buffer
	writer, err := armor.Encode(&buffer, openpgp.PublicKeyType, nil)
	if err != nil {
		return nil, fmt.Errorf("initialize security PGP public-key armor: %w", err)
	}
	if err := entity.Serialize(writer); err != nil {
		_ = writer.Close()
		return nil, fmt.Errorf("serialize security PGP public key: %w", err)
	}
	if err := writer.Close(); err != nil {
		return nil, fmt.Errorf("finish security PGP public-key armor: %w", err)
	}
	return buffer.Bytes(), nil
}

func marshalSecurityPGPPrivateKey(entity *openpgp.Entity, keyConfig *packet.Config) ([]byte, error) {
	var buffer bytes.Buffer
	writer, err := armor.Encode(&buffer, openpgp.PrivateKeyType, nil)
	if err != nil {
		return nil, fmt.Errorf("initialize security PGP private-key armor: %w", err)
	}
	if err := entity.SerializePrivate(writer, keyConfig); err != nil {
		_ = writer.Close()
		return nil, fmt.Errorf("serialize security PGP private key: %w", err)
	}
	if err := writer.Close(); err != nil {
		return nil, fmt.Errorf("finish security PGP private-key armor: %w", err)
	}
	return buffer.Bytes(), nil
}

func encryptPGPPrivateKey(installationSecret, privateKey []byte) ([]byte, error) {
	if len(installationSecret) != 32 || len(privateKey) == 0 {
		return nil, errors.New("security PGP private-key encryption inputs are invalid")
	}
	salt := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, fmt.Errorf("generate security PGP key encryption salt: %w", err)
	}
	derivedKey := make([]byte, 32)
	if _, err := io.ReadFull(hkdf.New(sha256.New, installationSecret, salt, []byte(pgpPrivateKeyKDFInfo)), derivedKey); err != nil {
		return nil, fmt.Errorf("derive security PGP key encryption key: %w", err)
	}
	block, err := aes.NewCipher(derivedKey)
	if err != nil {
		return nil, fmt.Errorf("initialize security PGP key encryption: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("initialize security PGP key authentication: %w", err)
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("generate security PGP key encryption nonce: %w", err)
	}
	sealed := aead.Seal(nil, nonce, privateKey, []byte(pgpPrivateKeyKDFInfo))
	value := make([]byte, 0, len(salt)+len(nonce)+len(sealed))
	value = append(value, salt...)
	value = append(value, nonce...)
	value = append(value, sealed...)
	return []byte("enc:v1:" + base64.StdEncoding.EncodeToString(value)), nil
}

func decryptPGPPrivateKey(installationSecret, encrypted []byte) ([]byte, error) {
	const maxEncryptedKeySize = 1 << 20
	if len(installationSecret) != 32 || len(encrypted) > maxEncryptedKeySize || !bytes.HasPrefix(encrypted, []byte("enc:v1:")) {
		return nil, errors.New("security PGP private-key encryption format is invalid")
	}
	encoded := encrypted[len("enc:v1:"):]
	value, err := base64.StdEncoding.Strict().DecodeString(string(encoded))
	if err != nil {
		return nil, errors.New("security PGP private-key encryption payload is invalid")
	}
	if len(value) < 16 {
		return nil, errors.New("security PGP private-key encryption payload is truncated")
	}
	salt := value[:16]
	derivedKey := make([]byte, 32)
	if _, err := io.ReadFull(hkdf.New(sha256.New, installationSecret, salt, []byte(pgpPrivateKeyKDFInfo)), derivedKey); err != nil {
		return nil, fmt.Errorf("derive security PGP private-key decryption key: %w", err)
	}
	block, err := aes.NewCipher(derivedKey)
	if err != nil {
		return nil, fmt.Errorf("initialize security PGP private-key decryption: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("initialize security PGP private-key authentication: %w", err)
	}
	minimumSize := 16 + aead.NonceSize() + aead.Overhead()
	if len(value) < minimumSize {
		return nil, errors.New("security PGP private-key encryption payload is truncated")
	}
	nonce := value[16 : 16+aead.NonceSize()]
	ciphertext := value[16+aead.NonceSize():]
	privateKey, err := aead.Open(nil, nonce, ciphertext, []byte(pgpPrivateKeyKDFInfo))
	if err != nil {
		return nil, errors.New("security PGP private-key authentication failed")
	}
	if len(privateKey) == 0 || len(privateKey) > maxEncryptedKeySize {
		return nil, errors.New("security PGP private key has an invalid size")
	}
	return privateKey, nil
}

func preparePGPSecurityDirectory(configDirectory, securityDirectory string) error {
	root, err := filepath.Abs(configDirectory)
	if err != nil {
		return fmt.Errorf("resolve configuration directory for PGP key: %w", err)
	}
	rootInfo, err := os.Lstat(root)
	if err != nil {
		return fmt.Errorf("inspect configuration directory for PGP key: %w", err)
	}
	if !rootInfo.IsDir() || rootInfo.Mode()&os.ModeSymlink != 0 {
		return errors.New("configuration directory for PGP key is not a real directory")
	}
	if err := os.Mkdir(securityDirectory, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return fmt.Errorf("create private security directory: %w", err)
	}
	info, err := os.Lstat(securityDirectory)
	if err != nil {
		return fmt.Errorf("inspect private security directory: %w", err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("private security path is not a real directory")
	}
	if err := os.Chmod(securityDirectory, 0700); err != nil {
		return fmt.Errorf("secure private security directory: %w", err)
	}
	return nil
}

func ensurePGPFileAbsent(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect security PGP key path: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return errors.New("security PGP key path must not be a symlink")
	}
	return errors.New("security PGP key file already exists")
}

func createPGPPrivateFile(path string, data []byte) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return err
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(path)
		return err
	}
	return nil
}

func adoptSecurityPGPMetadata(ctx context.Context, store *database.Store, configDirectory string) error {
	if store == nil {
		return errors.New("database store is unavailable")
	}
	securityDirectory := filepath.Join(configDirectory, "security")
	directoryInfo, err := os.Lstat(securityDirectory)
	if errors.Is(err, os.ErrNotExist) {
		return recoverSecurityPGPRotation(ctx, store, configDirectory)
	}
	if err != nil {
		return fmt.Errorf("inspect security directory for PGP key adoption: %w", err)
	}
	if !directoryInfo.IsDir() || directoryInfo.Mode()&os.ModeSymlink != 0 {
		return errors.New("security directory for PGP key adoption is not a real directory")
	}
	publicPath := filepath.Join(securityDirectory, "pgp.pub.asc")
	publicInfo, err := os.Lstat(publicPath)
	if errors.Is(err, os.ErrNotExist) {
		return recoverSecurityPGPRotation(ctx, store, configDirectory)
	}
	if err != nil {
		return fmt.Errorf("inspect public PGP key for adoption: %w", err)
	}
	if !publicInfo.Mode().IsRegular() || publicInfo.Mode()&os.ModeSymlink != 0 || publicInfo.Size() > 64*1024 {
		return errors.New("public PGP key for adoption is not a bounded regular file")
	}
	status, err := store.PGPKeyStatus(ctx)
	if err != nil {
		return err
	}
	if status.Exists {
		return recoverSecurityPGPRotation(ctx, store, configDirectory)
	}
	data, err := os.ReadFile(publicPath)
	if err != nil {
		return fmt.Errorf("read public PGP key for adoption: %w", err)
	}
	entities, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("parse public PGP key for adoption: %w", err)
	}
	if len(entities) != 1 || entities[0] == nil || entities[0].PrimaryKey == nil || entities[0].PrivateKey != nil {
		return errors.New("public PGP key for adoption must contain exactly one public identity")
	}
	entity := entities[0]
	createdAt := entity.PrimaryKey.CreationTime.UTC()
	if createdAt.IsZero() || len(entity.PrimaryKey.Fingerprint) != 20 {
		return errors.New("public PGP key for adoption has invalid metadata")
	}
	metadata := database.PGPKeyMetadata{
		Fingerprint:         fmt.Sprintf("%X", entity.PrimaryKey.Fingerprint),
		CreatedAt:           createdAt,
		KeyserversPublished: "[]",
	}
	if selfSignature, _ := entity.PrimarySelfSignature(); selfSignature != nil && selfSignature.KeyLifetimeSecs != nil && *selfSignature.KeyLifetimeSecs > 0 {
		expiresAt := createdAt.Add(time.Duration(*selfSignature.KeyLifetimeSecs) * time.Second)
		metadata.ExpiresAt = &expiresAt
	}
	if err := store.AdoptPGPKeyMetadata(ctx, metadata); err != nil {
		return err
	}
	return recoverSecurityPGPRotation(ctx, store, configDirectory)
}

func adoptSecurityPGPMetadataWithLock(ctx context.Context, store *database.Store, configDirectory string) error {
	securityDirectory := filepath.Join(configDirectory, "security")
	if _, err := os.Lstat(securityDirectory); errors.Is(err, os.ErrNotExist) {
		return adoptSecurityPGPMetadata(ctx, store, configDirectory)
	} else if err != nil {
		return fmt.Errorf("inspect security directory before PGP startup recovery: %w", err)
	}
	lockPath, err := filepath.Abs(filepath.Join(securityDirectory, "pgp.lock"))
	if err != nil {
		return fmt.Errorf("resolve PGP startup lock path: %w", err)
	}
	unlock, err := securitypgp.Acquire(ctx, lockPath)
	if err != nil {
		return err
	}
	defer func() { _ = unlock() }()
	if err := recoverSecurityPGPDeletion(ctx, configDirectory, store); err != nil {
		return fmt.Errorf("recover security PGP deletion: %w", err)
	}
	return adoptSecurityPGPMetadata(ctx, store, configDirectory)
}
