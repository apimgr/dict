package app

import (
	"bytes"
	"context"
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
	"github.com/apimgr/dict/src/common/i18n"
	"github.com/apimgr/dict/src/common/securitypgp"
	"github.com/apimgr/dict/src/config"
	"github.com/apimgr/dict/src/database"
)

const maxSecurityPGPReportSize = 1 << 20

func rotateSecurityPGPKey(ctx context.Context, store *database.Store, configDirectory string, settings config.Values, output io.Writer) error {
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
	if err := recoverSecurityPGPRotation(ctx, store, configDirectory); err != nil {
		return fmt.Errorf("recover staged security PGP rotation: %w", err)
	}
	status, err := store.PGPKeyStatus(ctx)
	if err != nil {
		return err
	}
	if !status.Exists || status.Revoked {
		return errors.New("an active security PGP key is required before rotation")
	}
	publicPath := filepath.Join(securityDirectory, "pgp.pub.asc")
	privatePath := filepath.Join(securityDirectory, "pgp.priv.asc.enc")
	stagedPublicPath := publicPath + ".new"
	stagedPrivatePath := privatePath + ".new"
	if err := ensurePGPFileAbsent(stagedPublicPath); err != nil {
		return err
	}
	if err := ensurePGPFileAbsent(stagedPrivatePath); err != nil {
		return err
	}

	installationSecret, err := readInstallationSecretForPGP(ctx, store)
	if err != nil {
		return err
	}
	oldPrivateBytes, err := readBoundedPrivatePGPFile(privatePath, 1<<20)
	if err != nil {
		return fmt.Errorf("read current security PGP private key: %w", err)
	}
	oldPrivateBytes, err = decryptPGPPrivateKey(installationSecret, oldPrivateBytes)
	if err != nil {
		return fmt.Errorf("decrypt current security PGP private key: %w", err)
	}
	oldEntity, err := parsePrivateSecurityPGPKey(oldPrivateBytes)
	if err != nil {
		return fmt.Errorf("parse current security PGP private key: %w", err)
	}
	if fmt.Sprintf("%X", oldEntity.PrimaryKey.Fingerprint) != status.Fingerprint {
		return errors.New("current security PGP private key does not match database metadata")
	}

	createdAt := time.Now().UTC().Truncate(time.Second)
	expiresAt := createdAt.AddDate(2, 0, 0)
	keyConfig := &packet.Config{Algorithm: packet.PubKeyAlgoEd25519, Curve: packet.Curve25519, Time: func() time.Time { return createdAt }, KeyLifetimeSecs: uint32(expiresAt.Sub(createdAt) / time.Second)}
	appName := strings.TrimSpace(settings.String("branding.title", ""))
	if appName == "" {
		appName = projectNameFromExecutable(os.Args[0])
	}
	contact := strings.TrimSpace(settings.String("contact.security.email", ""))
	if contact == "" {
		return errors.New("contact.security.email must be configured before rotating the security PGP key")
	}
	newEntity, err := openpgp.NewEntity(appName+" Security", "", contact, keyConfig)
	if err != nil {
		return fmt.Errorf("generate rotated security PGP keypair: %w", err)
	}
	publicKey, err := marshalSecurityPGPPublicKey(newEntity)
	if err != nil {
		return err
	}
	signature := new(bytes.Buffer)
	if err := openpgp.ArmoredDetachSign(signature, oldEntity, bytes.NewReader(publicKey), keyConfig); err != nil {
		return fmt.Errorf("sign rotated security PGP public key with the previous key: %w", err)
	}
	publicKey = append(publicKey, '\n')
	publicKey = append(publicKey, signature.Bytes()...)
	privateKey, err := marshalSecurityPGPPrivateKey(newEntity, keyConfig)
	if err != nil {
		return err
	}
	encryptedPrivateKey, err := encryptPGPPrivateKey(installationSecret, privateKey)
	if err != nil {
		return err
	}
	if err := createPGPPrivateFile(stagedPrivatePath, encryptedPrivateKey); err != nil {
		return fmt.Errorf("stage rotated security PGP private key: %w", err)
	}
	if err := createPGPPrivateFile(stagedPublicPath, publicKey); err != nil {
		_ = os.Remove(stagedPrivatePath)
		return fmt.Errorf("stage rotated security PGP public key: %w", err)
	}

	metadata := database.PGPKeyMetadata{
		Fingerprint:         fmt.Sprintf("%X", newEntity.PrimaryKey.Fingerprint),
		CreatedAt:           createdAt,
		ExpiresAt:           &expiresAt,
		LastRotatedAt:       &createdAt,
		KeyserversPublished: "[]",
	}
	err = store.RotateSecurityReportPGPKey(ctx, metadata, func(encrypted []byte) ([]byte, error) {
		return reencryptSecurityPGPReport(encrypted, oldEntity, newEntity)
	})
	if err != nil {
		removeErr := removePGPRotationStages(stagedPublicPath, stagedPrivatePath)
		return errors.Join(fmt.Errorf("rotate encrypted security reports and metadata: %w", err), removeErr)
	}
	if err := finishSecurityPGPRotation(securityDirectory, metadata.Fingerprint, installationSecret); err != nil {
		return fmt.Errorf("rotation committed; startup will finish staged key promotion: %w", err)
	}
	message := formatPGPMessage(settings.String("i18n.default_language", "en"), "maintenance.pgp.rotated", "{fingerprint}", metadata.Fingerprint, "{expires_at}", i18n.FormatTimeInZone(expiresAt, settings.String("i18n.default_language", "en"), cliTimeLocation()))
	if _, err := fmt.Fprintln(output, message); err != nil {
		return err
	}
	return nil
}

func recoverSecurityPGPRotation(ctx context.Context, store *database.Store, configDirectory string) error {
	securityDirectory := filepath.Join(configDirectory, "security")
	stagedPublicPath := filepath.Join(securityDirectory, "pgp.pub.asc.new")
	stagedPrivatePath := filepath.Join(securityDirectory, "pgp.priv.asc.enc.new")
	publicExists, err := regularPGPFileExists(stagedPublicPath, 1<<20)
	if err != nil {
		return err
	}
	privateExists, err := regularPGPFileExists(stagedPrivatePath, 1<<20)
	if err != nil {
		return err
	}
	if !publicExists && !privateExists {
		return nil
	}
	status, err := store.PGPKeyStatus(ctx)
	if err != nil {
		return err
	}
	if !publicExists || !status.Exists || status.Revoked {
		return removePGPRotationStages(stagedPublicPath, stagedPrivatePath)
	}
	publicBytes, err := readBoundedPrivatePGPFile(stagedPublicPath, 1<<20)
	if err != nil {
		return err
	}
	entity, err := parsePublicSecurityPGPKey(publicBytes)
	if err != nil {
		return fmt.Errorf("parse staged security PGP public key: %w", err)
	}
	if fmt.Sprintf("%X", entity.PrimaryKey.Fingerprint) != status.Fingerprint {
		return removePGPRotationStages(stagedPublicPath, stagedPrivatePath)
	}
	installationSecret, err := readInstallationSecretForPGP(ctx, store)
	if err != nil {
		return err
	}
	return finishSecurityPGPRotation(securityDirectory, status.Fingerprint, installationSecret)
}

func finishSecurityPGPRotation(securityDirectory, fingerprint string, installationSecret []byte) error {
	publicPath := filepath.Join(securityDirectory, "pgp.pub.asc")
	privatePath := filepath.Join(securityDirectory, "pgp.priv.asc.enc")
	stagedPublicPath := publicPath + ".new"
	stagedPrivatePath := privatePath + ".new"
	activePublic, activePublicExists, err := readOptionalPGPFile(publicPath, 1<<20)
	if err != nil {
		return err
	}
	activeMatches := false
	if activePublicExists {
		entity, parseErr := parsePublicSecurityPGPKey(activePublic)
		if parseErr != nil {
			return fmt.Errorf("parse active security PGP public key during promotion: %w", parseErr)
		}
		activeMatches = fmt.Sprintf("%X", entity.PrimaryKey.Fingerprint) == fingerprint
	}
	newPrivate, newPrivateExists, err := readOptionalPGPFile(stagedPrivatePath, 1<<20)
	if err != nil {
		return err
	}
	newPrivateFromStage := newPrivateExists
	if !newPrivateExists {
		newPrivate, newPrivateExists, err = readOptionalPGPFile(privatePath, 1<<20)
		if err != nil {
			return err
		}
	}
	if !newPrivateExists {
		return errors.New("committed rotated security PGP private key is missing")
	}
	decrypted, err := decryptPGPPrivateKey(installationSecret, newPrivate)
	if err != nil {
		return fmt.Errorf("verify committed rotated security PGP private key: %w", err)
	}
	privateEntity, err := parsePrivateSecurityPGPKey(decrypted)
	if err != nil || fmt.Sprintf("%X", privateEntity.PrimaryKey.Fingerprint) != fingerprint {
		return errors.New("committed rotated security PGP private key does not match database metadata")
	}
	if !activeMatches {
		_, exists, err := readOptionalPGPFile(privatePath, 1<<20)
		if err != nil {
			return err
		}
		if exists && newPrivateFromStage {
			oldPath := filepath.Join(securityDirectory, "pgp.priv.old.asc.enc")
			if err := removeRegularPGPFileIfExists(oldPath); err != nil {
				return err
			}
			if err := os.Rename(privatePath, oldPath); err != nil {
				return fmt.Errorf("preserve previous encrypted security PGP key: %w", err)
			}
		}
		if newPrivateFromStage {
			if err := os.Rename(stagedPrivatePath, privatePath); err != nil {
				return fmt.Errorf("promote rotated encrypted security PGP key: %w", err)
			}
		}
		if err := os.Rename(stagedPublicPath, publicPath); err != nil {
			return fmt.Errorf("promote rotated security PGP public key: %w", err)
		}
	} else {
		if newPrivateExists {
			if err := os.Remove(stagedPrivatePath); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
		if err := os.Remove(stagedPublicPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	oldPath := filepath.Join(securityDirectory, "pgp.priv.old.asc.enc")
	if info, err := os.Lstat(oldPath); err == nil {
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return errors.New("retired security PGP key is not a regular file")
		}
		now := time.Now()
		if err := os.Chtimes(oldPath, now, now); err != nil {
			return fmt.Errorf("refresh retired security PGP key retention time: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect retired security PGP key retention time: %w", err)
	}
	return nil
}

func reencryptSecurityPGPReport(encrypted []byte, oldEntity, newEntity *openpgp.Entity) ([]byte, error) {
	if len(encrypted) == 0 || len(encrypted) > maxSecurityPGPReportSize || oldEntity == nil || newEntity == nil {
		return nil, errors.New("security report PGP ciphertext is invalid")
	}
	block, err := armor.Decode(bytes.NewReader(encrypted))
	if err != nil || block.Type != openpgp.MessageType {
		return nil, errors.New("security report PGP ciphertext is not armored")
	}
	details, err := openpgp.ReadMessage(block.Body, openpgp.EntityList{oldEntity}, nil, nil)
	if err != nil {
		return nil, fmt.Errorf("decrypt security report with previous PGP key: %w", err)
	}
	plaintext, err := io.ReadAll(io.LimitReader(details.UnverifiedBody, maxSecurityPGPReportSize+1))
	if err != nil {
		return nil, fmt.Errorf("read decrypted security report: %w", err)
	}
	if len(plaintext) > maxSecurityPGPReportSize {
		return nil, errors.New("decrypted security report exceeds the PGP rotation limit")
	}
	var output bytes.Buffer
	armored, err := armor.Encode(&output, openpgp.MessageType, nil)
	if err != nil {
		return nil, fmt.Errorf("initialize rotated security report armor: %w", err)
	}
	writer, err := openpgp.Encrypt(armored, []*openpgp.Entity{newEntity}, nil, nil, nil)
	if err != nil {
		_ = armored.Close()
		return nil, fmt.Errorf("encrypt security report with rotated PGP key: %w", err)
	}
	if _, err := writer.Write(plaintext); err != nil {
		_ = writer.Close()
		_ = armored.Close()
		return nil, fmt.Errorf("write rotated security report: %w", err)
	}
	if err := writer.Close(); err != nil {
		_ = armored.Close()
		return nil, fmt.Errorf("finish rotated security report: %w", err)
	}
	if err := armored.Close(); err != nil {
		return nil, fmt.Errorf("finish rotated security report armor: %w", err)
	}
	return output.Bytes(), nil
}

func parsePrivateSecurityPGPKey(data []byte) (*openpgp.Entity, error) {
	entities, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	if len(entities) != 1 || entities[0] == nil || entities[0].PrimaryKey == nil || entities[0].PrivateKey == nil {
		return nil, errors.New("security PGP private key must contain exactly one private identity")
	}
	if err := entities[0].DecryptPrivateKeys(nil); err != nil {
		return nil, fmt.Errorf("decrypt OpenPGP private-key packets: %w", err)
	}
	return entities[0], nil
}

func parsePublicSecurityPGPKey(data []byte) (*openpgp.Entity, error) {
	entities, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	if len(entities) != 1 || entities[0] == nil || entities[0].PrimaryKey == nil || entities[0].PrivateKey != nil {
		return nil, errors.New("security PGP public key must contain exactly one public identity")
	}
	return entities[0], nil
}

func readInstallationSecretForPGP(ctx context.Context, store *database.Store) ([]byte, error) {
	value, found, err := store.GetSecret(ctx, "installation_secret")
	if err != nil {
		return nil, fmt.Errorf("read installation secret for PGP key: %w", err)
	}
	if !found {
		return nil, errors.New("installation secret is unavailable for PGP key")
	}
	secret, err := base64.RawStdEncoding.DecodeString(value)
	if err != nil || len(secret) != 32 {
		return nil, errors.New("installation secret is invalid for PGP key")
	}
	return secret, nil
}

func readBoundedPrivatePGPFile(path string, maxSize int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() < 1 || info.Size() > maxSize {
		return nil, errors.New("security PGP path is not a bounded regular file")
	}
	return os.ReadFile(path)
}

func regularPGPFileExists(path string, maxSize int64) (bool, error) {
	_, exists, err := readOptionalPGPFile(path, maxSize)
	return exists, err
}

func readOptionalPGPFile(path string, maxSize int64) ([]byte, bool, error) {
	data, err := readBoundedPrivatePGPFile(path, maxSize)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return data, true, nil
}

func removePGPRotationStages(paths ...string) error {
	var result error
	for _, path := range paths {
		if err := removeRegularPGPFileIfExists(path); err != nil {
			result = errors.Join(result, err)
		}
	}
	return result
}

func removeRegularPGPFileIfExists(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("security PGP cleanup path is not a regular file")
	}
	return os.Remove(path)
}
