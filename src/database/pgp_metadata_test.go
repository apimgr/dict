package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPGPKeyMetadataSetAndAdopt(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	}()

	ctx := context.Background()
	status, err := store.PGPKeyStatus(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if status.Exists {
		t.Fatal("new store unexpectedly contains PGP metadata")
	}
	created := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	expires := created.Add(730 * 24 * time.Hour)
	metadata := PGPKeyMetadata{
		Fingerprint: "0123456789ABCDEF0123456789ABCDEF01234567",
		CreatedAt:   created,
		ExpiresAt:   &expires,
	}
	if err := store.SetPGPKeyMetadata(ctx, metadata); err != nil {
		t.Fatalf("set PGP metadata: %v", err)
	}
	status, err = store.PGPKeyStatus(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !status.Exists || status.Fingerprint != metadata.Fingerprint || status.Revoked {
		t.Fatalf("PGP key status = %+v, want active %s", status, metadata.Fingerprint)
	}
	if err := store.RevokePGPKey(ctx); err != nil {
		t.Fatalf("revoke PGP key: %v", err)
	}
	status, err = store.PGPKeyStatus(ctx)
	if err != nil || !status.Exists || !status.Revoked || status.Fingerprint != metadata.Fingerprint {
		t.Fatalf("revoked PGP key status = %+v, error = %v", status, err)
	}

	conflicting := metadata
	conflicting.Fingerprint = "89ABCDEF0123456789ABCDEF0123456789ABCDEF"
	if err := store.AdoptPGPKeyMetadata(ctx, conflicting); err == nil {
		t.Fatal("startup adoption accepted a fingerprint that conflicts with stored metadata")
	}
	status, err = store.PGPKeyStatus(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if status.Fingerprint != metadata.Fingerprint {
		t.Fatalf("startup adoption replaced stored fingerprint with %s", status.Fingerprint)
	}

	rotated := metadata
	rotated.Fingerprint = conflicting.Fingerprint
	rotated.LastRotatedAt = &expires
	if err := store.SetPGPKeyMetadata(ctx, rotated); err != nil {
		t.Fatalf("replace PGP metadata: %v", err)
	}
	status, err = store.PGPKeyStatus(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if status.Fingerprint != rotated.Fingerprint {
		t.Fatalf("PGP key status fingerprint = %s, want %s", status.Fingerprint, rotated.Fingerprint)
	}
}

func TestPGPKeyMetadataAdoptionCreatesAbsentRow(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	}()

	metadata := PGPKeyMetadata{
		Fingerprint: "0123456789ABCDEF0123456789ABCDEF01234567",
		CreatedAt:   time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC),
	}
	if err := store.AdoptPGPKeyMetadata(context.Background(), metadata); err != nil {
		t.Fatalf("adopt PGP metadata: %v", err)
	}
	status, err := store.PGPKeyStatus(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !status.Exists || status.Fingerprint != metadata.Fingerprint {
		t.Fatalf("PGP key status after adoption = %+v", status)
	}
	var published string
	if err := store.Read(context.Background(), func(ctx context.Context, db *sql.DB) error {
		return db.QueryRowContext(ctx, `SELECT keyservers_published FROM security_pgp_key_metadata WHERE id = 1`).Scan(&published)
	}); err != nil {
		t.Fatal(err)
	}
	if published != "[]" {
		t.Fatalf("keyservers_published = %q, want []", published)
	}
}

func TestPGPKeyMetadataRejectsInvalidValues(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	}()

	metadata := PGPKeyMetadata{
		Fingerprint:         "0123456789ABCDEF0123456789ABCDEF0123456a",
		CreatedAt:           time.Now().UTC(),
		KeyserversPublished: "[]",
	}
	if err := store.SetPGPKeyMetadata(context.Background(), metadata); err == nil {
		t.Fatal("metadata with a lowercase fingerprint was accepted")
	}
	metadata.Fingerprint = "0123456789ABCDEF0123456789ABCDEF01234567"
	metadata.KeyserversPublished = "not-json"
	if err := store.SetPGPKeyMetadata(context.Background(), metadata); err == nil {
		t.Fatal("metadata with invalid keyserver JSON was accepted")
	}
}

func TestRotateSecurityReportPGPKeyIsAtomic(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	}()
	ctx := context.Background()
	old := PGPKeyMetadata{Fingerprint: "0123456789ABCDEF0123456789ABCDEF01234567", CreatedAt: time.Date(2025, time.January, 1, 0, 0, 0, 0, time.UTC)}
	if err := store.SetPGPKeyMetadata(ctx, old); err != nil {
		t.Fatal(err)
	}
	oldBody := []byte("-----BEGIN PGP MESSAGE-----\nold ciphertext\n-----END PGP MESSAGE-----")
	if err := store.CreateSecurityReport(ctx, SecurityReportSubmission{
		TrackingID: "sec_0123456789abcdef", IDWindow: 100, Severity: "low", Component: "dictionary",
		BodyEncrypted: oldBody, BodyAlgorithm: "pgp", ContactEncrypted: make([]byte, 28), Language: "en",
		CreditPreference: "no", TokenHash: fmt.Sprintf("%064x", 1),
	}); err != nil {
		t.Fatal(err)
	}
	created := time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
	expires := created.AddDate(2, 0, 0)
	rotated := PGPKeyMetadata{Fingerprint: "89ABCDEF0123456789ABCDEF0123456789ABCDEF", CreatedAt: created, ExpiresAt: &expires, LastRotatedAt: &created}
	if err := store.RotateSecurityReportPGPKey(ctx, rotated, func([]byte) ([]byte, error) { return nil, errors.New("reject fixture") }); err == nil {
		t.Fatal("failed body re-encryption committed a rotated key")
	}
	status, err := store.PGPKeyStatus(ctx)
	if err != nil || status.Fingerprint != old.Fingerprint {
		t.Fatalf("failed rotation changed metadata: status=%+v err=%v", status, err)
	}
	var body []byte
	if err := store.Read(ctx, func(ctx context.Context, db *sql.DB) error {
		return db.QueryRowContext(ctx, `SELECT body_enc FROM security_reports WHERE tracking_id = ?`, "sec_0123456789abcdef").Scan(&body)
	}); err != nil {
		t.Fatal(err)
	}
	if string(body) != string(oldBody) {
		t.Fatal("failed rotation changed a stored report body")
	}
	if err := store.RotateSecurityReportPGPKey(ctx, rotated, func([]byte) ([]byte, error) {
		return []byte("-----BEGIN PGP MESSAGE-----\nnew ciphertext\n-----END PGP MESSAGE-----"), nil
	}); err != nil {
		t.Fatalf("rotate security PGP key: %v", err)
	}
	status, err = store.PGPKeyStatus(ctx)
	if err != nil || status.Fingerprint != rotated.Fingerprint {
		t.Fatalf("successful rotation metadata = %+v, err=%v", status, err)
	}
	if err := store.Read(ctx, func(ctx context.Context, db *sql.DB) error {
		return db.QueryRowContext(ctx, `SELECT body_enc FROM security_reports WHERE tracking_id = ?`, "sec_0123456789abcdef").Scan(&body)
	}); err != nil {
		t.Fatal(err)
	}
	if string(body) == string(oldBody) || !strings.Contains(string(body), "new ciphertext") {
		t.Fatalf("successful rotation did not replace report body: %q", body)
	}
}

func TestPGPKeyserverPublicationMetadataRecordsByFingerprint(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	ctx := context.Background()
	fingerprint := "0123456789ABCDEF0123456789ABCDEF01234567"
	createdAt := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	if err := store.SetPGPKeyMetadata(ctx, PGPKeyMetadata{Fingerprint: fingerprint, CreatedAt: createdAt}); err != nil {
		t.Fatal(err)
	}
	publishedAt := createdAt.Add(time.Minute)
	if err := store.RecordPGPKeyserverPublished(ctx, fingerprint, "KEYS.OPENPGP.ORG", publishedAt); err != nil {
		t.Fatalf("record PGP publication: %v", err)
	}
	published, err := store.PGPKeyserverPublished(ctx)
	if err != nil || len(published) != 1 || published[0].Host != "keys.openpgp.org" || !published[0].PublishedAt.Equal(publishedAt) {
		t.Fatalf("PGP keyserver publications = %#v, error = %v", published, err)
	}
	if err := store.RecordPGPKeyserverPublished(ctx, "89ABCDEF0123456789ABCDEF0123456789ABCDEF", "keyserver.example", publishedAt); err == nil {
		t.Fatal("publication metadata accepted a fingerprint for a different key")
	}
}
