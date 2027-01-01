package server

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/apimgr/dict/src/database"
	"github.com/apimgr/dict/src/securitylog"
)

func TestPrepareSecurityReportEncryptsPrivateFieldsAndUsesValidatedWindow(t *testing.T) {
	app := testHandler(t)
	app.SetRateLimitSettings(RateLimitSettings{}, "security-test-installation-secret")
	app.ownerTokenKey = []byte(strings.Repeat("k", 32))
	app.Version = "1.2.3"
	app.BuildCommit = "abc123"
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	previousID := app.securityID(now.Add(-securityIDWindow))
	researcherKey := string(testArmoredPublicKey(t))
	request := httptest.NewRequest("POST", "/api/v1/server/contact", nil)
	request.Header.Set("User-Agent", "security-researcher")
	values := map[string]string{
		"security_id": previousID, "email": "researcher@example.test", "researcher_gpg": researcherKey,
		"component": "API", "severity": "high", "summary": "Authorization bypass",
		"steps": "1. Send the request", "impact": "Read private records", "suggested_fix": "Check ownership",
		"disclosure_days": "90", "credit_preference": "handle", "credit_handle": "researcher",
		"coordinated_disclosure": "on",
		"cve_requested":          "on", "language": "en",
	}
	report, statusToken, err := app.prepareSecurityReport(request, values, now)
	if err != nil {
		t.Fatal(err)
	}
	if report.IDWindow != now.Unix()/int64(securityIDWindow/time.Second)-1 || report.BodyAlgorithm != "aes-256-gcm" || len(report.BodyEncrypted) < 28 || len(report.ContactEncrypted) < 28 {
		t.Fatalf("prepared report metadata = %#v", report)
	}
	if report.CreditPreference != "handle" || report.CreditName == nil || *report.CreditName != "researcher" || !report.CVERequested {
		t.Fatalf("prepared report credit metadata = %#v", report)
	}
	if len(statusToken) != 43 {
		t.Fatalf("status token length = %d, want 43 base64url characters", len(statusToken))
	}
	decodedToken, err := base64.RawURLEncoding.DecodeString(statusToken)
	if err != nil || len(decodedToken) != 32 {
		t.Fatalf("status token is not 32 random bytes: %v", err)
	}
	digest := sha256.Sum256([]byte(statusToken))
	if report.TokenHash != hex.EncodeToString(digest[:]) {
		t.Fatal("report did not store the status-token hash")
	}
	body := decryptSecurityReport(t, app.ownerTokenKey, report.BodyEncrypted)
	contact := decryptSecurityReport(t, app.ownerTokenKey, report.ContactEncrypted)
	if strings.Contains(string(body), previousID) || strings.Contains(string(contact), previousID) {
		t.Fatal("validated security ID was persisted in encrypted report fields")
	}
	var storedBody securityReportBody
	if err := json.Unmarshal(body, &storedBody); err != nil {
		t.Fatal(err)
	}
	if storedBody.Summary != "Authorization bypass" || storedBody.AppVersion != "1.2.3" || storedBody.CommitHash != "abc123" || storedBody.RequestUserAgent != "security-researcher" {
		t.Fatalf("encrypted report body omitted triage context: %#v", storedBody)
	}
	var storedContact securityReportContact
	if err := json.Unmarshal(contact, &storedContact); err != nil {
		t.Fatal(err)
	}
	if storedContact.Email != values["email"] || storedContact.ResearcherGPG != values["researcher_gpg"] {
		t.Fatalf("encrypted report contact = %#v", storedContact)
	}
}

func TestSecurityReportUsesProjectPGPKeyAndPublicKeyRoute(t *testing.T) {
	app := testHandler(t)
	keyPath := filepath.Join(t.TempDir(), "pgp.pub.asc")
	publicKey := testArmoredPublicKey(t)
	if err := os.WriteFile(keyPath, publicKey, 0600); err != nil {
		t.Fatal(err)
	}
	app.SetSecurityPGPPublicKeyPath(keyPath)

	ciphertext, algorithm, err := app.encryptSecurityReportBody([]byte("confidential report body"))
	if err != nil {
		t.Fatal(err)
	}
	if algorithm != "pgp" || !bytes.HasPrefix(ciphertext, []byte("-----BEGIN PGP MESSAGE-----")) {
		t.Fatalf("project key encryption algorithm=%q ciphertext=%q", algorithm, ciphertext)
	}
	if bytes.Contains(ciphertext, []byte("confidential report body")) {
		t.Fatal("PGP encrypted report contains plaintext")
	}

	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, httptest.NewRequest("GET", "/.well-known/pgp-key.asc", nil))
	if response.Code != 200 || !bytes.Equal(response.Body.Bytes(), publicKey) {
		t.Fatalf("public key route status=%d body=%q", response.Code, response.Body.Bytes())
	}
}

func TestSecurityReportDoesNotFallBackWhenConfiguredPGPKeyIsInvalid(t *testing.T) {
	app := testHandler(t)
	keyPath := filepath.Join(t.TempDir(), "pgp.pub.asc")
	if err := os.WriteFile(keyPath, []byte("not an OpenPGP public key"), 0600); err != nil {
		t.Fatal(err)
	}
	app.SetSecurityPGPPublicKeyPath(keyPath)
	if _, algorithm, err := app.encryptSecurityReportBody([]byte("confidential report body")); err == nil || algorithm != "" {
		t.Fatalf("invalid configured PGP key result algorithm=%q error=%v", algorithm, err)
	}
}

func TestResearcherPGPKeyValidationRejectsMalformedKeysAndPrivateHosts(t *testing.T) {
	if _, err := normalizeResearcherPGPKey(t.Context(), "-----BEGIN PGP PUBLIC KEY BLOCK-----\ninvalid\n-----END PGP PUBLIC KEY BLOCK-----"); err == nil {
		t.Fatal("malformed researcher key was accepted")
	}
	if _, err := resolvePublicPGPHost(t.Context(), "127.0.0.1"); err == nil {
		t.Fatal("loopback key host was accepted")
	}
}

func TestResearcherAcknowledgmentIsEncryptedToValidatedKey(t *testing.T) {
	app := testHandler(t)
	app.ownerTokenKey = []byte(strings.Repeat("k", 32))
	app.SetPageSettings(PageSettings{ContactSecurityEmail: "security@example.test"})
	mailCapture := &contactMailCapture{}
	app.SetContactMailSender(mailCapture)
	researcherKey := testArmoredPublicKey(t)
	contactBytes, err := json.Marshal(securityReportContact{Email: "researcher@example.test", ResearcherGPG: string(researcherKey)})
	if err != nil {
		t.Fatal(err)
	}
	contactEncrypted, err := encryptSecurityReport(app.ownerTokenKey, contactBytes)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest("POST", "https://dict.example.test/api/v1/server/contact", nil)
	notified, acknowledged := app.notifySecurityReport(request, database.SecurityReportSubmission{
		TrackingID: "sec_0123456789abcdef", Severity: "high", Component: "api",
		BodyAlgorithm: "pgp", BodyEncrypted: []byte("-----BEGIN PGP MESSAGE-----\nopaque\n"),
		ContactEncrypted: contactEncrypted,
	}, "one-time-status-token")
	if !notified || !acknowledged || len(mailCapture.messages) != 2 {
		t.Fatalf("notification results notified=%t acknowledged=%t messages=%d", notified, acknowledged, len(mailCapture.messages))
	}
	maintainer := mailCapture.messages[0]
	if maintainer.To != "security@example.test" || !bytes.Equal(maintainer.PGPEncrypted, []byte("-----BEGIN PGP MESSAGE-----\nopaque\n")) || len(maintainer.Attachments) != 0 {
		t.Fatalf("maintainer report was not sent as PGP/MIME: %#v", maintainer)
	}
	acknowledgment := mailCapture.messages[1]
	if acknowledgment.To != "researcher@example.test" || !strings.HasPrefix(acknowledgment.Text, "-----BEGIN PGP MESSAGE-----") {
		t.Fatalf("researcher acknowledgment was not PGP encrypted: %#v", acknowledgment)
	}
	if strings.Contains(acknowledgment.Text, "one-time-status-token") || strings.Contains(acknowledgment.Text, "sec_0123456789abcdef") {
		t.Fatal("researcher acknowledgment leaked its plaintext body")
	}
}

func TestSecurityReportAESFallbackWarnsMaintainer(t *testing.T) {
	app := testHandler(t)
	app.ownerTokenKey = []byte(strings.Repeat("k", 32))
	app.SetPageSettings(PageSettings{ContactSecurityEmail: "security@example.test"})
	mailCapture := &contactMailCapture{}
	app.SetContactMailSender(mailCapture)
	contact, err := json.Marshal(securityReportContact{Email: "researcher@example.test"})
	if err != nil {
		t.Fatal(err)
	}
	contactEncrypted, err := encryptSecurityReport(app.ownerTokenKey, contact)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest("POST", "https://dict.example.test/api/v1/server/contact", nil)
	app.notifySecurityReport(request, database.SecurityReportSubmission{
		TrackingID: "sec_0123456789abcdef", Severity: "high", Component: "api",
		BodyAlgorithm: "aes-256-gcm", BodyEncrypted: []byte("encrypted report bytes"),
		ContactEncrypted: contactEncrypted,
	}, "one-time-status-token")
	if len(mailCapture.messages) != 2 {
		t.Fatalf("sent %d security messages, want maintainer and researcher messages", len(mailCapture.messages))
	}
	if !strings.Contains(mailCapture.messages[0].Text, "Warning: no project OpenPGP public key is configured") ||
		!strings.Contains(mailCapture.messages[0].Text, "AES-256-GCM") {
		t.Fatalf("AES fallback warning is missing: %q", mailCapture.messages[0].Text)
	}
}

func TestSecurityReportStatusEmailUsesEncryptedContactAndNoReportContent(t *testing.T) {
	key := []byte(strings.Repeat("k", 32))
	contactBytes, err := json.Marshal(securityReportContact{
		Email: "researcher@example.test", ResearcherGPG: string(testArmoredPublicKey(t)),
	})
	if err != nil {
		t.Fatal(err)
	}
	contactEncrypted, err := encryptSecurityReport(key, contactBytes)
	if err != nil {
		t.Fatal(err)
	}
	mailCapture := &contactMailCapture{}
	if err := SendSecurityReportStatusEmail(t.Context(), mailCapture, "", key, contactEncrypted,
		"sec_0123456789abcdef", "triaged", "CVE-2026-12345", "en", "dict", "https://dict.example.test"); err != nil {
		t.Fatal(err)
	}
	if len(mailCapture.messages) != 1 {
		t.Fatalf("sent %d security status messages, want one", len(mailCapture.messages))
	}
	message := mailCapture.messages[0]
	if message.To != "researcher@example.test" || !strings.Contains(message.Subject, "dict") || !strings.HasPrefix(message.Text, "-----BEGIN PGP MESSAGE-----") {
		t.Fatalf("security status message was not addressed and encrypted correctly: %#v", message)
	}
	for _, forbidden := range []string{"Steps to reproduce", "confidential report", "researcher@example.test"} {
		if strings.Contains(message.Text, forbidden) {
			t.Errorf("security status message exposed %q", forbidden)
		}
	}
}

func testArmoredPublicKey(t *testing.T) []byte {
	t.Helper()
	entity, err := openpgp.NewEntity("dict Security", "test", "security@example.test", nil)
	if err != nil {
		t.Fatal(err)
	}
	var encoded bytes.Buffer
	writer, err := armor.Encode(&encoded, openpgp.PublicKeyType, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := entity.Serialize(writer); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return encoded.Bytes()
}

func TestSecurityReportReceivedWritesPrivacySafeSecurityEvent(t *testing.T) {
	app := testHandler(t)
	path := filepath.Join(t.TempDir(), "security.log")
	logger, err := securitylog.Open(securitylog.Options{Path: path, Format: "json", Rotate: "never", Keep: "none"})
	if err != nil {
		t.Fatal(err)
	}
	app.SetSecurityLogger(logger)
	app.recordSecurityReportReceived(database.SecurityReportSubmission{
		TrackingID: "sec_0123456789abcdef", Severity: "high", Component: "api",
	}, true)
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	line := string(contents)
	for _, expected := range []string{"security.report_received", "sec_0123456789abcdef", "high", "api", "notified"} {
		if !strings.Contains(line, expected) {
			t.Errorf("security log event omitted %q: %s", expected, line)
		}
	}
	for _, forbidden := range []string{"researcher@example.test", "Authorization bypass", "Steps to reproduce"} {
		if strings.Contains(line, forbidden) {
			t.Errorf("security log event exposed %q", forbidden)
		}
	}
}

func decryptSecurityReport(t *testing.T, key, ciphertext []byte) []byte {
	t.Helper()
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	nonceSize := gcm.NonceSize()
	if len(ciphertext) < nonceSize+gcm.Overhead() {
		t.Fatal("encrypted report is shorter than an AES-GCM nonce and tag")
	}
	plaintext, err := gcm.Open(nil, ciphertext[:nonceSize], ciphertext[nonceSize:], nil)
	if err != nil {
		t.Fatal(err)
	}
	return plaintext
}
