package server

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/mail"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	auditlog "github.com/apimgr/dict/src/audit"
	"github.com/apimgr/dict/src/common/i18n"
	"github.com/apimgr/dict/src/common/securitypgp"
	"github.com/apimgr/dict/src/database"
	"github.com/apimgr/dict/src/notify"
)

type securityReportBody struct {
	AffectedEndpoint      string `json:"affected_endpoint,omitempty"`
	Summary               string `json:"summary"`
	Steps                 string `json:"steps"`
	Impact                string `json:"impact"`
	SuggestedFix          string `json:"suggested_fix,omitempty"`
	DisclosureDays        int    `json:"disclosure_days"`
	CoordinatedDisclosure bool   `json:"coordinated_disclosure"`
	RequestUserAgent      string `json:"request_user_agent"`
	AppVersion            string `json:"app_version"`
	CommitHash            string `json:"commit_hash"`
	Timestamp             string `json:"timestamp"`
}

type securityReportContact struct {
	Email         string `json:"email"`
	ResearcherGPG string `json:"researcher_gpg,omitempty"`
}

func (s *Server) prepareSecurityReport(r *http.Request, values map[string]string, now time.Time) (database.SecurityReportSubmission, string, error) {
	if err := validateSecurityReportValues(values); err != nil {
		return database.SecurityReportSubmission{}, "", err
	}
	securityID := strings.TrimSpace(values["security_id"])
	window, valid := s.securityIDWindowForValue(securityID, now)
	if !valid {
		return database.SecurityReportSubmission{}, "", errors.New("security report id is invalid")
	}
	key := s.securityEncryptionKeySnapshot()
	if len(key) != 32 {
		return database.SecurityReportSubmission{}, "", errors.New("security report encryption key is unavailable")
	}
	researcherPGPKey, err := normalizeResearcherPGPKey(r.Context(), values["researcher_gpg"])
	if err != nil {
		return database.SecurityReportSubmission{}, "", err
	}
	creditPreference, creditName := securityCredit(values)
	severity := strings.ToLower(strings.TrimSpace(values["severity"]))
	body := securityReportBody{
		AffectedEndpoint: strings.TrimSpace(values["affected_endpoint"]),
		Summary:          strings.TrimSpace(values["summary"]), Steps: strings.TrimSpace(values["steps"]),
		Impact: strings.TrimSpace(values["impact"]), SuggestedFix: strings.TrimSpace(values["suggested_fix"]),
		DisclosureDays: securityDisclosureDays(values["disclosure_days"]), CoordinatedDisclosure: true,
		RequestUserAgent: r.UserAgent(), AppVersion: s.Version, CommitHash: s.BuildCommit,
		Timestamp: now.UTC().Format(time.RFC3339),
	}
	bodyBytes, err := json.Marshal(body)
	if err != nil {
		return database.SecurityReportSubmission{}, "", fmt.Errorf("encode security report: %w", err)
	}
	contactBytes, err := json.Marshal(securityReportContact{Email: strings.TrimSpace(values["email"]), ResearcherGPG: string(researcherPGPKey)})
	if err != nil {
		return database.SecurityReportSubmission{}, "", fmt.Errorf("encode security report contact: %w", err)
	}
	bodyEncrypted, bodyAlgorithm, err := s.encryptSecurityReportBody(bodyBytes)
	if err != nil {
		return database.SecurityReportSubmission{}, "", err
	}
	contactEncrypted, err := encryptSecurityReport(key, contactBytes)
	if err != nil {
		return database.SecurityReportSubmission{}, "", err
	}
	var trackingRandom [8]byte
	if _, err := rand.Read(trackingRandom[:]); err != nil {
		return database.SecurityReportSubmission{}, "", fmt.Errorf("generate security report tracking id: %w", err)
	}
	var statusRandom [32]byte
	if _, err := rand.Read(statusRandom[:]); err != nil {
		return database.SecurityReportSubmission{}, "", fmt.Errorf("generate security report status token: %w", err)
	}
	statusToken := base64.RawURLEncoding.EncodeToString(statusRandom[:])
	statusDigest := sha256.Sum256([]byte(statusToken))
	report := database.SecurityReportSubmission{
		TrackingID: "sec_" + hex.EncodeToString(trackingRandom[:]), IDWindow: window,
		Severity: severity, Component: securityComponentValue(values),
		BodyEncrypted: bodyEncrypted, BodyAlgorithm: bodyAlgorithm, ContactEncrypted: contactEncrypted,
		Language: i18n.Resolve(r).Meta.Language, CreditPreference: creditPreference,
		CreditName: creditName, CVERequested: values["cve_requested"] == "on",
		TokenHash: hex.EncodeToString(statusDigest[:]),
	}
	return report, statusToken, nil
}

func (s *Server) encryptSecurityReportBody(plaintext []byte) ([]byte, string, error) {
	publicKey, err := readSecurityPGPPublicKey(s.securityPGPPublicKeyPath)
	if err == nil {
		ciphertext, encryptErr := encryptSecurityPGP(publicKey, plaintext)
		if encryptErr != nil {
			return nil, "", encryptErr
		}
		return ciphertext, "pgp", nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, "", err
	}
	key := s.securityEncryptionKeySnapshot()
	if len(key) != 32 {
		return nil, "", errors.New("security report encryption key is unavailable")
	}
	ciphertext, err := encryptSecurityReport(key, plaintext)
	if err != nil {
		return nil, "", err
	}
	return ciphertext, "aes-256-gcm", nil
}

func (s *Server) storeSecurityReport(r *http.Request, values map[string]string, now time.Time) (trackingID string, acknowledged bool, returnErr error) {
	var release func() error
	lockHeld := false
	if s.securityPGPPublicKeyPath != "" {
		release, returnErr = securitypgp.Acquire(r.Context(), filepath.Join(filepath.Dir(s.securityPGPPublicKeyPath), "pgp.lock"))
		if returnErr != nil {
			return "", false, returnErr
		}
		lockHeld = true
		defer func() {
			if lockHeld {
				returnErr = errors.Join(returnErr, release())
			}
		}()
	}
	report, statusToken, err := s.prepareSecurityReport(r, values, now)
	if err != nil {
		return "", false, err
	}
	store := s.securityReportStoreSnapshot()
	if store == nil {
		return "", false, errors.New("security report database is unavailable")
	}
	if err := store.CreateSecurityReport(r.Context(), report); err != nil {
		return "", false, err
	}
	if lockHeld {
		if err := release(); err != nil {
			return "", false, fmt.Errorf("release security PGP submission lock: %w", err)
		}
		lockHeld = false
	}
	notified, acknowledged := s.notifySecurityReport(r, report, statusToken)
	s.recordSecurityReportReceived(report, notified)
	return report.TrackingID, acknowledged, nil
}

func (s *Server) notifySecurityReport(r *http.Request, report database.SecurityReportSubmission, statusToken string) (bool, bool) {
	sender := s.contactMailSenderSnapshot()
	if sender == nil {
		return false, false
	}
	settings := s.currentPageSettings()
	_, fqdn, _ := s.GetURLVars(r)
	recipient := resolveContactRecipient(settings.ContactSecurityEmail, fqdn)
	notified := false
	if recipient != "" {
		if report.BodyAlgorithm == "pgp" {
			message := notify.EmailMessage{
				To: recipient, Subject: "[" + s.AppName + " security] Encrypted report " + report.TrackingID,
				TextOnly: true, PGPEncrypted: report.BodyEncrypted,
			}
			if err := sender.Send(r.Context(), message); err == nil {
				notified = true
			}
		} else {
			messageText := "Warning: no project OpenPGP public key is configured. The security report body is encrypted with AES-256-GCM and attached."
			message := notify.EmailMessage{
				To: recipient, Subject: "[" + s.AppName + " security] Encrypted report " + report.TrackingID,
				Text:        messageText,
				TextOnly:    true,
				Attachments: []notify.EmailAttachment{{Filename: report.TrackingID + ".enc", ContentType: "application/octet-stream", Data: report.BodyEncrypted}},
			}
			if err := sender.Send(r.Context(), message); err == nil {
				notified = true
			}
		}
	} else if admin := resolveContactRecipient(settings.ContactAdminEmail, fqdn); admin != "" {
		message := notify.EmailMessage{
			To: admin, Subject: "[" + s.AppName + " security] Report received " + report.TrackingID,
			Text:     fmt.Sprintf("A security report was received.\nTracking ID: %s\nSeverity: %s\nComponent: %s\nRead the encrypted report with: dict --maintenance security export %s --output FILE", report.TrackingID, report.Severity, securityAuditComponent(report.Component), report.TrackingID),
			TextOnly: true,
		}
		if err := sender.Send(r.Context(), message); err == nil {
			notified = true
		}
	}
	acknowledged := false
	contactBytes, err := decryptSecurityReportValue(s.securityEncryptionKeySnapshot(), report.ContactEncrypted)
	if err != nil {
		log.Printf("ERROR: decrypt security report contact for acknowledgment: %v", err)
		return notified, false
	}
	var contact securityReportContact
	if err := json.Unmarshal(contactBytes, &contact); err != nil || contact.Email == "" {
		log.Printf("ERROR: invalid encrypted security report contact for acknowledgment")
		return notified, false
	}
	statusPath := "/server/security/report/" + url.PathEscape(report.TrackingID) + "?" + url.Values{"token": []string{statusToken}}.Encode()
	if statusURL, ok := s.BuildAbsoluteURL(r, statusPath); ok {
		ackText := "We received your security report.\nTracking ID: " + report.TrackingID + "\nStatus: " + statusURL
		if contact.ResearcherGPG != "" {
			encrypted, encryptErr := encryptSecurityPGP([]byte(contact.ResearcherGPG), []byte(ackText))
			if encryptErr != nil {
				log.Printf("ERROR: encrypt security report acknowledgment: %v", encryptErr)
				return notified, false
			}
			ackText = string(encrypted)
		}
		ack := notify.EmailMessage{
			To: contact.Email, Subject: "[" + s.AppName + " security] Report received " + report.TrackingID,
			Text:     ackText,
			TextOnly: true,
		}
		if err := sender.Send(r.Context(), ack); err == nil {
			acknowledged = true
		}
	}
	return notified, acknowledged
}

func (s *Server) recordSecurityReportReceived(report database.SecurityReportSubmission, notified bool) {
	event := auditlog.Event{
		Name: "security.report_received", Category: "security", Severity: "info",
		Actor: auditlog.Actor{Type: "system"}, Source: "web", Result: "success",
		Details: map[string]any{
			"tracking_id": report.TrackingID, "notified": notified, "severity": report.Severity,
			"component": securityAuditComponent(report.Component),
		},
	}
	if s.auditLogger != nil {
		if _, err := s.auditLogger.Append(event); err != nil {
			log.Printf("ERROR: append audit event security.report_received: %v", err)
		}
	}
	s.appendSecurityLog(event)
}

// SendSecurityReportStatusEmail sends a content-free status or CVE notice.
func SendSecurityReportStatusEmail(ctx context.Context, sender ContactMailSender, configDirectory string, encryptionKey, encryptedContact []byte, trackingID, status, cveID, language, appName, appURL string) error {
	if sender == nil {
		return errors.New("email transport is unavailable")
	}
	contactBytes, err := decryptSecurityReportValue(encryptionKey, encryptedContact)
	if err != nil {
		return err
	}
	var contact securityReportContact
	if err := json.Unmarshal(contactBytes, &contact); err != nil || contact.Email == "" {
		return errors.New("encrypted security report contact is invalid")
	}
	subject, body, err := renderOperatorEmail(configDirectory, "security_report_status", language, "", map[string]string{
		"tracking_id": trackingID, "status": status, "cve_id": cveID, "app_name": appName, "app_url": appURL,
	})
	if err != nil {
		return err
	}
	if cveID != "" {
		if _, custom := customEmailTemplatePath(configDirectory, "security_report_status"); !custom {
			body += "\n" + i18n.Text(language, "email.templates.security_report_status.cve_label") + ": " + cveID
		}
	}
	if contact.ResearcherGPG != "" {
		ciphertext, encryptErr := encryptSecurityPGP([]byte(contact.ResearcherGPG), []byte(body))
		if encryptErr != nil {
			return fmt.Errorf("encrypt security report status notice: %w", encryptErr)
		}
		body = string(ciphertext)
	}
	return sender.Send(ctx, notify.EmailMessage{To: contact.Email, Subject: subject, Text: body, TextOnly: true})
}

func securityComponentValue(values map[string]string) string {
	component := strings.TrimSpace(values["component"])
	if component == "other" {
		return strings.TrimSpace(values["component_other"])
	}
	return component
}

func securityAuditComponent(component string) string {
	component = strings.TrimSpace(component)
	switch component {
	case "dict", "web", "api", "cli", "data":
		return component
	default:
		return "other"
	}
}

func encryptSecurityReport(key, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("initialize security report encryption: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("initialize security report encryption: %w", err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("generate security report nonce: %w", err)
	}
	return gcm.Seal(nonce, nonce, plaintext, nil), nil
}

func decryptSecurityReportValue(key, ciphertext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("initialize security report decryption: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("initialize security report decryption: %w", err)
	}
	if len(ciphertext) < gcm.NonceSize()+gcm.Overhead() {
		return nil, errors.New("encrypted security report contact is truncated")
	}
	nonce := ciphertext[:gcm.NonceSize()]
	plaintext, err := gcm.Open(nil, nonce, ciphertext[gcm.NonceSize():], nil)
	if err != nil {
		return nil, fmt.Errorf("decrypt security report contact: %w", err)
	}
	return plaintext, nil
}

func securityCredit(values map[string]string) (string, *string) {
	switch strings.ToLower(strings.TrimSpace(values["credit_preference"])) {
	case "name":
		name := strings.TrimSpace(values["name"])
		return "name", &name
	case "handle":
		handle := strings.TrimSpace(values["credit_handle"])
		return "handle", &handle
	case "anon":
		return "anon", nil
	case "no":
		return "no", nil
	default:
		return "", nil
	}
}

func securityDisclosureDays(value string) int {
	value = strings.TrimSpace(value)
	if value == "" {
		return 90
	}
	days, err := strconv.Atoi(value)
	if err != nil || days < 1 {
		return 0
	}
	return days
}

func validateSecurityReportValues(values map[string]string) error {
	if values["coordinated_disclosure"] != "on" {
		return errors.New("coordinated disclosure agreement is required")
	}
	address, err := mail.ParseAddress(strings.TrimSpace(values["email"]))
	if err != nil || address.Address != strings.TrimSpace(values["email"]) {
		return errors.New("security report email is invalid")
	}
	severity := strings.ToLower(strings.TrimSpace(values["severity"]))
	if severity != "critical" && severity != "high" && severity != "medium" && severity != "low" && severity != "informational" {
		return errors.New("security report severity is invalid")
	}
	component := strings.TrimSpace(values["component"])
	if component == "" || utf8.RuneCountInString(component) > 255 {
		return errors.New("security report component is invalid")
	}
	limits := map[string]int{
		"name": 100, "researcher_gpg": 16384, "component_other": 255, "affected_endpoint": 2048,
		"summary": 200, "steps": 10000, "impact": 5000, "suggested_fix": 5000, "credit_handle": 100,
	}
	for field, limit := range limits {
		if utf8.RuneCountInString(strings.TrimSpace(values[field])) > limit {
			return fmt.Errorf("security report %s exceeds its maximum length", field)
		}
	}
	if strings.TrimSpace(values["summary"]) == "" || strings.TrimSpace(values["steps"]) == "" || strings.TrimSpace(values["impact"]) == "" {
		return errors.New("security report summary, steps, and impact are required")
	}
	if strings.HasPrefix(strings.TrimSpace(values["researcher_gpg"]), "https://") && utf8.RuneCountInString(strings.TrimSpace(values["researcher_gpg"])) > 2048 {
		return errors.New("security report researcher GPG URL is too long")
	}
	creditPreference, creditName := securityCredit(values)
	if creditPreference == "" || creditPreference == "handle" && (creditName == nil || strings.TrimSpace(*creditName) == "") {
		return errors.New("security report credit preference is invalid")
	}
	if strings.TrimSpace(values["disclosure_days"]) != "" && securityDisclosureDays(values["disclosure_days"]) == 0 {
		return errors.New("security report disclosure timeline is invalid")
	}
	return nil
}
