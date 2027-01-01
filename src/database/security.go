package database

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

type SecurityReportStatus struct {
	Status            string
	ResearcherComment string
	DisclosureDate    string
}

type SecurityReportMetadata struct {
	TrackingID         string
	Status             string
	Severity           string
	Component          string
	CreatedAt          string
	UpdatedAt          string
	ResearcherComment  string
	DisclosureDate     string
	CVEID              string
	ResearcherLanguage string
}

type SecurityReportEncrypted struct {
	Body      []byte
	Algorithm string
}

type SecurityReportUpdate struct {
	TrackingID     string
	Status         *string
	Comment        *string
	DisclosureDate *string
	Severity       *string
	CVEID          *string
}

type SecurityReportUpdateResult struct {
	PreviousStatus string
	Status         string
	PreviousCVEID  string
	CVEID          string
	CVEChanged     bool
}

var ErrSecurityReportNotFound = errors.New("security report not found")

func (s *Store) ListSecurityReports(ctx context.Context, status string) ([]SecurityReportMetadata, error) {
	status = strings.ToLower(strings.TrimSpace(status))
	if status != "" && !validSecurityReportStatus(status) {
		return nil, errors.New("security report status is invalid")
	}
	reports := make([]SecurityReportMetadata, 0)
	err := s.Read(ctx, func(ctx context.Context, db *sql.DB) error {
		query := `SELECT tracking_id, status, severity, component, strftime('%Y-%m-%dT%H:%M:%SZ', created_at), strftime('%Y-%m-%dT%H:%M:%SZ', updated_at) FROM security_reports`
		var rows *sql.Rows
		var err error
		if status == "" {
			rows, err = db.QueryContext(ctx, query+` ORDER BY created_at DESC, tracking_id DESC`)
		} else {
			rows, err = db.QueryContext(ctx, query+` WHERE status = ? ORDER BY created_at DESC, tracking_id DESC`, status)
		}
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var report SecurityReportMetadata
			if err := rows.Scan(&report.TrackingID, &report.Status, &report.Severity, &report.Component, &report.CreatedAt, &report.UpdatedAt); err != nil {
				return err
			}
			reports = append(reports, report)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("list security reports: %w", err)
	}
	return reports, nil
}

func (s *Store) GetSecurityReport(ctx context.Context, trackingID string) (SecurityReportMetadata, error) {
	var report SecurityReportMetadata
	err := s.Read(ctx, func(ctx context.Context, db *sql.DB) error {
		return db.QueryRowContext(ctx, `SELECT tracking_id, status, severity, component, strftime('%Y-%m-%dT%H:%M:%SZ', created_at), strftime('%Y-%m-%dT%H:%M:%SZ', updated_at), researcher_comment, COALESCE(strftime('%Y-%m-%d', disclosure_date), ''), COALESCE(cve_id, ''), researcher_language FROM security_reports WHERE tracking_id = ?`, trackingID).Scan(&report.TrackingID, &report.Status, &report.Severity, &report.Component, &report.CreatedAt, &report.UpdatedAt, &report.ResearcherComment, &report.DisclosureDate, &report.CVEID, &report.ResearcherLanguage)
	})
	if errors.Is(err, sql.ErrNoRows) {
		return SecurityReportMetadata{}, ErrSecurityReportNotFound
	}
	if err != nil {
		return SecurityReportMetadata{}, fmt.Errorf("read security report metadata: %w", err)
	}
	return report, nil
}

func (s *Store) ReadSecurityReportEncrypted(ctx context.Context, trackingID string) (SecurityReportEncrypted, error) {
	var report SecurityReportEncrypted
	err := s.Read(ctx, func(ctx context.Context, db *sql.DB) error {
		return db.QueryRowContext(ctx, `SELECT body_enc, body_alg FROM security_reports WHERE tracking_id = ?`, trackingID).Scan(&report.Body, &report.Algorithm)
	})
	if errors.Is(err, sql.ErrNoRows) {
		return SecurityReportEncrypted{}, ErrSecurityReportNotFound
	}
	if err != nil {
		return SecurityReportEncrypted{}, fmt.Errorf("read encrypted security report: %w", err)
	}
	return report, nil
}

func (s *Store) ReadSecurityReportContactEncrypted(ctx context.Context, trackingID string) ([]byte, error) {
	var contact []byte
	err := s.Read(ctx, func(ctx context.Context, db *sql.DB) error {
		return db.QueryRowContext(ctx, `SELECT contact_enc FROM security_reports WHERE tracking_id = ?`, trackingID).Scan(&contact)
	})
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrSecurityReportNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("read encrypted security report contact: %w", err)
	}
	return contact, nil
}

func (s *Store) DeleteClosedSecurityReportsBefore(ctx context.Context, cutoff time.Time) (int64, error) {
	var deleted int64
	err := s.Write(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `DELETE FROM security_reports WHERE closed_at IS NOT NULL AND CAST(strftime('%s', closed_at) AS INTEGER) <= ?`, cutoff.UTC().Unix())
		if err != nil {
			return err
		}
		deleted, err = result.RowsAffected()
		return err
	})
	if err != nil {
		return 0, fmt.Errorf("delete expired closed security reports: %w", err)
	}
	return deleted, nil
}

func (s *Store) DeleteAuditMirrorBefore(ctx context.Context, cutoff time.Time) (int64, error) {
	var deleted int64
	err := s.Write(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `DELETE FROM audit_log WHERE timestamp < ?`, cutoff.UTC().Unix())
		if err != nil {
			return err
		}
		deleted, err = result.RowsAffected()
		return err
	})
	if err != nil {
		return 0, fmt.Errorf("delete expired audit mirror rows: %w", err)
	}
	return deleted, nil
}

func (s *Store) UpdateSecurityReport(ctx context.Context, update SecurityReportUpdate) (SecurityReportUpdateResult, error) {
	update.TrackingID = strings.TrimSpace(update.TrackingID)
	if !validSecurityTrackingID(update.TrackingID) {
		return SecurityReportUpdateResult{}, errors.New("security report tracking id is invalid")
	}
	if update.Status != nil {
		value := strings.ToLower(strings.TrimSpace(*update.Status))
		if !validSecurityReportStatus(value) {
			return SecurityReportUpdateResult{}, errors.New("security report status is invalid")
		}
		update.Status = &value
	}
	if update.Comment != nil && len([]rune(*update.Comment)) > 2000 {
		return SecurityReportUpdateResult{}, errors.New("security report comment exceeds 2000 characters")
	}
	if update.DisclosureDate != nil && !validISODate(*update.DisclosureDate) {
		return SecurityReportUpdateResult{}, errors.New("security report disclosure date is invalid")
	}
	if update.Severity != nil {
		value := strings.ToLower(strings.TrimSpace(*update.Severity))
		if !validSecuritySeverity(value) {
			return SecurityReportUpdateResult{}, errors.New("security report severity is invalid")
		}
		update.Severity = &value
	}
	if update.CVEID != nil && !validCVEIdentifier(*update.CVEID) {
		return SecurityReportUpdateResult{}, errors.New("CVE identifier is invalid")
	}
	if update.Status == nil && update.Comment == nil && update.DisclosureDate == nil && update.Severity == nil && update.CVEID == nil {
		return SecurityReportUpdateResult{}, errors.New("security report update has no fields")
	}
	var result SecurityReportUpdateResult
	err := s.Write(ctx, func(tx *sql.Tx) error {
		var currentStatus, creditPreference string
		var currentCreditName, currentCVE sql.NullString
		if err := tx.QueryRowContext(ctx, `SELECT status, credit_pref, credit_name, COALESCE(cve_id, '') FROM security_reports WHERE tracking_id = ?`, update.TrackingID).Scan(&currentStatus, &creditPreference, &currentCreditName, &currentCVE); errors.Is(err, sql.ErrNoRows) {
			return ErrSecurityReportNotFound
		} else if err != nil {
			return err
		}
		if update.Status != nil && !securityStatusCanAdvance(currentStatus, *update.Status) {
			return errors.New("security report status cannot move backward or reopen")
		}
		var statusValue, commentValue, disclosureValue, severityValue, cveValue any
		if update.Status != nil {
			statusValue = *update.Status
		}
		if update.Comment != nil {
			commentValue = *update.Comment
		}
		if update.DisclosureDate != nil {
			disclosureValue = *update.DisclosureDate
		}
		if update.Severity != nil {
			severityValue = *update.Severity
		}
		if update.CVEID != nil {
			cveValue = *update.CVEID
		}
		if _, err := tx.ExecContext(ctx, `UPDATE security_reports SET status = COALESCE(?, status), researcher_comment = COALESCE(?, researcher_comment), disclosure_date = COALESCE(?, disclosure_date), severity = COALESCE(?, severity), cve_id = COALESCE(?, cve_id), updated_at = CURRENT_TIMESTAMP, closed_at = CASE WHEN ? IN ('disclosed', 'wont_fix') THEN COALESCE(closed_at, CURRENT_TIMESTAMP) ELSE closed_at END WHERE tracking_id = ?`, statusValue, commentValue, disclosureValue, severityValue, cveValue, statusValue, update.TrackingID); err != nil {
			return err
		}
		newStatus := currentStatus
		if update.Status != nil {
			newStatus = *update.Status
		}
		if newStatus == "disclosed" && currentStatus != "disclosed" && creditPreference != "no" {
			credit := ""
			if creditPreference == "anon" {
				var count int
				if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM security_thanks WHERE credit LIKE 'Anonymous Researcher #%';`).Scan(&count); err != nil {
					return err
				}
				credit = fmt.Sprintf("Anonymous Researcher #%d", count+1)
			} else if currentCreditName.Valid {
				credit = currentCreditName.String
			}
			if credit == "" {
				return errors.New("security report credit name is missing")
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO security_thanks(tracking_id, credit, visible, severity, disclosed_on) SELECT tracking_id, ?, TRUE, severity, date('now') FROM security_reports WHERE tracking_id = ? ON CONFLICT(tracking_id) DO NOTHING`, credit, update.TrackingID); err != nil {
				return err
			}
		}
		newCVE := currentCVE.String
		if update.CVEID != nil {
			newCVE = *update.CVEID
		}
		result = SecurityReportUpdateResult{PreviousStatus: currentStatus, Status: newStatus, PreviousCVEID: currentCVE.String, CVEID: newCVE, CVEChanged: newCVE != currentCVE.String}
		return nil
	})
	if err != nil {
		return SecurityReportUpdateResult{}, fmt.Errorf("update security report: %w", err)
	}
	return result, nil
}

func securityStatusCanAdvance(current, next string) bool {
	if current == next {
		return true
	}
	if current == "disclosed" || current == "wont_fix" {
		return false
	}
	if next == "wont_fix" {
		return true
	}
	progress := map[string]int{"received": 0, "triaged": 1, "confirmed": 2, "patching": 3, "disclosed": 4}
	currentProgress, currentOK := progress[current]
	nextProgress, nextOK := progress[next]
	return currentOK && nextOK && nextProgress > currentProgress
}

func validSecurityTrackingID(value string) bool {
	if len(value) != 20 || !strings.HasPrefix(value, "sec_") {
		return false
	}
	decoded, err := hex.DecodeString(strings.TrimPrefix(value, "sec_"))
	return err == nil && len(decoded) == 8
}

func validCVEIdentifier(value string) bool {
	value = strings.TrimSpace(value)
	if len(value) < len("CVE-YYYY-NNNN") || !strings.HasPrefix(value, "CVE-") || value[8] != '-' {
		return false
	}
	for index, character := range value {
		if index < 4 && index >= len("CVE-") || index >= 4 && index < 8 || index >= 9 {
			if character < '0' || character > '9' {
				return false
			}
		}
	}
	return true
}

func validSecurityReportStatus(status string) bool {
	switch status {
	case "received", "triaged", "confirmed", "patching", "disclosed", "wont_fix":
		return true
	default:
		return false
	}
}

type SecurityReportSubmission struct {
	TrackingID       string
	IDWindow         int64
	Severity         string
	Component        string
	BodyEncrypted    []byte
	BodyAlgorithm    string
	ContactEncrypted []byte
	Language         string
	CreditPreference string
	CreditName       *string
	CVERequested     bool
	TokenHash        string
}

func (s *Store) CreateSecurityReport(ctx context.Context, report SecurityReportSubmission) error {
	trackingSuffix, trackingErr := hex.DecodeString(strings.TrimPrefix(report.TrackingID, "sec_"))
	tokenHash, tokenHashErr := hex.DecodeString(report.TokenHash)
	if len(report.TrackingID) != 20 || !strings.HasPrefix(report.TrackingID, "sec_") || trackingErr != nil || len(trackingSuffix) != 8 || report.IDWindow < 0 ||
		!validSecuritySeverity(report.Severity) || strings.TrimSpace(report.Component) == "" || len([]rune(report.Component)) > 255 ||
		(report.BodyAlgorithm != "pgp" && report.BodyAlgorithm != "aes-256-gcm") ||
		(report.BodyAlgorithm == "aes-256-gcm" && len(report.BodyEncrypted) < 28) ||
		(report.BodyAlgorithm == "pgp" && !strings.HasPrefix(string(report.BodyEncrypted), "-----BEGIN PGP MESSAGE-----")) ||
		len(report.ContactEncrypted) < 28 || strings.TrimSpace(report.Language) == "" ||
		(report.CreditPreference != "name" && report.CreditPreference != "handle" && report.CreditPreference != "anon" && report.CreditPreference != "no") ||
		tokenHashErr != nil || len(tokenHash) != sha256.Size {
		return errors.New("security report submission is invalid")
	}
	if report.CreditName != nil && (report.CreditPreference != "name" && report.CreditPreference != "handle" || strings.TrimSpace(*report.CreditName) == "" || len([]rune(*report.CreditName)) > 100) ||
		(report.CreditPreference == "name" || report.CreditPreference == "handle") && report.CreditName == nil ||
		(report.CreditPreference == "anon" || report.CreditPreference == "no") && report.CreditName != nil {
		return errors.New("security report credit name is invalid")
	}
	return s.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO security_reports(tracking_id, id_window, severity, component, body_enc, body_alg, contact_enc, researcher_language, credit_pref, credit_name, cve_requested, token_hash) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, report.TrackingID, report.IDWindow, report.Severity, strings.TrimSpace(report.Component), report.BodyEncrypted, report.BodyAlgorithm, report.ContactEncrypted, report.Language, report.CreditPreference, report.CreditName, report.CVERequested, report.TokenHash)
		if err != nil {
			return fmt.Errorf("insert security report: %w", err)
		}
		return nil
	})
}

// RotateSecurityReportPGPKey re-encrypts retained PGP bodies and commits the
// new key metadata in the same transaction. The callback must not perform I/O.
func (s *Store) RotateSecurityReportPGPKey(ctx context.Context, metadata PGPKeyMetadata, reencrypt func([]byte) ([]byte, error)) error {
	if reencrypt == nil {
		return errors.New("security PGP re-encryption function is unavailable")
	}
	if metadata.KeyserversPublished == "" {
		metadata.KeyserversPublished = "[]"
	}
	if err := validatePGPKeyMetadata(metadata); err != nil {
		return err
	}
	createdAt := metadata.CreatedAt.UTC().Format(time.RFC3339)
	expiresAt := nullablePGPTime(metadata.ExpiresAt)
	lastRotatedAt := nullablePGPTime(metadata.LastRotatedAt)
	return s.Write(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT tracking_id, body_enc FROM security_reports WHERE body_alg = 'pgp'`)
		if err != nil {
			return fmt.Errorf("read PGP-encrypted security reports: %w", err)
		}
		type encryptedReport struct {
			trackingID string
			body       []byte
		}
		reports := make([]encryptedReport, 0)
		for rows.Next() {
			var report encryptedReport
			if err := rows.Scan(&report.trackingID, &report.body); err != nil {
				_ = rows.Close()
				return fmt.Errorf("read PGP-encrypted security report: %w", err)
			}
			reports = append(reports, report)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return fmt.Errorf("iterate PGP-encrypted security reports: %w", err)
		}
		if err := rows.Close(); err != nil {
			return fmt.Errorf("close PGP-encrypted security reports: %w", err)
		}
		for _, report := range reports {
			body, err := reencrypt(report.body)
			if err != nil {
				return fmt.Errorf("re-encrypt security report %s: %w", report.trackingID, err)
			}
			if len(body) == 0 || !strings.HasPrefix(string(body), "-----BEGIN PGP MESSAGE-----") {
				return fmt.Errorf("re-encrypted security report %s is not an armored PGP message", report.trackingID)
			}
			if _, err := tx.ExecContext(ctx, `UPDATE security_reports SET body_enc = ? WHERE tracking_id = ? AND body_alg = 'pgp'`, body, report.trackingID); err != nil {
				return fmt.Errorf("update PGP-encrypted security report %s: %w", report.trackingID, err)
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO security_pgp_key_metadata(id, fingerprint, created_at, expires_at, last_rotated_at, keyservers_published, revoked) VALUES(1, ?, ?, ?, ?, ?, FALSE) ON CONFLICT(id) DO UPDATE SET fingerprint = excluded.fingerprint, created_at = excluded.created_at, expires_at = excluded.expires_at, last_rotated_at = excluded.last_rotated_at, keyservers_published = excluded.keyservers_published, revoked = FALSE`, metadata.Fingerprint, createdAt, expiresAt, lastRotatedAt, metadata.KeyserversPublished); err != nil {
			return fmt.Errorf("commit rotated security PGP metadata: %w", err)
		}
		return nil
	})
}

var errInvalidSecurityThanks = errors.New("security thanks entry is invalid")

func (s *Store) ListSecurityThanks(ctx context.Context) ([]SecurityThanksEntry, error) {
	entries := make([]SecurityThanksEntry, 0)
	err := s.Read(ctx, func(ctx context.Context, db *sql.DB) error {
		rows, err := db.QueryContext(ctx, `SELECT credit, severity, strftime('%Y-%m-%d', disclosed_on) FROM security_thanks WHERE visible = TRUE ORDER BY disclosed_on DESC, tracking_id DESC`)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var entry SecurityThanksEntry
			if err := rows.Scan(&entry.Credit, &entry.Severity, &entry.DisclosedOn); err != nil {
				return err
			}
			entries = append(entries, entry)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("list security thanks entries: %w", err)
	}
	return entries, nil
}

func (s *Store) AddSecurityThanks(ctx context.Context, trackingID, credit, severity, disclosedOn string) error {
	trackingID = strings.TrimSpace(trackingID)
	credit = strings.TrimSpace(credit)
	severity = strings.ToLower(strings.TrimSpace(severity))
	disclosedOn = strings.TrimSpace(disclosedOn)
	if !strings.HasPrefix(trackingID, "sec_") || len(trackingID) != 20 || credit == "" || len([]rune(credit)) > 120 || !validSecuritySeverity(severity) || !validISODate(disclosedOn) {
		return errInvalidSecurityThanks
	}
	return s.Write(ctx, func(tx *sql.Tx) error {
		if credit == "anon" {
			var count int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM security_thanks WHERE credit LIKE 'Anonymous Researcher #%';`).Scan(&count); err != nil {
				return err
			}
			credit = fmt.Sprintf("Anonymous Researcher #%d", count+1)
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO security_thanks(tracking_id, credit, visible, severity, disclosed_on) VALUES(?, ?, TRUE, ?, ?) ON CONFLICT(tracking_id) DO NOTHING`, trackingID, credit, severity, disclosedOn)
		return err
	})
}

func (s *Store) ReadSecurityReportStatus(ctx context.Context, trackingID, tokenHash, utcDate string, now int64, consume bool) (SecurityReportStatus, bool, error) {
	var result SecurityReportStatus
	found := false
	read := func(ctx context.Context, queryer interface {
		QueryRowContext(context.Context, string, ...any) *sql.Row
	}) error {
		var storedHash, usedDate, closedAt string
		var closedUnix sql.NullInt64
		err := queryer.QueryRowContext(ctx, `SELECT status, researcher_comment, COALESCE(strftime('%Y-%m-%d', disclosure_date), ''), token_hash, COALESCE(strftime('%Y-%m-%d', token_last_used), ''), COALESCE(CAST(strftime('%s', closed_at) AS INTEGER), 0) FROM security_reports WHERE tracking_id = ?`, trackingID).Scan(&result.Status, &result.ResearcherComment, &result.DisclosureDate, &storedHash, &usedDate, &closedUnix)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if len(storedHash) != len(tokenHash) || subtle.ConstantTimeCompare([]byte(storedHash), []byte(tokenHash)) != 1 || (closedUnix.Valid && closedUnix.Int64 > 0 && closedUnix.Int64 <= now-30*86400) {
			return nil
		}
		if consume && usedDate >= utcDate {
			return nil
		}
		if consume {
			err := queryer.QueryRowContext(ctx, `UPDATE security_reports SET token_last_used = ? WHERE tracking_id = ? RETURNING tracking_id`, utcDate, trackingID).Scan(&closedAt)
			if err != nil || closedAt == "" {
				return err
			}
		}
		found = true
		return nil
	}
	if consume {
		err := s.Write(ctx, func(tx *sql.Tx) error { return read(ctx, tx) })
		if err != nil {
			return SecurityReportStatus{}, false, fmt.Errorf("read security report status: %w", err)
		}
		return result, found, nil
	}
	err := s.Read(ctx, func(ctx context.Context, db *sql.DB) error { return read(ctx, db) })
	if err != nil {
		return SecurityReportStatus{}, false, fmt.Errorf("read security report status: %w", err)
	}
	return result, found, nil
}

func validSecuritySeverity(value string) bool {
	switch value {
	case "critical", "high", "medium", "low", "informational":
		return true
	default:
		return false
	}
}

func validISODate(value string) bool {
	parsed, err := time.Parse("2006-01-02", value)
	return err == nil && parsed.Format("2006-01-02") == value
}
