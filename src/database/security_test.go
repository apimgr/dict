package database

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCreateSecurityReportPersistsOnlyEncryptedPayloads(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	}()
	if err := store.EnsureSchema(context.Background()); err != nil {
		t.Fatal(err)
	}
	body := make([]byte, 28)
	body[0] = 0x01
	contact := make([]byte, 28)
	contact[0] = 0x05
	credit := "researcher"
	report := SecurityReportSubmission{
		TrackingID: "sec_0123456789abcdef", IDWindow: 100, Severity: "high", Component: "API",
		BodyEncrypted: body, BodyAlgorithm: "aes-256-gcm", ContactEncrypted: contact,
		Language: "en", CreditPreference: "handle", CreditName: &credit,
		TokenHash: strings.Repeat("a", 64),
	}
	if err := store.CreateSecurityReport(context.Background(), report); err != nil {
		t.Fatal(err)
	}
	if err := store.Read(context.Background(), func(ctx context.Context, db *sql.DB) error {
		var storedBody, storedContact []byte
		var plainText string
		if err := db.QueryRowContext(ctx, `SELECT body_enc, contact_enc, component FROM security_reports WHERE tracking_id = ?`, report.TrackingID).Scan(&storedBody, &storedContact, &plainText); err != nil {
			return err
		}
		if !bytes.Equal(storedBody, body) || !bytes.Equal(storedContact, contact) || plainText != "API" {
			return fmt.Errorf("stored report values do not match encrypted submission metadata")
		}
		if bytes.Contains(storedBody, []byte("steps to reproduce")) || bytes.Contains(storedContact, []byte("researcher@example.test")) {
			return fmt.Errorf("report plaintext was stored")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestCreateSecurityReportRejectsUnencryptedOrMalformedValues(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	if err := store.EnsureSchema(context.Background()); err != nil {
		t.Fatal(err)
	}
	report := SecurityReportSubmission{
		TrackingID: "sec_0123456789abcdef", IDWindow: 100, Severity: "high", Component: "API",
		BodyEncrypted: make([]byte, 28), BodyAlgorithm: "aes-256-gcm", ContactEncrypted: make([]byte, 28),
		Language: "en", CreditPreference: "no", TokenHash: strings.Repeat("b", 64),
	}
	invalid := report
	invalid.BodyEncrypted = []byte("plaintext report")
	if err := store.CreateSecurityReport(context.Background(), invalid); err == nil {
		t.Fatal("short AES report body was accepted")
	}
	invalid = report
	invalid.CreditPreference = "handle"
	if err := store.CreateSecurityReport(context.Background(), invalid); err == nil {
		t.Fatal("handle credit without a name was accepted")
	}
	if err := store.CreateSecurityReport(context.Background(), report); err != nil {
		t.Fatal(err)
	}
}

func TestSecurityReportOperatorReadsExcludeBodyFromMetadata(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	if err := store.EnsureSchema(context.Background()); err != nil {
		t.Fatal(err)
	}
	body := []byte("-----BEGIN PGP MESSAGE-----\nencrypted report payload\n-----END PGP MESSAGE-----")
	report := SecurityReportSubmission{
		TrackingID: "sec_0123456789abcdef", IDWindow: 100, Severity: "high", Component: "API",
		BodyEncrypted: body, BodyAlgorithm: "pgp", ContactEncrypted: make([]byte, 28),
		Language: "en", CreditPreference: "no", TokenHash: strings.Repeat("a", 64),
	}
	if err := store.CreateSecurityReport(context.Background(), report); err != nil {
		t.Fatal(err)
	}
	listed, err := store.ListSecurityReports(context.Background(), "received")
	if err != nil || len(listed) != 1 || listed[0].TrackingID != report.TrackingID || listed[0].Severity != report.Severity {
		t.Fatalf("list metadata = %#v, %v", listed, err)
	}
	all, err := store.ListSecurityReports(context.Background(), "")
	if err != nil || len(all) != 1 || all[0].Component != "API" {
		t.Fatalf("list all metadata = %#v, %v", all, err)
	}
	detail, err := store.GetSecurityReport(context.Background(), report.TrackingID)
	if err != nil || detail.Status != "received" || detail.CreatedAt == "" || detail.UpdatedAt == "" {
		t.Fatalf("get metadata = %#v, %v", detail, err)
	}
	if strings.Contains(fmt.Sprintf("%#v", detail), string(body)) {
		t.Fatal("report metadata exposed encrypted body")
	}
	exported, err := store.ReadSecurityReportEncrypted(context.Background(), report.TrackingID)
	if err != nil || exported.Algorithm != "pgp" || !bytes.Equal(exported.Body, body) {
		t.Fatalf("encrypted export = %#v, %v", exported, err)
	}
	if _, err := store.ListSecurityReports(context.Background(), "invalid"); err == nil {
		t.Fatal("invalid status filter was accepted")
	}
	if _, err := store.GetSecurityReport(context.Background(), "sec_ffffffffffffffff"); err != ErrSecurityReportNotFound {
		t.Fatalf("missing report error = %v", err)
	}
}

func TestSecurityRetentionDeletesClosedReportsAndOldAuditMirrorRows(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "security-retention.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	if err := store.EnsureSchema(context.Background()); err != nil {
		t.Fatal(err)
	}
	baseReport := SecurityReportSubmission{
		IDWindow: 100, Severity: "high", Component: "api", BodyEncrypted: bytes.Repeat([]byte("b"), 28),
		BodyAlgorithm: "aes-256-gcm", ContactEncrypted: bytes.Repeat([]byte("c"), 28), Language: "en",
		CreditPreference: "no", TokenHash: strings.Repeat("a", 64),
	}
	closedReport := baseReport
	closedReport.TrackingID = "sec_0123456789abcdef"
	if err := store.CreateSecurityReport(context.Background(), closedReport); err != nil {
		t.Fatal(err)
	}
	disclosed := "disclosed"
	if _, err := store.UpdateSecurityReport(context.Background(), SecurityReportUpdate{TrackingID: closedReport.TrackingID, Status: &disclosed}); err != nil {
		t.Fatal(err)
	}
	openReport := baseReport
	openReport.TrackingID = "sec_1123456789abcdef"
	if err := store.CreateSecurityReport(context.Background(), openReport); err != nil {
		t.Fatal(err)
	}
	deleted, err := store.DeleteClosedSecurityReportsBefore(context.Background(), time.Now().UTC().Add(time.Minute))
	if err != nil || deleted != 1 {
		t.Fatalf("deleted closed reports = %d, %v", deleted, err)
	}
	if _, err := store.GetSecurityReport(context.Background(), closedReport.TrackingID); err != ErrSecurityReportNotFound {
		t.Fatalf("closed report after retention = %v", err)
	}
	if _, err := store.GetSecurityReport(context.Background(), openReport.TrackingID); err != nil {
		t.Fatalf("open report was deleted: %v", err)
	}
	if err := store.RecordAuditMirror(context.Background(), "audit-1", "security", "security.report_received", "info", "", "", "", nil, true); err != nil {
		t.Fatal(err)
	}
	deleted, err = store.DeleteAuditMirrorBefore(context.Background(), time.Now().UTC().Add(time.Minute))
	if err != nil || deleted != 1 {
		t.Fatalf("deleted audit mirror rows = %d, %v", deleted, err)
	}
}

func TestUpdateSecurityReportAdvancesStatusAndCreatesThanksAtomically(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	if err := store.EnsureSchema(context.Background()); err != nil {
		t.Fatal(err)
	}
	credit := "researcher"
	report := SecurityReportSubmission{
		TrackingID: "sec_0123456789abcdef", IDWindow: 100, Severity: "high", Component: "API",
		BodyEncrypted: []byte("-----BEGIN PGP MESSAGE-----\nbody\n-----END PGP MESSAGE-----"), BodyAlgorithm: "pgp",
		ContactEncrypted: make([]byte, 28), Language: "en", CreditPreference: "name", CreditName: &credit,
		TokenHash: strings.Repeat("a", 64),
	}
	if err := store.CreateSecurityReport(context.Background(), report); err != nil {
		t.Fatal(err)
	}
	triaged := "triaged"
	comment := "We are investigating."
	date := "2027-01-15"
	severity := "critical"
	cve := "CVE-2026-12345"
	result, err := store.UpdateSecurityReport(context.Background(), SecurityReportUpdate{
		TrackingID: report.TrackingID, Status: &triaged, Comment: &comment,
		DisclosureDate: &date, Severity: &severity, CVEID: &cve,
	})
	if err != nil || result.PreviousStatus != "received" || result.Status != "triaged" || !result.CVEChanged || result.CVEID != cve {
		t.Fatalf("triage update = %#v, %v", result, err)
	}
	confirmed := "confirmed"
	if _, err := store.UpdateSecurityReport(context.Background(), SecurityReportUpdate{TrackingID: report.TrackingID, Status: &confirmed}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.UpdateSecurityReport(context.Background(), SecurityReportUpdate{TrackingID: report.TrackingID, Status: &triaged}); err == nil {
		t.Fatal("backward status transition was accepted")
	}
	disclosed := "disclosed"
	if _, err := store.UpdateSecurityReport(context.Background(), SecurityReportUpdate{TrackingID: report.TrackingID, Status: &disclosed}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.UpdateSecurityReport(context.Background(), SecurityReportUpdate{TrackingID: report.TrackingID, Comment: &comment}); err != nil {
		t.Fatal(err)
	}
	thanks, err := store.ListSecurityThanks(context.Background())
	if err != nil || len(thanks) != 1 || thanks[0].Credit != credit || thanks[0].Severity != severity {
		t.Fatalf("disclosure thanks = %#v, %v", thanks, err)
	}
}

func TestUpdateSecurityReportRejectsMalformedCVEAndReopening(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	if err := store.EnsureSchema(context.Background()); err != nil {
		t.Fatal(err)
	}
	report := SecurityReportSubmission{
		TrackingID: "sec_0123456789abcdef", IDWindow: 100, Severity: "high", Component: "API",
		BodyEncrypted: []byte("-----BEGIN PGP MESSAGE-----\nbody\n-----END PGP MESSAGE-----"), BodyAlgorithm: "pgp",
		ContactEncrypted: make([]byte, 28), Language: "en", CreditPreference: "no", TokenHash: strings.Repeat("b", 64),
	}
	if err := store.CreateSecurityReport(context.Background(), report); err != nil {
		t.Fatal(err)
	}
	badCVE := "CVE-26-123"
	if _, err := store.UpdateSecurityReport(context.Background(), SecurityReportUpdate{TrackingID: report.TrackingID, CVEID: &badCVE}); err == nil {
		t.Fatal("malformed CVE identifier was accepted")
	}
	wontFix := "wont_fix"
	if _, err := store.UpdateSecurityReport(context.Background(), SecurityReportUpdate{TrackingID: report.TrackingID, Status: &wontFix}); err != nil {
		t.Fatal(err)
	}
	received := "received"
	if _, err := store.UpdateSecurityReport(context.Background(), SecurityReportUpdate{TrackingID: report.TrackingID, Status: &received}); err == nil {
		t.Fatal("closed report was reopened")
	}
}
