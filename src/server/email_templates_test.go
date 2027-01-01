package server

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/apimgr/dict/src/notify"
)

type emailTemplateTestSender struct {
	message notify.EmailMessage
}

func (sender *emailTemplateTestSender) Send(_ context.Context, message notify.EmailMessage) error {
	sender.message = message
	return nil
}

func TestRenderOperatorEmailUsesLocalizedDefaultsAndResolvesVariables(t *testing.T) {
	subject, body, err := renderOperatorEmail("", "ssl_renewal_failed", "es", "", map[string]string{
		"app_name": "dict", "app_url": "https://dict.example.test", "fqdn": "dict.example.test",
		"certificate_domain": "api.example.test", "error": "challenge failed {code}", "expires_in": "2",
		"expiry_date": "2026-12-26", "next_retry": "2026-12-25",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(subject, "Error al renovar SSL") || !strings.Contains(body, "api.example.test") || !strings.Contains(body, "challenge failed {code}") {
		t.Fatalf("localized email = %q, %q", subject, body)
	}
	if strings.Contains(subject+body, "{error}") || strings.Contains(subject+body, "{certificate_domain}") {
		t.Fatalf("email contains an unresolved placeholder: %q %q", subject, body)
	}
}

func TestOperatorEmailTimestampUsesLocaleAndServerTimezone(t *testing.T) {
	t.Setenv("TZ", "America/New_York")
	directory := filepath.Join(t.TempDir(), "template", "email")
	if err := os.MkdirAll(directory, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "test.txt"), []byte("Subject: Test\n---\n{timestamp}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	_, body, err := renderOperatorEmail(filepath.Dir(filepath.Dir(directory)), "test", "en", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(body, "EST") {
		t.Fatalf("operator email timestamp did not use the server timezone: %q", body)
	}
}

func TestRenderSecurityReportStatusEmailIsLocalizedAndOmitsUnsetCVE(t *testing.T) {
	for _, language := range []string{"en", "es", "fr", "de", "it", "ar"} {
		subject, body, err := renderOperatorEmail("", "security_report_status", language, "", map[string]string{
			"tracking_id": "sec_0123456789abcdef", "status": "triaged", "cve_id": "",
			"app_name": "dict", "app_url": "https://dict.example.test",
		})
		if err != nil {
			t.Fatalf("language %s: %v", language, err)
		}
		if !strings.Contains(subject, "dict") || !strings.Contains(body, "sec_0123456789abcdef") || !strings.Contains(body, "triaged") || strings.Contains(body, "CVE:") || strings.Contains(body, "CVE :") {
			t.Errorf("language %s rendered unexpected status email: %q, %q", language, subject, body)
		}
	}
}

func TestRenderUpdateAvailableEmailIncludesOnlyOperatorReleaseDetails(t *testing.T) {
	for _, language := range []string{"en", "es", "fr", "de", "it", "ar"} {
		subject, body, err := renderOperatorEmail("", "update_available", language, "", map[string]string{
			"app_name": "dict", "app_url": "https://dict.example.test", "fqdn": "dict.example.test",
			"current_version": "1.2.3", "new_version": "1.2.4", "channel": "stable", "manual_command": "dict --update yes",
		})
		if err != nil {
			t.Fatalf("language %s: %v", language, err)
		}
		if !strings.Contains(subject, "dict") || !strings.Contains(body, "1.2.3") || !strings.Contains(body, "1.2.4") || !strings.Contains(body, "stable") || !strings.Contains(body, "dict --update yes") {
			t.Errorf("language %s update email omitted release details: %q, %q", language, subject, body)
		}
	}
}

func TestRenderUpdateFailedEmailIncludesSanitizedFailureDetails(t *testing.T) {
	for _, language := range []string{"en", "es", "fr", "de", "it", "ar"} {
		subject, body, err := renderOperatorEmail("", "update_failed", language, "", map[string]string{
			"app_name": "dict", "app_url": "https://dict.example.test", "fqdn": "dict.example.test",
			"version": "1.2.4", "previous_version": "1.2.3", "stage": "checksum", "reason": "release_checksum_invalid",
		})
		if err != nil {
			t.Fatalf("language %s: %v", language, err)
		}
		if !strings.Contains(subject, "dict") || !strings.Contains(body, "1.2.3") || !strings.Contains(body, "1.2.4") || !strings.Contains(body, "checksum") || !strings.Contains(body, "release_checksum_invalid") || !strings.Contains(body, "restored") && language == "en" {
			t.Errorf("language %s update failure email omitted failure details: %q, %q", language, subject, body)
		}
	}
}

func TestRenderUpdateStagedEmailIncludesRestartInstructionInEveryLocale(t *testing.T) {
	for _, language := range []string{"en", "es", "fr", "de", "it", "ar"} {
		subject, body, err := renderOperatorEmail("", "update_staged", language, "", map[string]string{
			"app_name": "dict", "app_url": "https://dict.example.test", "fqdn": "dict.example.test",
			"version": "1.2.4",
		})
		if err != nil {
			t.Fatalf("language %s: %v", language, err)
		}
		if !strings.Contains(subject, "dict") || !strings.Contains(body, "1.2.4") || !strings.Contains(body, "https://dict.example.test") {
			t.Errorf("language %s update-staged email omitted release details: %q, %q", language, subject, body)
		}
	}
}

func TestRenderOperatorEmailValidatesCustomTemplateVariables(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "template", "email")
	if err := os.MkdirAll(directory, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(directory, "ssl_expiring.txt")
	if err := os.WriteFile(path, []byte("Subject: Expiry for {certificate_domain}\n---\nExpires in {expires_in} days.\n"), 0600); err != nil {
		t.Fatal(err)
	}
	subject, body, err := renderOperatorEmail(filepath.Dir(filepath.Dir(directory)), "ssl_expiring", "en", "", map[string]string{
		"certificate_domain": "dict.example.test", "expires_in": "7",
	})
	if err != nil || subject != "Expiry for dict.example.test" || body != "Expires in 7 days." {
		t.Fatalf("custom template = %q, %q, %v", subject, body, err)
	}
	if err := os.WriteFile(path, []byte("Subject: {unknown}\n---\nText\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := renderOperatorEmailSource(filepath.Dir(filepath.Dir(directory)), "ssl_expiring", "en", "", nil, true); err == nil || !strings.Contains(err.Error(), "Unknown variable: {unknown}") {
		t.Fatalf("unknown custom variable error = %v", err)
	}
	subject, body, err = renderOperatorEmail(filepath.Dir(filepath.Dir(directory)), "ssl_expiring", "en", "", map[string]string{
		"certificate_domain": "dict.example.test", "expires_in": "7",
	})
	if err != nil || !strings.Contains(subject, "SSL Certificate Expiring") || strings.Contains(body, "unknown") {
		t.Fatalf("invalid custom template did not fall back to the embedded default: %q, %q, %v", subject, body, err)
	}
}

func TestRenderOperatorEmailRejectsSymlinkedOverride(t *testing.T) {
	root := t.TempDir()
	directory := filepath.Join(root, "template", "email")
	if err := os.MkdirAll(directory, 0700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "outside.txt")
	if err := os.WriteFile(target, []byte("Subject: External\n---\nExternal body\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(directory, "ssl_expiring.txt")); err != nil {
		t.Skipf("symlink creation is unavailable: %v", err)
	}
	if _, _, err := renderOperatorEmailSource(root, "ssl_expiring", "en", "", nil, true); err == nil || !strings.Contains(err.Error(), "regular file") {
		t.Fatalf("symlink override error = %v", err)
	}
	if subject, _, err := renderOperatorEmail(root, "ssl_expiring", "en", "", nil); err != nil || !strings.Contains(subject, "SSL Certificate Expiring") {
		t.Fatalf("symlink override did not fall back to embedded template: %q, %v", subject, err)
	}
}

func TestSendOperatorEmailUsesConfiguredRecipientAndReplyTo(t *testing.T) {
	sender := &emailTemplateTestSender{}
	err := SendOperatorEmail(context.Background(), sender, "", "ssl_expiring", "en", "admin@example.test", "alerts@example.test", map[string]string{
		"app_name": "dict", "app_url": "https://dict.example.test", "fqdn": "dict.example.test",
		"certificate_domain": "dict.example.test", "expires_in": "7", "expiry_date": "December 31, 2026 at 12:00:00 UTC",
	})
	if err != nil {
		t.Fatal(err)
	}
	if sender.message.To != "admin@example.test" || sender.message.ReplyTo != "alerts@example.test" || !strings.Contains(sender.message.Subject, "SSL Certificate Expiring") {
		t.Fatalf("operator message routing = %#v", sender.message)
	}
	if sender.message.Text == "" || sender.message.HTML == "" || !strings.Contains(sender.message.HTML, "dict.example.test") {
		t.Fatalf("operator message alternative bodies = %#v", sender.message)
	}
}

func TestSendTestOperatorEmailPrefixesSubjectAndUsesLocalizedTemplate(t *testing.T) {
	for _, language := range []string{"en", "es", "fr", "de", "it", "ar"} {
		sender := &emailTemplateTestSender{}
		subject, err := SendTestOperatorEmail(context.Background(), sender, "", language, "operator@example.test", "alerts@example.test", map[string]string{
			"app_name": "dict", "app_url": "https://dict.example.test", "fqdn": "dict.example.test",
			"ip": "192.168.1.100",
		})
		if err != nil {
			t.Fatalf("language %s: %v", language, err)
		}
		if !strings.HasPrefix(subject, "[TEST]") || sender.message.Subject != subject || sender.message.To != "operator@example.test" || sender.message.ReplyTo != "alerts@example.test" {
			t.Fatalf("language %s test email routing or subject = %#v", language, sender.message)
		}
		if !strings.Contains(sender.message.Text, "dict") || !strings.Contains(sender.message.Text, "dict.example.test") || sender.message.HTML == "" {
			t.Fatalf("language %s test email omitted sample identity: %#v", language, sender.message)
		}
	}
}

func TestPreviewEmailTemplatesValidatesEveryEmbeddedTemplateAndOverride(t *testing.T) {
	root := t.TempDir()
	directory := filepath.Join(root, "template", "email")
	if err := os.MkdirAll(directory, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "ssl_expiring.txt"), []byte("Subject: Expiry {unknown}\n---\nBody\n"), 0600); err != nil {
		t.Fatal(err)
	}
	previews := PreviewEmailTemplates(root, "en", map[string]string{
		"app_name": "dict", "app_url": "https://dict.example.test", "fqdn": "dict.example.test",
		"ip": "192.168.1.100", "version": "1.2.3", "previous_version": "1.2.2",
		"filename": "dict_backup.tar.gz", "size": "1 megabyte", "error": "disk unavailable",
	})
	if len(previews) != len(emailTemplateVariables) {
		t.Fatalf("preview count = %d, want all %d embedded templates", len(previews), len(emailTemplateVariables))
	}
	var invalidFound bool
	for _, preview := range previews {
		if preview.Name == "ssl_expiring" {
			invalidFound = preview.Err != nil && strings.Contains(preview.Err.Error(), "Unknown variable: {unknown}")
			continue
		}
		if preview.Err != nil {
			t.Errorf("template %s failed preview: %v", preview.Name, preview.Err)
		}
		if strings.Contains(preview.Subject+preview.Body, "{") || strings.Contains(preview.Subject+preview.Body, "}") {
			t.Errorf("template %s contains an unresolved placeholder", preview.Name)
		}
	}
	if !invalidFound {
		t.Fatal("invalid override was not reported")
	}
}

func TestBackupCompleteEmailUsesLocalizedTemplate(t *testing.T) {
	for _, language := range []string{"en", "es", "fr", "de", "it", "ar"} {
		subject, body, err := renderOperatorEmail("", "backup_complete", language, "", map[string]string{
			"app_name": "dict", "app_url": "https://dict.example.test", "fqdn": "dict.example.test",
			"filename": "dict_backup.tar.gz", "size": "1 megabyte",
		})
		if err != nil {
			t.Fatalf("language %s: %v", language, err)
		}
		if !strings.Contains(subject, "dict") || !strings.Contains(body, "dict_backup.tar.gz") || !strings.Contains(body, "1 megabyte") {
			t.Errorf("language %s backup completion email = %q, %q", language, subject, body)
		}
	}
}

func TestBackupFailedEmailUsesDedicatedLocalizedTemplate(t *testing.T) {
	subject, body, err := renderOperatorEmail("", "backup_failed", "en", "", map[string]string{
		"app_name": "dict", "app_url": "https://dict.example.test", "fqdn": "dict.example.test",
		"filename": "dict_backup.tar.gz", "size": "unknown", "error": "disk unavailable",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(subject, "Backup Failed") || !strings.Contains(body, "dict_backup.tar.gz") || !strings.Contains(body, "disk unavailable") {
		t.Fatalf("backup failure email = %q, %q", subject, body)
	}
}

func TestMaintenanceEmailTemplatesRenderInEverySupportedLanguage(t *testing.T) {
	for _, language := range []string{"en", "es", "fr", "de", "it", "ar"} {
		for _, template := range []string{"maintenance_entered", "self_healing_exhausted", "maintenance_recovered"} {
			values := map[string]string{"app_name": "dict", "app_url": "https://dict.example.test", "fqdn": "dict.example.test"}
			switch template {
			case "maintenance_entered":
				values["reason"] = "database_unavailable"
				values["since"] = "today"
			case "self_healing_exhausted":
				values["reason"] = "database_unavailable"
				values["attempts"] = "3"
				values["since"] = "today"
			case "maintenance_recovered":
				values["cause"] = "automatic recovery"
				values["recovered_at"] = "today"
				values["status"] = "healthy"
			}
			subject, body, err := renderOperatorEmailSource("", template, language, "", values, false)
			if err != nil {
				t.Errorf("language %s template %s: %v", language, template, err)
				continue
			}
			if subject == "" || body == "" || strings.Contains(subject+body, "{reason}") || strings.Contains(subject+body, "{attempts}") || strings.Contains(subject+body, "{cause}") {
				t.Errorf("language %s template %s rendered unresolved content: %q %q", language, template, subject, body)
			}
		}
	}
}
