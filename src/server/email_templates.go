package server

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"html"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/apimgr/dict/src/common/i18n"
	"github.com/apimgr/dict/src/notify"
)

//go:embed template/email/*.txt
var emailTemplateFiles embed.FS

var emailVariablePattern = regexp.MustCompile(`\{([a-z][a-z0-9_]*)\}`)
var warnedInvalidEmailOverrides sync.Map

type emailTemplateValidationError string

func (err emailTemplateValidationError) Error() string { return string(err) }

// EmailTemplatePreview contains a rendered subject and body for one embedded
// template and any validation error in its configured override.
type EmailTemplatePreview struct {
	Name    string
	Subject string
	Body    string
	Err     error
}

var emailTemplateVariables = map[string]map[string]struct{}{
	"ssl_expiring":           emailVariables("certificate_domain", "expires_in", "expiry_date"),
	"ssl_renewed":            emailVariables("certificate_domain", "expires_in", "expiry_date", "valid_until"),
	"ssl_renewal_failed":     emailVariables("certificate_domain", "error", "expires_in", "expiry_date", "next_retry"),
	"scheduler_error":        emailVariables("task_name", "error", "next_run"),
	"backup_failed":          emailVariables("filename", "size", "error"),
	"backup_complete":        emailVariables("filename", "size"),
	"security_report_status": emailVariables("tracking_id", "status", "cve_id"),
	"security_alert":         emailVariables("alert_type", "ip", "token_hash", "request_count", "reason", "duration"),
	"update_available":       emailVariables("current_version", "new_version", "channel", "manual_command"),
	"update_failed":          emailVariables("version", "previous_version", "stage", "reason"),
	"update_staged":          emailVariables("version"),
	"maintenance_entered":    emailVariables("reason", "since"),
	"self_healing_exhausted": emailVariables("reason", "attempts", "since"),
	"maintenance_recovered":  emailVariables("cause", "recovered_at", "status"),
	"test":                   emailVariables("ip"),
}

// PreviewEmailTemplates validates and renders every embedded template without
// sending email. Invalid overrides are reported instead of silently falling back.
func PreviewEmailTemplates(configDirectory, language string, values map[string]string) []EmailTemplatePreview {
	files, err := emailTemplateFiles.ReadDir("template/email")
	if err != nil {
		return []EmailTemplatePreview{{Err: errors.New("embedded email template inventory is unavailable")}}
	}
	names := make([]string, 0, len(files))
	for _, file := range files {
		if file.IsDir() || filepath.Ext(file.Name()) != ".txt" {
			continue
		}
		name := strings.TrimSuffix(file.Name(), ".txt")
		names = append(names, name)
	}
	sort.Strings(names)
	previews := make([]EmailTemplatePreview, 0, len(names))
	for _, name := range names {
		preview := EmailTemplatePreview{Name: name}
		_, custom := customEmailTemplatePath(configDirectory, name)
		templateValues := make(map[string]string, len(values))
		for key, value := range values {
			if _, allowed := emailTemplateVariables[name][key]; allowed {
				templateValues[key] = value
			}
		}
		preview.Subject, preview.Body, preview.Err = renderOperatorEmailSource(configDirectory, name, language, "", templateValues, custom)
		if preview.Err == nil && (strings.Contains(preview.Subject+preview.Body, "{") || strings.Contains(preview.Subject+preview.Body, "}")) {
			preview.Err = errors.New("email template contains an unresolved placeholder")
		}
		previews = append(previews, preview)
	}
	return previews
}

// SendOperatorEmail renders and sends one configured operator notification.
func SendOperatorEmail(ctx context.Context, sender ContactMailSender, configDirectory, templateName, language, recipient, replyTo string, values map[string]string) error {
	if sender == nil {
		return errors.New("email transport is unavailable")
	}
	if strings.TrimSpace(recipient) == "" {
		return errors.New("operator email recipient is unavailable")
	}
	subject, body, err := renderOperatorEmail(configDirectory, templateName, language, replyTo, values)
	if err != nil {
		return err
	}
	return sender.Send(ctx, notify.EmailMessage{
		To: recipient, ReplyTo: replyTo, Subject: subject, Text: body,
		HTML: "<!doctype html><html><body><pre>" + html.EscapeString(body) + "</pre></body></html>",
	})
}

// SendTestOperatorEmail sends the test template and returns its prefixed subject.
func SendTestOperatorEmail(ctx context.Context, sender ContactMailSender, configDirectory, language, recipient, replyTo string, values map[string]string) (string, error) {
	if sender == nil {
		return "", errors.New("email transport is unavailable")
	}
	if strings.TrimSpace(recipient) == "" {
		return "", errors.New("operator email recipient is unavailable")
	}
	subject, body, err := renderOperatorEmail(configDirectory, "test", language, replyTo, values)
	if err != nil {
		return "", err
	}
	if !strings.HasPrefix(strings.ToUpper(subject), "[TEST]") {
		subject = "[TEST] " + subject
	}
	if err := sender.Send(ctx, notify.EmailMessage{
		To: recipient, ReplyTo: replyTo, Subject: subject, Text: body,
		HTML: "<!doctype html><html><body><pre>" + html.EscapeString(body) + "</pre></body></html>",
	}); err != nil {
		return "", err
	}
	return subject, nil
}

func renderOperatorEmail(configDirectory, templateName, language, replyTo string, values map[string]string) (string, string, error) {
	_, custom := customEmailTemplatePath(configDirectory, templateName)
	subject, body, err := renderOperatorEmailSource(configDirectory, templateName, language, replyTo, values, custom)
	if err != nil && custom {
		if _, loaded := warnedInvalidEmailOverrides.LoadOrStore(templateName, struct{}{}); !loaded {
			log.Printf("WARN: invalid email template override %s; using the embedded default", templateName)
		}
		return renderOperatorEmailSource(configDirectory, templateName, language, replyTo, values, false)
	}
	return subject, body, err
}

func renderOperatorEmailSource(configDirectory, templateName, language, replyTo string, values map[string]string, useCustom bool) (string, string, error) {
	allowed, ok := emailTemplateVariables[templateName]
	if !ok {
		return "", "", errors.New("email template is not registered")
	}
	templateText, err := loadOperatorEmailTemplate(configDirectory, templateName, useCustom)
	if err != nil {
		return "", "", err
	}
	clonedValues := make(map[string]string, len(values)+4)
	for key, value := range values {
		clonedValues[key] = value
	}
	values = clonedValues
	values["notification_reply_to"] = valuesOrNA(replyTo)
	if !useCustom {
		values["subject"] = i18n.Text(language, "email.templates."+templateName+".subject")
		values["body"] = i18n.Text(language, "email.templates."+templateName+".body")
	}
	now := time.Now()
	zone := operatorEmailTimeZone()
	values["timestamp"] = i18n.FormatTimeInZone(now, language, zone)
	values["year"] = fmt.Sprint(now.In(zone).Year())
	for key := range allowed {
		if _, exists := values[key]; !exists {
			values[key] = "n/a"
		}
	}
	for key := range values {
		if _, exists := allowed[key]; !exists {
			return "", "", fmt.Errorf("email variable is not allowed for template %s", templateName)
		}
	}
	if !useCustom {
		var err error
		values["subject"], err = renderEmailText(values["subject"], allowed, values)
		if err != nil {
			return "", "", err
		}
		values["body"], err = renderEmailText(values["body"], allowed, values)
		if err != nil {
			return "", "", err
		}
	}
	subjectLine, body, found := strings.Cut(templateText, "\n---\n")
	if !found || !strings.HasPrefix(subjectLine, "Subject: ") {
		return "", "", emailTemplateValidationError("Invalid template syntax at line 1")
	}
	rawSubject := strings.TrimSpace(strings.TrimPrefix(subjectLine, "Subject: "))
	if rawSubject == "" {
		return "", "", emailTemplateValidationError("Subject cannot be empty")
	}
	rawBody := strings.TrimSpace(body)
	if rawBody == "" {
		return "", "", emailTemplateValidationError("Body cannot be empty")
	}
	subject, err := renderEmailText(rawSubject, allowed, values)
	if err != nil {
		return "", "", err
	}
	body, err = renderEmailText(rawBody, allowed, values)
	if err != nil {
		return "", "", err
	}
	if subject == "" || body == "" {
		return "", "", errors.New("email template subject and body are required")
	}
	return subject, body, nil
}

func operatorEmailTimeZone() *time.Location {
	name := strings.TrimSpace(os.Getenv("TZ"))
	if name == "" {
		name = "America/New_York"
	}
	zone, err := time.LoadLocation(name)
	if err != nil {
		return time.UTC
	}
	return zone
}

func loadOperatorEmailTemplate(configDirectory, name string, useCustom bool) (string, error) {
	if path, exists := customEmailTemplatePath(configDirectory, name); exists && useCustom {
		info, err := os.Lstat(path)
		if err != nil {
			return "", errors.New("email template cannot be inspected")
		}
		if !info.Mode().IsRegular() {
			return "", errors.New("email template must be a regular file")
		}
		contents, err := os.ReadFile(path)
		if err != nil {
			return "", errors.New("email template cannot be read")
		}
		text := strings.ReplaceAll(string(contents), "\r\n", "\n")
		return strings.ReplaceAll(text, "\r", "\n"), nil
	}
	contents, err := emailTemplateFiles.ReadFile("template/email/" + name + ".txt")
	if err != nil {
		return "", errors.New("embedded email template is unavailable")
	}
	return string(contents), nil
}

func customEmailTemplatePath(configDirectory, name string) (string, bool) {
	if configDirectory == "" {
		return "", false
	}
	path := filepath.Join(configDirectory, "template", "email", name+".txt")
	if _, err := os.Lstat(path); err != nil {
		return "", false
	}
	return path, true
}

func renderEmailText(input string, allowed map[string]struct{}, values map[string]string) (string, error) {
	unknown := ""
	output := emailVariablePattern.ReplaceAllStringFunc(input, func(match string) string {
		key := strings.TrimSuffix(strings.TrimPrefix(match, "{"), "}")
		if _, exists := allowed[key]; !exists {
			unknown = key
			return ""
		}
		value, exists := values[key]
		if !exists || strings.TrimSpace(value) == "" {
			return "n/a"
		}
		return value
	})
	if unknown != "" {
		return "", emailTemplateValidationError(fmt.Sprintf("Unknown variable: {%s}", unknown))
	}
	if strings.ContainsAny(emailVariablePattern.ReplaceAllString(input, ""), "{}") {
		return "", errors.New("email template contains invalid variable syntax")
	}
	return strings.TrimSpace(output), nil
}

func emailVariables(names ...string) map[string]struct{} {
	variables := map[string]struct{}{
		"app_name": {}, "app_url": {}, "fqdn": {}, "onion_url": {}, "onion_address": {},
		"i2p_url": {}, "i2p_address": {}, "notification_reply_to": {},
		"timestamp": {}, "year": {}, "subject": {}, "body": {},
	}
	for _, name := range names {
		variables[name] = struct{}{}
	}
	return variables
}

func valuesOrNA(value string) string {
	if strings.TrimSpace(value) == "" {
		return "n/a"
	}
	return value
}
