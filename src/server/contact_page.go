package server

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/apimgr/dict/src/common/i18n"
)

func (s *Server) contactFormViewForRequest(r *http.Request) (*contactFormView, error) {
	securityID, securityMode := s.requestSecurityID(r)
	locale := i18n.Resolve(r)
	messages := locale.Messages
	settings := s.currentPageSettings()
	typeValue := normalizedContactType(r.URL.Query().Get("type"))
	if securityMode {
		typeValue = "security"
	}
	view := &contactFormView{
		Type: typeValue,
		Types: []contactTypeChoice{
			{Value: "abuse", Label: messages["contact.type.abuse"], URL: s.BuildURL(r, "/server/contact?type=abuse&lang="+url.QueryEscape(locale.Meta.Language))},
			{Value: "dmca", Label: messages["contact.type.dmca"], URL: s.BuildURL(r, "/server/contact?type=dmca&lang="+url.QueryEscape(locale.Meta.Language))},
			{Value: "privacy", Label: messages["contact.type.privacy"], URL: s.BuildURL(r, "/server/contact?type=privacy&lang="+url.QueryEscape(locale.Meta.Language))},
		},
		Step:         "submit",
		AbuseEmail:   publicAbuseEmail(settings),
		Notice:       messages["contact.purpose"],
		SecurityMode: securityMode,
		SecurityID:   securityID,
	}
	if typeValue == "" {
		return view, nil
	}
	view.TypeLabel = messages["contact.type."+typeValue]
	if view.TypeLabel == "" {
		view.TypeLabel = typeValue
	}
	_, view.FQDN, _ = s.GetURLVars(r)
	var tokenOK bool
	view.FormToken, tokenOK = s.issueContactFormToken(time.Now())
	if !tokenOK {
		return nil, fmt.Errorf("issue contact form token")
	}
	challenge, err := s.issueSimpleCaptcha(r.Context(), locale.Meta.Language)
	if err != nil {
		return nil, err
	}
	view.Captcha = contactCaptchaView{Provider: "simple", Question: challenge.Question, ID: challenge.ID}
	if provider, siteKey := s.contactCaptchaProvider(r); provider != "simple" {
		responseName := "g-recaptcha-response"
		scriptURL := "https://www.google.com/recaptcha/api.js"
		if provider == "hcaptcha" {
			responseName = "h-captcha-response"
			scriptURL = "https://js.hcaptcha.com/1/api.js"
		}
		view.Captcha = contactCaptchaView{
			Provider: provider, SiteKey: siteKey, ScriptURL: scriptURL, ResponseName: responseName,
			FallbackQuestion: challenge.Question, FallbackID: challenge.ID,
		}
	}
	view.Fields = contactFieldsForType(typeValue, view.FQDN, messages, locale.Meta.Language)
	view.ReviewFields = append([]contactFormField(nil), view.Fields...)
	return view, nil
}

func (s *Server) contactFormViewForType(r *http.Request, formType string) (*contactFormView, error) {
	request := r.Clone(r.Context())
	request.URL = r.URL.Clone()
	query := request.URL.Query()
	query.Set("type", formType)
	if formType == "security" && request.FormValue("security_id") != "" {
		query.Set("security_id", request.FormValue("security_id"))
	}
	request.URL.RawQuery = query.Encode()
	return s.contactFormViewForRequest(request)
}

func normalizedContactType(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	if value != "abuse" && value != "dmca" && value != "privacy" {
		return ""
	}
	return value
}

func publicAbuseEmail(settings PageSettings) string {
	if email := strings.TrimSpace(settings.ContactAbuseEmail); email != "" {
		return email
	}
	return strings.TrimSpace(settings.ContactEmail)
}

func contactFieldsForType(formType, fqdn string, messages map[string]string, language string) []contactFormField {
	makeField := func(name, labelKey, fieldType string, required bool, maxLength int) contactFormField {
		label := messages[labelKey]
		if label == "" {
			label = name
		}
		return contactFormField{Name: name, Label: label, Type: fieldType, Required: required, MaxLength: maxLength}
	}
	name := makeField("name", "contact.form.name", "text", true, 100)
	email := makeField("email", "contact.form.email", "email", true, 254)
	subject := makeField("subject", "contact.form.subject", "text", true, 200)
	message := makeField("message", "contact.form.message", "textarea", true, 5000)
	reportedURL := makeField("reported_url", "contact.form.reported_url", "url", true, 2048)
	reportedURL.Help = i18n.Format(language, "contact.form.reported_url_help", map[string]any{"fqdn": fqdn})
	switch formType {
	case "abuse":
		reason := makeField("reason", "contact.form.reason", "select", true, 0)
		reason.Options = []contactFormOption{
			{Value: "illegal_content", Label: messages["contact.reason.illegal_content"]},
			{Value: "terms_violation", Label: messages["contact.reason.terms_violation"]},
			{Value: "harassment", Label: messages["contact.reason.harassment"]},
			{Value: "malware_phishing", Label: messages["contact.reason.malware_phishing"]},
			{Value: "other", Label: messages["contact.reason.other"]},
		}
		return []contactFormField{name, email, reportedURL, reason, subject, message}
	case "dmca":
		copyrightedWork := makeField("copyrighted_work", "contact.form.copyrighted_work", "textarea", true, 2000)
		goodFaith := makeField("good_faith", "contact.form.good_faith", "checkbox", true, 0)
		accuracy := makeField("accuracy", "contact.form.accuracy", "checkbox", true, 0)
		signature := makeField("signature", "contact.form.signature", "text", true, 100)
		return []contactFormField{name, email, reportedURL, copyrightedWork, goodFaith, accuracy, signature, subject, message}
	case "privacy":
		requestKind := makeField("request_kind", "contact.form.request_kind", "select", true, 0)
		requestKind.Options = []contactFormOption{
			{Value: "access", Label: messages["contact.request.access"]},
			{Value: "export", Label: messages["contact.request.export"]},
			{Value: "deletion", Label: messages["contact.request.deletion"]},
			{Value: "correction", Label: messages["contact.request.correction"]},
			{Value: "opt_out", Label: messages["contact.request.opt_out"]},
			{Value: "other", Label: messages["contact.request.other"]},
		}
		return []contactFormField{name, email, requestKind, subject, message}
	case "security":
		field := func(name, label, fieldType string, required bool, maxLength int) contactFormField {
			return contactFormField{Name: name, Label: contactFieldLabel(messages, "security.report.field."+name, label), Type: fieldType, Required: required, MaxLength: maxLength}
		}
		gpg := field("researcher_gpg", "Researcher GPG key", "textarea", false, 16384)
		gpg.MaxLengthWhen = []contactMaxLengthWhen{{Prefix: "https://", MaxLength: 2048}}
		component := field("component", "Affected component", "select", true, 0)
		component.Options = securityComponentOptions(messages)
		componentOther := field("component_other", "Other affected component", "text", false, 255)
		componentOther.RequiredWhen = &contactRequiredWhen{Field: "component", Equals: "other"}
		severity := field("severity", "Severity", "select", true, 0)
		severity.Options = []contactFormOption{
			{Value: "critical", Label: contactFieldLabel(messages, "security.report.severity.critical", "Critical")},
			{Value: "high", Label: contactFieldLabel(messages, "security.report.severity.high", "High")},
			{Value: "medium", Label: contactFieldLabel(messages, "security.report.severity.medium", "Medium")},
			{Value: "low", Label: contactFieldLabel(messages, "security.report.severity.low", "Low")},
			{Value: "informational", Label: contactFieldLabel(messages, "security.report.severity.informational", "Informational")},
		}
		credit := field("credit_preference", "Credit preference", "select", true, 0)
		credit.Options = []contactFormOption{
			{Value: "name", Label: contactFieldLabel(messages, "security.report.credit.name", "Yes, use my real name")},
			{Value: "handle", Label: contactFieldLabel(messages, "security.report.credit.handle", "Yes, use a handle")},
			{Value: "no", Label: contactFieldLabel(messages, "security.report.credit.no", "No")},
			{Value: "anon", Label: contactFieldLabel(messages, "security.report.credit.anon", "Anonymous")},
		}
		creditHandle := field("credit_handle", "Credit handle", "text", false, 100)
		creditHandle.RequiredWhen = &contactRequiredWhen{Field: "credit_preference", Equals: "handle"}
		endpoint := field("affected_endpoint", "Affected endpoint or URL", "text", false, 2048)
		summary := field("summary", "Vulnerability summary", "text", true, 200)
		steps := field("steps", "Steps to reproduce", "textarea", true, 10000)
		impact := field("impact", "Impact", "textarea", true, 5000)
		suggestedFix := field("suggested_fix", "Suggested fix", "textarea", false, 5000)
		cve := field("cve_requested", "CVE requested", "checkbox", false, 0)
		disclosureDays := field("disclosure_days", "Disclosure timeline preference (days)", "number", false, 0)
		agreement := field("coordinated_disclosure", "I agree to coordinated disclosure", "checkbox", true, 0)
		return []contactFormField{name, email, gpg, component, componentOther, endpoint, severity, summary, steps, impact, suggestedFix, cve, disclosureDays, credit, creditHandle, agreement}
	default:
		return []contactFormField{}
	}
}

func contactFieldLabel(messages map[string]string, key, fallback string) string {
	if label := strings.TrimSpace(messages[key]); label != "" {
		return label
	}
	return fallback
}

func securityComponentOptions(messages map[string]string) []contactFormOption {
	return []contactFormOption{
		{Value: "dict", Label: contactFieldLabel(messages, "security.report.component.dict", "DICT service")},
		{Value: "web", Label: contactFieldLabel(messages, "security.report.component.web", "Web frontend")},
		{Value: "api", Label: contactFieldLabel(messages, "security.report.component.api", "API")},
		{Value: "cli", Label: contactFieldLabel(messages, "security.report.component.cli", "CLI")},
		{Value: "data", Label: contactFieldLabel(messages, "security.report.component.data", "Dictionary data")},
		{Value: "other", Label: contactFieldLabel(messages, "security.report.component.other", "Other")},
	}
}
