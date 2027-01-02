package server

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"log"
	"net/http"
	"net/mail"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/apimgr/dict/src/common/i18n"
	"github.com/apimgr/dict/src/notify"
	"github.com/go-chi/chi/v5"
)

const contactRequestLimit = 256 << 10
const contactReviewMinimum = 2 * time.Second
const contactReviewMaximum = 15 * time.Minute

var contactMarkupPattern = regexp.MustCompile(`(?i)<\s*/?\s*[a-z!][^>]*|&(?:lt|gt|#0*60|#0*62|#x0*3c|#x0*3e);|\[\s*/?\s*(?:url|img|b)(?:[=\]\s])|\[\s*/`)
var contactLinkPattern = regexp.MustCompile(`(?i)\b(?:https?://|www\.)[^\s<>"']+|\b(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}(?:/[^\s<>"']*)?`)

type contactSubmitRequest struct {
	Type                  string `json:"type"`
	Step                  string `json:"step,omitempty"`
	FormToken             string `json:"form_token"`
	ReviewToken           string `json:"review_token,omitempty"`
	CaptchaID             string `json:"captcha_id,omitempty"`
	CaptchaAnswer         string `json:"captcha_answer,omitempty"`
	Website               string `json:"website,omitempty"`
	Confirmed             bool   `json:"confirmed,omitempty"`
	Name                  string `json:"name,omitempty"`
	Email                 string `json:"email,omitempty"`
	ReportedURL           string `json:"reported_url,omitempty"`
	Reason                string `json:"reason,omitempty"`
	Copyrighted           string `json:"copyrighted_work,omitempty"`
	GoodFaith             string `json:"good_faith,omitempty"`
	Accuracy              string `json:"accuracy,omitempty"`
	Signature             string `json:"signature,omitempty"`
	RequestKind           string `json:"request_kind,omitempty"`
	Subject               string `json:"subject,omitempty"`
	Message               string `json:"message,omitempty"`
	SecurityID            string `json:"security_id,omitempty"`
	ResearcherGPG         string `json:"researcher_gpg,omitempty"`
	Component             string `json:"component,omitempty"`
	ComponentOther        string `json:"component_other,omitempty"`
	AffectedEndpoint      string `json:"affected_endpoint,omitempty"`
	Severity              string `json:"severity,omitempty"`
	Summary               string `json:"summary,omitempty"`
	Steps                 string `json:"steps,omitempty"`
	Impact                string `json:"impact,omitempty"`
	SuggestedFix          string `json:"suggested_fix,omitempty"`
	CVERequested          bool   `json:"cve_requested,omitempty"`
	DisclosureDays        string `json:"disclosure_days,omitempty"`
	CreditPreference      string `json:"credit_preference,omitempty"`
	CreditHandle          string `json:"credit_handle,omitempty"`
	CoordinatedDisclosure bool   `json:"coordinated_disclosure,omitempty"`
}

type contactSubmitResponse struct {
	OK   bool                `json:"ok"`
	Data contactSubmitResult `json:"data,omitempty"`
}

type contactSubmitResult struct {
	Review             contactReviewSummary `json:"review"`
	ReviewToken        string               `json:"review_token,omitempty"`
	ConfirmAfterSecond int                  `json:"confirm_after_seconds,omitempty"`
	Success            bool                 `json:"success,omitempty"`
}

type securitySubmitResponse struct {
	OK   bool `json:"ok"`
	Data struct {
		TrackingID string `json:"tracking_id"`
	} `json:"data"`
}

type contactReviewSummary struct {
	Type    string `json:"type"`
	Email   string `json:"email"`
	Subject string `json:"subject"`
}

func (s *Server) contactSubmissionType(r *http.Request, value string, values map[string]string) string {
	if strings.EqualFold(strings.TrimSpace(value), "security") {
		securityID := strings.TrimSpace(values["security_id"])
		if s.validSecurityID(securityID, time.Now()) {
			return "security"
		}
		s.recordInvalidSecurityID(r, []string{securityID})
		return ""
	}
	return normalizedContactType(value)
}

func (s *Server) contactSubmitPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	if s.currentPageSettings().ContactDisabled {
		localizedHTTPError(w, r, "error.unknown_page", http.StatusNotFound)
		return
	}
	if !s.contactSameOrigin(r) {
		s.contactRecordStrike(r, "origin", time.Now())
		localizedHTTPError(w, r, "contact.error.origin", http.StatusForbidden)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, contactRequestLimit)
	if err := r.ParseForm(); err != nil {
		s.contactLogBlocked(r, "shape", "")
		localizedHTTPError(w, r, "error.invalid_request", http.StatusBadRequest)
		return
	}
	values := make(map[string]string)
	for key, entries := range r.Form {
		if len(entries) > 0 {
			values[key] = entries[len(entries)-1]
		}
	}
	formType := s.contactSubmissionType(r, values["type"], values)
	if formType == "" {
		s.contactLogBlocked(r, "shape", "")
		localizedHTTPError(w, r, "error.invalid_request", http.StatusBadRequest)
		return
	}
	s.processContactSubmission(w, r, formType, values, false)
}

func (s *Server) contactSubmitAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if s.currentPageSettings().ContactDisabled {
		apiError(w, r, http.StatusNotFound, "error.unknown_page")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, contactRequestLimit)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	var payload map[string]json.RawMessage
	if err := decoder.Decode(&payload); err != nil {
		s.contactLogBlocked(r, "shape", "")
		s.contactAPIRequestError(w, r, err)
		return
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		s.contactLogBlocked(r, "shape", "")
		if err == nil {
			apiError(w, r, http.StatusBadRequest, "error.invalid_request")
		} else {
			s.contactAPIRequestError(w, r, err)
		}
		return
	}
	values := make(map[string]string, len(payload))
	for key, raw := range payload {
		var value string
		if key == "confirmed" || key == "cve_requested" || key == "coordinated_disclosure" {
			if !bytes.Equal(raw, []byte("true")) && !bytes.Equal(raw, []byte("false")) {
				s.contactLogBlocked(r, "shape", "")
				apiError(w, r, http.StatusBadRequest, "error.invalid_request")
				return
			}
			if key == "confirmed" {
				values[key] = string(raw)
			} else if bytes.Equal(raw, []byte("true")) {
				values[key] = "on"
			}
			continue
		}
		if err := json.Unmarshal(raw, &value); err != nil {
			s.contactLogBlocked(r, "shape", "")
			apiError(w, r, http.StatusBadRequest, "error.invalid_request")
			return
		}
		values[key] = value
	}
	formType := s.contactSubmissionType(r, values["type"], values)
	if formType == "" {
		s.contactLogBlocked(r, "shape", "")
		s.contactAPIValidationError(w, r, "abuse", "type", "error.invalid_request")
		return
	}
	s.processContactSubmission(w, r, formType, values, true)
}

func (s *Server) processContactSubmission(w http.ResponseWriter, r *http.Request, formType string, values map[string]string, api bool) {
	step := strings.TrimSpace(values["step"])
	if step == "" {
		step = "submit"
	}
	field := contactFieldValidationFailure(formType, values, step)
	if field == "" {
		field = contactTextUnsafeField(values)
	}
	if field != "" {
		s.contactLogBlocked(r, "shape", "")
		if api {
			s.contactAPIValidationError(w, r, formType, field, "error.invalid_request")
		} else {
			s.contactSubmissionError(w, r, formType, values, false, http.StatusUnprocessableEntity, "error.invalid_request")
		}
		return
	}
	if step == "edit" {
		if api {
			editRequest := r.Clone(r.Context())
			editURL := *r.URL
			query := editURL.Query()
			query.Set("type", formType)
			editURL.RawQuery = query.Encode()
			editRequest.URL = &editURL
			s.contactAPI(w, editRequest)
			return
		}
		s.contactSubmissionError(w, r, formType, values, api, http.StatusOK, "")
		return
	}
	if step == "submit" {
		if values["website"] != "" {
			s.contactRecordStrike(r, "honeypot", time.Now())
			reviewToken, err := s.issueContactReviewToken(values, true, time.Now())
			if err != nil {
				s.contactSubmissionError(w, r, formType, values, api, http.StatusServiceUnavailable, "error.unavailable")
				return
			}
			if api {
				writeJSON(w, http.StatusOK, contactSubmitResponse{OK: true, Data: contactSubmitResult{Review: contactSummary(formType, values), ReviewToken: reviewToken, ConfirmAfterSecond: int(contactReviewMinimum / time.Second)}})
				return
			}
			s.renderContactReview(w, r, formType, values, reviewToken, true)
			return
		}
		if !s.consumeContactFormToken(values["form_token"], time.Now()) {
			if s.contactFormTokenReplay(values["form_token"], time.Now()) {
				s.contactRecordStrike(r, "replay", time.Now())
			} else {
				s.contactLogBlocked(r, "fill_time", "")
			}
			if api {
				s.contactAPIValidationError(w, r, formType, "form_token", "contact.error.fill_time")
			} else {
				s.contactSubmissionError(w, r, formType, values, api, http.StatusBadRequest, "contact.error.fill_time")
			}
			return
		}
		ok, err := s.verifyContactCaptcha(r, values)
		if err != nil {
			s.contactLogBlocked(r, "captcha", "")
			s.contactSubmissionError(w, r, formType, values, api, http.StatusServiceUnavailable, "error.unavailable")
			return
		}
		if !ok {
			s.contactRecordStrike(r, "captcha", time.Now())
			if api {
				s.contactAPIValidationError(w, r, formType, "captcha", "error.invalid_request")
			} else {
				s.contactSubmissionError(w, r, formType, values, api, http.StatusBadRequest, "error.invalid_request")
			}
			return
		}
		if reason, retry := s.contactRateLimit(r, values["email"], false, time.Now()); reason != "" {
			s.contactRateLimited(w, r, reason, retry, api)
			return
		}
		if reason := s.contactContentFailure(r, formType, values); reason != "" {
			s.contactRecordStrike(r, reason, time.Now())
			if api {
				s.contactAPIValidationError(w, r, formType, "message", "contact.error.generic")
				return
			}
			s.contactSubmissionError(w, r, formType, values, api, http.StatusBadRequest, "contact.error.generic")
			return
		}
		reviewToken, err := s.issueContactReviewToken(values, values["website"] != "", time.Now())
		if err != nil {
			s.contactSubmissionError(w, r, formType, values, api, http.StatusServiceUnavailable, "error.unavailable")
			return
		}
		if api {
			writeJSON(w, http.StatusOK, contactSubmitResponse{OK: true, Data: contactSubmitResult{Review: contactSummary(formType, values), ReviewToken: reviewToken, ConfirmAfterSecond: int(contactReviewMinimum / time.Second)}})
			return
		}
		s.renderContactReview(w, r, formType, values, reviewToken, values["website"] != "")
		return
	}
	if step != "confirm" {
		s.contactLogBlocked(r, "shape", "")
		if api {
			s.contactAPIValidationError(w, r, formType, "step", "error.invalid_request")
		} else {
			s.contactSubmissionError(w, r, formType, values, false, http.StatusUnprocessableEntity, "error.invalid_request")
		}
		return
	}
	if values["confirmed"] != "true" {
		if _, valid := s.validateContactReviewToken(values["review_token"], values, time.Now()); !valid {
			s.contactLogBlocked(r, "review", "")
			if api {
				s.contactAPIReviewValidationError(w, r, formType, values, "review_token")
			} else {
				s.contactSubmissionError(w, r, formType, values, false, http.StatusUnprocessableEntity, "contact.error.confirm")
			}
			return
		}
		freshToken, err := s.issueContactReviewToken(values, values["website"] != "", time.Now())
		if err != nil {
			s.contactSubmissionError(w, r, formType, values, api, http.StatusServiceUnavailable, "error.unavailable")
			return
		}
		if api {
			s.contactAPIReviewValidationErrorWithToken(w, r, formType, values, "confirmed", freshToken)
			return
		}
		s.renderContactReview(w, r, formType, values, freshToken, values["website"] != "")
		return
	}
	flagged, ok := s.consumeContactReviewToken(values["review_token"], values, time.Now())
	if !ok {
		s.contactLogBlocked(r, "review", "")
		if api {
			s.contactAPIReviewValidationError(w, r, formType, values, "review_token")
		} else {
			s.contactSubmissionError(w, r, formType, values, false, http.StatusUnprocessableEntity, "contact.error.confirm")
		}
		return
	}
	if flagged || values["website"] != "" {
		s.contactSuccess(w, r, formType, values, api)
		return
	}
	if reason, retry := s.contactRateLimit(r, values["email"], true, time.Now()); reason != "" {
		s.contactRateLimited(w, r, reason, retry, api)
		return
	}
	if formType == "security" {
		trackingID, acknowledged, err := s.storeSecurityReport(r, values, time.Now())
		if err != nil {
			log.Printf("ERROR: store security report: %v", err)
			if api {
				apiError(w, r, http.StatusServiceUnavailable, "error.unavailable")
			} else {
				localizedHTTPError(w, r, "error.unavailable", http.StatusServiceUnavailable)
			}
			return
		}
		s.contactSecuritySuccess(w, r, trackingID, acknowledged, api)
		return
	}
	s.contactDeliveryMu.Lock()
	defer s.contactDeliveryMu.Unlock()
	if s.contactIsDuplicate(values, time.Now()) {
		s.contactLogBlocked(r, "duplicate", "")
		s.contactSuccess(w, r, formType, values, api)
		return
	}
	sender := s.contactMailSenderSnapshot()
	recipient := s.contactRecipient(r, formType)
	if sender == nil || recipient == "" {
		s.contactForgetDuplicate(values)
		if api {
			apiError(w, r, http.StatusServiceUnavailable, "error.unavailable")
		} else {
			localizedHTTPError(w, r, "error.unavailable", http.StatusServiceUnavailable)
		}
		return
	}
	message := contactEmailMessage(s.AppName, formType, values, recipient)
	if err := sender.Send(r.Context(), message); err != nil {
		s.contactForgetDuplicate(values)
		log.Printf("WARN: contact email delivery failed")
		if api {
			apiError(w, r, http.StatusServiceUnavailable, "error.unavailable")
		} else {
			localizedHTTPError(w, r, "error.unavailable", http.StatusServiceUnavailable)
		}
		return
	}
	s.contactSuccess(w, r, formType, values, api)
}

func (s *Server) contactRecipient(r *http.Request, formType string) string {
	settings := s.currentPageSettings()
	_, fqdn, _ := s.GetURLVars(r)
	if formType == "privacy" {
		for _, recipient := range []string{settings.ContactDPOEmail, settings.ContactEmail, settings.ContactAdminEmail} {
			if recipient = resolveContactRecipient(recipient, fqdn); recipient != "" {
				return recipient
			}
		}
		return ""
	}
	for _, recipient := range []string{settings.ContactAbuseEmail, settings.ContactEmail, settings.ContactAdminEmail} {
		if recipient = resolveContactRecipient(recipient, fqdn); recipient != "" {
			return recipient
		}
	}
	return ""
}

func resolveContactRecipient(recipient, fqdn string) string {
	recipient = strings.TrimSpace(recipient)
	if strings.Contains(recipient, "{fqdn}") {
		if fqdn == "" {
			return ""
		}
		recipient = strings.ReplaceAll(recipient, "{fqdn}", fqdn)
	}
	return recipient
}

func contactEmailMessage(appName, formType string, values map[string]string, recipient string) notify.EmailMessage {
	if strings.TrimSpace(appName) == "" {
		appName = "dict"
	}
	labels := []struct{ label, field string }{
		{"Name", "name"}, {"Email", "email"}, {"Type", "type"}, {"Subject", "subject"},
		{"Reported URL", "reported_url"}, {"Reason", "reason"}, {"Copyrighted work", "copyrighted_work"},
		{"Good faith", "good_faith"}, {"Accuracy", "accuracy"}, {"Signature", "signature"},
		{"Request kind", "request_kind"}, {"Message", "message"},
	}
	var plain strings.Builder
	for _, item := range labels {
		value := strings.TrimSpace(values[item.field])
		if value == "" {
			continue
		}
		fmt.Fprintf(&plain, "%s: %s\n", item.label, value)
	}
	return notify.EmailMessage{
		To: recipient, ReplyTo: values["email"], Subject: "[" + appName + " contact] " + strings.TrimSpace(values["subject"]),
		Text: strings.TrimSpace(plain.String()), TextOnly: true,
	}
}

func (s *Server) contactRateLimited(w http.ResponseWriter, r *http.Request, reason string, retry time.Duration, api bool) {
	seconds := int(retry.Round(time.Second) / time.Second)
	if seconds < 1 {
		seconds = 1
	}
	w.Header().Set("Retry-After", strconv.Itoa(seconds))
	s.contactLogBlocked(r, reason, "")
	limit := contactGlobalLimit
	switch reason {
	case "rate_ip":
		limit = contactIPLimit
	case "rate_email":
		limit = contactEmailLimit
	case "banned":
		limit = contactStrikeLimit
	}
	s.recordRateLimitAudit(r, limit)
	if api {
		apiError(w, r, http.StatusTooManyRequests, "error.rate_limited")
		return
	}
	localizedHTTPError(w, r, "error.rate_limited", http.StatusTooManyRequests)
}

func (s *Server) contactAPIReviewValidationError(w http.ResponseWriter, r *http.Request, formType string, values map[string]string, field string) {
	token, err := s.issueContactReviewToken(values, values["website"] != "", time.Now())
	if err != nil {
		apiError(w, r, http.StatusServiceUnavailable, "error.unavailable")
		return
	}
	s.contactAPIReviewValidationErrorWithToken(w, r, formType, values, field, token)
}

func (s *Server) contactAPIReviewValidationErrorWithToken(w http.ResponseWriter, r *http.Request, formType string, values map[string]string, field, token string) {
	writeJSON(w, http.StatusUnprocessableEntity, map[string]any{
		"ok": false, "error": "VALIDATION_FAILED", "message": i18nText(r, "contact.error.confirm"),
		"details": map[string]any{
			"field": field, "review": contactSummary(formType, values), "review_token": token,
			"confirm_after_seconds": int(contactReviewMinimum / time.Second),
		},
	})
}

func (s *Server) contactAPIRequestError(w http.ResponseWriter, r *http.Request, requestErr error) {
	var tooLarge *http.MaxBytesError
	if errors.As(requestErr, &tooLarge) {
		apiError(w, r, http.StatusRequestEntityTooLarge, "error.content_too_large")
		return
	}
	apiError(w, r, http.StatusBadRequest, "error.invalid_request")
}

func (s *Server) contactSubmissionError(w http.ResponseWriter, r *http.Request, formType string, values map[string]string, api bool, status int, messageKey string) {
	if api {
		apiError(w, r, status, "error.invalid_request")
		return
	}
	view, err := s.contactFormViewForType(r, formType)
	if err != nil {
		localizedHTTPError(w, r, "error.unavailable", http.StatusServiceUnavailable)
		return
	}
	view.Type = formType
	view.TypeLabel = i18nText(r, "contact.type."+formType)
	if messageKey != "" {
		view.Error = i18nText(r, messageKey)
	}
	for i := range view.Fields {
		view.Fields[i].Value = values[view.Fields[i].Name]
		view.Fields[i].Checked = values[view.Fields[i].Name] == "on"
	}
	buffered := newBufferedResponse()
	s.render(buffered, r, pageData{Page: "contact", Title: "contact.title", Pages: s.currentPageSettings(), ContactForm: view})
	if status != http.StatusOK {
		buffered.status = status
	}
	copyBufferedResponse(w, buffered)
}

func (s *Server) renderContactReview(w http.ResponseWriter, r *http.Request, formType string, values map[string]string, token string, flagged bool) {
	view, err := s.contactFormViewForType(r, formType)
	if err != nil {
		localizedHTTPError(w, r, "error.unavailable", http.StatusServiceUnavailable)
		return
	}
	view.Type = formType
	view.TypeLabel = i18nText(r, "contact.type."+formType)
	view.Step = "review"
	view.ReviewToken = token
	for i := range view.Fields {
		view.Fields[i].Value = values[view.Fields[i].Name]
		view.Fields[i].Checked = values[view.Fields[i].Name] == "on"
	}
	view.ReviewFields = append([]contactFormField(nil), view.Fields...)
	if flagged {
		view.ReviewToken = token
	}
	s.render(w, r, pageData{Page: "contact", Title: "contact.title", Pages: s.currentPageSettings(), ContactForm: view})
}

func (s *Server) contactSuccess(w http.ResponseWriter, r *http.Request, formType string, values map[string]string, api bool) {
	if api {
		writeJSON(w, http.StatusOK, contactSubmitResponse{OK: true, Data: contactSubmitResult{Review: contactSummary(formType, values), Success: true}})
		return
	}
	success := strings.TrimSpace(s.currentPageSettings().ContactSuccessMessage)
	if success == "" {
		success = i18nText(r, "contact.success")
	}
	view := &contactFormView{Step: "success", Success: success}
	s.render(w, r, pageData{Page: "contact", Title: "contact.title", Pages: s.currentPageSettings(), ContactForm: view})
}

func (s *Server) contactSecuritySuccess(w http.ResponseWriter, r *http.Request, trackingID string, acknowledged, api bool) {
	if api {
		response := securitySubmitResponse{OK: true}
		response.Data.TrackingID = trackingID
		writeJSON(w, http.StatusOK, response)
		return
	}
	success := strings.ReplaceAll(i18nText(r, "security.report.received"), "{tracking_id}", trackingID)
	if acknowledged {
		success += " " + i18nText(r, "security.report.acknowledged")
	}
	view := &contactFormView{Step: "success", SecurityMode: true, Success: success}
	s.render(w, r, pageData{Page: "contact", Title: "contact.title", Pages: s.currentPageSettings(), ContactForm: view})
}

func contactSummary(formType string, values map[string]string) contactReviewSummary {
	subject := values["subject"]
	if formType == "security" {
		subject = values["summary"]
	}
	return contactReviewSummary{Type: formType, Email: values["email"], Subject: subject}
}

func contactFieldsValid(formType string, values map[string]string, step string) bool {
	return contactFieldValidationFailure(formType, values, step) == ""
}

func contactFieldValidationFailure(formType string, values map[string]string, step string) string {
	allowed := map[string]int{
		"type": 10, "step": 10, "form_token": 128, "review_token": 300,
		"captcha_id": 32, "captcha_answer": 32, "captcha_response": 8192,
		"g-recaptcha-response": 8192, "h-captcha-response": 8192, "security_id": 16,
		"website": 200, "confirmed": 5, "csrf_token": 128,
	}
	fields := contactFieldsForType(formType, "", map[string]string{}, "en")
	for _, field := range fields {
		allowed[field.Name] = field.MaxLength
		if field.Type == "select" && values[field.Name] != "" {
			selected := values[field.Name]
			validOption := false
			for _, option := range field.Options {
				if selected == option.Value {
					validOption = true
					break
				}
			}
			if !validOption {
				return field.Name
			}
		}
	}
	for name, value := range values {
		maximum, ok := allowed[name]
		if !ok {
			return "request"
		}
		if maximum > 0 && utf8.RuneCountInString(value) > maximum || !utf8.ValidString(value) {
			return name
		}
		for _, rule := range fields {
			if rule.Name != name {
				continue
			}
			for _, conditional := range rule.MaxLengthWhen {
				if strings.HasPrefix(value, conditional.Prefix) && conditional.MaxLength > 0 && utf8.RuneCountInString(value) > conditional.MaxLength {
					return name
				}
			}
		}
		if step != "submit" && (name == "captcha_id" || name == "captcha_answer" || name == "captcha_response" || name == "g-recaptcha-response" || name == "h-captcha-response") {
			return "captcha"
		}
	}
	requiredFields := []string{"type", "form_token", "name", "email", "subject", "message"}
	if formType == "security" {
		requiredFields = []string{"type", "form_token", "security_id", "name", "email", "component", "severity", "summary", "steps", "impact", "credit_preference", "coordinated_disclosure"}
	}
	if step == "submit" {
		hasSimpleProof := values["captcha_id"] != "" && values["captcha_answer"] != ""
		hasProviderProof := values["captcha_response"] != "" || values["g-recaptcha-response"] != "" || values["h-captcha-response"] != ""
		if values["captcha_id"] != "" && values["captcha_answer"] == "" || values["captcha_id"] == "" && values["captcha_answer"] != "" || !hasSimpleProof && !hasProviderProof {
			return "captcha"
		}
	}
	for _, required := range requiredFields {
		if values[required] == "" {
			return required
		}
	}
	if formType == "abuse" || formType == "dmca" {
		if values["reported_url"] == "" {
			return "reported_url"
		}
	}
	if formType == "abuse" && values["reason"] == "" {
		return "reason"
	}
	if formType == "dmca" {
		for _, required := range []string{"copyrighted_work", "good_faith", "accuracy", "signature"} {
			if values[required] == "" || (required == "good_faith" || required == "accuracy") && values[required] != "on" {
				return required
			}
		}
	}
	if formType == "privacy" && values["request_kind"] == "" {
		return "request_kind"
	}
	if formType == "security" {
		if values["coordinated_disclosure"] != "on" {
			return "coordinated_disclosure"
		}
		if values["component"] == "other" && values["component_other"] == "" {
			return "component_other"
		}
		if values["credit_preference"] == "handle" && values["credit_handle"] == "" {
			return "credit_handle"
		}
	}
	parsed, err := mail.ParseAddress(values["email"])
	if err != nil || parsed.Address != values["email"] || strings.ContainsAny(values["email"], ",;<>\r\n") {
		return "email"
	}
	if formType == "abuse" || formType == "dmca" {
		parsedURL, err := url.ParseRequestURI(values["reported_url"])
		if err != nil || (parsedURL.Scheme != "http" && parsedURL.Scheme != "https") || parsedURL.Host == "" {
			return "reported_url"
		}
	}
	return ""
}

func contactTextSafe(values map[string]string) bool {
	return contactTextUnsafeField(values) == ""
}

func contactTextUnsafeField(values map[string]string) string {
	for _, key := range []string{"name", "email", "subject"} {
		for _, character := range values[key] {
			if unicode.IsControl(character) {
				return key
			}
		}
	}
	for key, value := range values {
		for _, r := range value {
			if r >= '\u200b' && r <= '\u200f' || r == '\u2060' || r == '\ufeff' || r >= '\u202a' && r <= '\u202e' || r >= '\u2066' && r <= '\u2069' {
				return key
			}
		}
	}
	return ""
}

func (s *Server) contactContentFailure(r *http.Request, formType string, values map[string]string) string {
	if formType == "security" {
		return ""
	}
	if formType != "abuse" && formType != "dmca" && formType != "privacy" {
		return "content"
	}
	linkCount := 0
	for name, value := range values {
		if name == "form_token" || name == "captcha_id" || name == "captcha_answer" || name == "csrf_token" || name == "step" {
			continue
		}
		decoded := html.UnescapeString(value)
		if contactMarkupPattern.MatchString(decoded) {
			return "markup"
		}
		for _, location := range contactLinkPattern.FindAllStringIndex(decoded, -1) {
			if location[0] > 0 && decoded[location[0]-1] == '@' {
				continue
			}
			linkCount++
			if name == "name" || name == "subject" || linkCount > 10 {
				return "content"
			}
			host := contactLinkHost(decoded[location[0]:location[1]])
			if host == "" || !s.contactHostAllowed(r, host) {
				return "content"
			}
		}
	}
	if formType == "abuse" || formType == "dmca" {
		reported, err := url.Parse(values["reported_url"])
		if err != nil || !s.contactReportedRouteExists(r, reported) {
			return "content"
		}
	}
	return ""
}

func contactLinkHost(value string) string {
	value = strings.TrimRight(value, ".,;:!?)]}")
	if !strings.Contains(value, "://") {
		value = "https://" + value
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.User != nil {
		return ""
	}
	return strings.ToLower(strings.TrimSuffix(parsed.Hostname(), "."))
}

func (s *Server) contactHostAllowed(r *http.Request, host string) bool {
	return s.isOwnURLHost(host) || host == strings.ToLower(strings.TrimSuffix(s.resolveRequestURL(r).fqdn, "."))
}

func (s *Server) contactReportedRouteExists(r *http.Request, reported *url.URL) bool {
	if reported == nil || reported.Path == "" || reported.Path == "/" || strings.HasPrefix(reported.Path, "/api/") || reported.Path == "/server/contact" {
		return false
	}
	path := reported.Path
	baseURL := s.resolveRequestURL(r).baseURL
	if baseURL != "" && strings.HasPrefix(path, baseURL+"/") {
		path = strings.TrimPrefix(path, baseURL)
	}
	router := chi.NewRouter()
	for _, route := range s.currentRouteRegistry().Routes() {
		if route.Kind == "page" && route.Method == http.MethodGet && route.Path != "/server/contact" {
			router.Method(route.Method, route.Path, http.NotFoundHandler())
		}
	}
	ctx := chi.NewRouteContext()
	if !router.Match(ctx, http.MethodGet, path) {
		return false
	}
	r = r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, ctx))
	if databaseName := chi.URLParam(r, "database"); databaseName != "" {
		if _, ok := s.Catalog.Source(databaseName); !ok {
			return false
		}
	}
	if ctx.RoutePattern() == "/entry" {
		databaseName := reported.Query().Get("database")
		headword := reported.Query().Get("headword")
		if databaseName == "" || headword == "" {
			return false
		}
		entries, err := s.lookup(r, databaseName, "exact", headword)
		if err != "" || len(entries) == 0 {
			return false
		}
	}
	return true
}

func (s *Server) contactSameOrigin(r *http.Request) bool {
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" {
		return false
	}
	value := r.Header.Get("Origin")
	if value == "" {
		value = r.Header.Get("Referer")
	}
	if value == "" {
		return false
	}
	observed, err := url.Parse(value)
	if err != nil || observed.Scheme == "" || observed.Host == "" || observed.User != nil {
		return false
	}
	expectedValue, ok := s.resolvedOrigin(r)
	if !ok {
		return false
	}
	expected, err := url.Parse(expectedValue)
	return err == nil && strings.EqualFold(observed.Scheme, expected.Scheme) && strings.EqualFold(observed.Host, expected.Host)
}

func constantStringEqual(left, right string) bool {
	return len(left) == len(right) && subtle.ConstantTimeCompare([]byte(left), []byte(right)) == 1
}

func (s *Server) issueContactReviewToken(values map[string]string, flagged bool, now time.Time) (string, error) {
	var nonceBytes [16]byte
	if _, err := rand.Read(nonceBytes[:]); err != nil {
		return "", err
	}
	nonce := hex.EncodeToString(nonceBytes[:])
	flags := "-"
	if flagged {
		flags = "d"
	}
	issued := strconv.FormatInt(now.Unix(), 10)
	hash := contactFieldsHash(values)
	message := "contact-review|" + issued + "|" + nonce + "|" + flags + "|" + hash
	s.rateLimiter.mu.Lock()
	key := append([]byte(nil), s.rateLimiter.contactKey...)
	s.rateLimiter.mu.Unlock()
	if len(key) == 0 {
		return "", fmt.Errorf("contact signing key is unavailable")
	}
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(message))
	return issued + "." + nonce + "." + flags + "." + hex.EncodeToString(mac.Sum(nil)), nil
}

func (s *Server) consumeContactReviewToken(token string, values map[string]string, now time.Time) (bool, bool) {
	parts, valid := s.validateContactReviewToken(token, values, now)
	if !valid {
		return false, false
	}
	issued, _ := strconv.ParseInt(parts[0], 10, 64)
	s.rateLimiter.mu.Lock()
	defer s.rateLimiter.mu.Unlock()
	for nonce, expiry := range s.rateLimiter.contactNonces {
		if expiry <= now.Unix() {
			delete(s.rateLimiter.contactNonces, nonce)
		}
	}
	if _, exists := s.rateLimiter.contactNonces[parts[1]]; exists || len(s.rateLimiter.contactNonces) >= contactFormNonceLimit {
		return false, false
	}
	s.rateLimiter.contactNonces[parts[1]] = issued + int64(contactReviewMaximum/time.Second)
	return parts[2] == "d", true
}

func (s *Server) validateContactReviewToken(token string, values map[string]string, now time.Time) ([]string, bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 4 || len(parts[1]) != 32 || len(parts[3]) != 64 || (parts[2] != "-" && parts[2] != "d") {
		return nil, false
	}
	issued, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil {
		return nil, false
	}
	age := now.Unix() - issued
	if age < int64(contactReviewMinimum/time.Second) || age > int64(contactReviewMaximum/time.Second) {
		return nil, false
	}
	hash := contactFieldsHash(values)
	s.rateLimiter.mu.Lock()
	key := append([]byte(nil), s.rateLimiter.contactKey...)
	s.rateLimiter.mu.Unlock()
	if len(key) == 0 {
		return nil, false
	}
	message := "contact-review|" + parts[0] + "|" + parts[1] + "|" + parts[2] + "|" + hash
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(message))
	signature, err := hex.DecodeString(parts[3])
	if err != nil || subtle.ConstantTimeCompare(signature, mac.Sum(nil)) != 1 {
		return nil, false
	}
	return parts, true
}

func contactFieldsHash(values map[string]string) string {
	fields := make(map[string]string, len(values))
	for key, value := range values {
		if key == "form_token" || key == "review_token" || key == "confirmed" || key == "step" || key == "captcha_id" || key == "captcha_answer" || key == "website" || key == "csrf_token" {
			continue
		}
		fields[key] = value
	}
	encoded, _ := json.Marshal(fields)
	hash := sha256.Sum256(encoded)
	return hex.EncodeToString(hash[:])
}

func i18nText(r *http.Request, key string) string {
	return i18n.Resolve(r).Messages[key]
}
