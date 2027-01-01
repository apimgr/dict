package server

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"html/template"
	"net/http"
	"net/mail"
	"net/url"
	"strings"
	"time"

	auditlog "github.com/apimgr/dict/src/audit"
	"github.com/apimgr/dict/src/common/i18n"
	"github.com/apimgr/dict/src/common/markdown"
	"github.com/go-chi/chi/v5"
)

const securityIDWindow = 48 * time.Hour

const defaultSecurityPolicy = `## Scope
The {app_name} application served at {fqdn}, including its API and any other host in the deployment's DOMAIN list or published Tor or I2P addresses.

## Out of scope
Denial of service and volumetric testing, social engineering, physical attacks, findings in third-party services without an exploitable path here, automated scanner output without demonstrated impact, and missing best-practice headers on non-sensitive pages.

## Coordinated disclosure
Please report privately through /server/security and allow 90 days from the report to publish. The window ends early once a fix is released and may be extended by agreement.

## Safe harbor
Good-faith research that follows this policy, avoids privacy violations and service disruption, accesses only what is needed to show the issue, and stops when it has done so is authorized. No legal action will be taken for it.

## Reporting
Report privately through /server/security.`

type securityOverviewContact struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

type securityPGPOverview struct {
	Available   bool    `json:"available"`
	URL         *string `json:"url"`
	Fingerprint *string `json:"fingerprint"`
}

type securityOverviewData struct {
	Contacts  []securityOverviewContact `json:"contacts"`
	Expires   string                    `json:"expires"`
	PGP       securityPGPOverview       `json:"pgp"`
	PolicyURL *string                   `json:"policy_url"`
	ThanksURL *string                   `json:"thanks_url"`
	ReportURL **string                  `json:"report_url,omitempty"`
}

type securityOverviewResponse struct {
	OK   bool                 `json:"ok"`
	Data securityOverviewData `json:"data"`
}

type securityPolicyData struct {
	Policy string `json:"policy"`
}

type securityPolicyResponse struct {
	OK   bool               `json:"ok"`
	Data securityPolicyData `json:"data"`
}

type securityThanksEntry struct {
	Credit   string `json:"credit"`
	Date     string `json:"date"`
	Severity string `json:"severity"`
}

type securityThanksResponse struct {
	OK   bool `json:"ok"`
	Data struct {
		Entries []securityThanksEntry `json:"entries"`
	} `json:"data"`
}

func (s *Server) securityThanksEntries(r *http.Request) ([]securityThanksEntry, error) {
	store := s.securityReportStoreSnapshot()
	if store == nil {
		return nil, fmt.Errorf("security report database is unavailable")
	}
	stored, err := store.ListSecurityThanks(r.Context())
	if err != nil {
		return nil, err
	}
	entries := make([]securityThanksEntry, 0, len(stored))
	for _, entry := range stored {
		entries = append(entries, securityThanksEntry{Credit: entry.Credit, Date: entry.DisclosedOn, Severity: entry.Severity})
	}
	return entries, nil
}

func (s *Server) securityThanksAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	entries, err := s.securityThanksEntries(r)
	if err != nil {
		apiError(w, r, http.StatusServiceUnavailable, "error.unavailable")
		return
	}
	response := securityThanksResponse{OK: true}
	response.Data.Entries = entries
	writeJSON(w, http.StatusOK, response)
}

func (s *Server) securityThanksPage(w http.ResponseWriter, r *http.Request) {
	language := i18n.Resolve(r).Meta.Language
	entries, err := s.securityThanksEntries(r)
	if err != nil {
		localizedHTTPError(w, r, "error.unavailable", http.StatusServiceUnavailable)
		return
	}
	sections := make([]pageSection, 0, len(entries))
	for _, entry := range entries {
		sections = append(sections, pageSection{Title: entry.Credit, Paragraphs: []string{entry.Date, i18n.Text(language, "security.severity."+entry.Severity)}})
	}
	if len(sections) == 0 {
		sections = append(sections, pageSection{Paragraphs: []string{i18n.Text(language, "security.thanks.empty")}})
	}
	title := i18n.Text(language, "security.thanks.title")
	s.render(w, r, pageData{Page: "security-thanks", Title: "security.thanks.title", PublicPage: pageContent{Page: "security-thanks", Title: title, Sections: sections}})
}

func (s *Server) securityReportStatusPage(w http.ResponseWriter, r *http.Request) {
	language := i18n.Resolve(r).Meta.Language
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	trackingID := chi.URLParam(r, "tracking_id")
	token := r.URL.Query().Get("token")
	if !validSecurityTrackingID(trackingID) || len(token) < 32 || len(token) > 128 || strings.ContainsAny(token, "\r\n") {
		localizedHTTPError(w, r, "error.not_found", http.StatusNotFound)
		return
	}
	store := s.securityReportStoreSnapshot()
	if store == nil {
		localizedHTTPError(w, r, "error.unavailable", http.StatusServiceUnavailable)
		return
	}
	digest := sha256.Sum256([]byte(token))
	now := time.Now().UTC()
	status, found, err := store.ReadSecurityReportStatus(r.Context(), trackingID, hex.EncodeToString(digest[:]), now.Format("2006-01-02"), now.Unix(), !isHeadRequest(r))
	if err != nil {
		localizedHTTPError(w, r, "error.unavailable", http.StatusServiceUnavailable)
		return
	}
	if !found {
		localizedHTTPError(w, r, "error.not_found", http.StatusNotFound)
		return
	}
	sections := []pageSection{{Title: securityStatusLabel(language, status.Status), Paragraphs: []string{}}}
	if status.ResearcherComment != "" {
		sections[0].Paragraphs = append(sections[0].Paragraphs, status.ResearcherComment)
	}
	if status.DisclosureDate != "" {
		dateLabel := strings.ReplaceAll(i18n.Text(language, "security.report_status.expected_disclosure_date"), "{date}", status.DisclosureDate)
		sections[0].Paragraphs = append(sections[0].Paragraphs, dateLabel)
	}
	title := i18n.Text(language, "security.report_status.title")
	s.render(w, r, pageData{Page: "security-report-status", Title: "security.report_status.title", PublicPage: pageContent{Page: "security-report-status", Title: title, Sections: sections}})
}

func validSecurityTrackingID(value string) bool {
	if len(value) != 20 || !strings.HasPrefix(value, "sec_") {
		return false
	}
	for _, character := range value[4:] {
		if character < '0' || character > '9' {
			if character < 'a' || character > 'f' {
				return false
			}
		}
	}
	return true
}

func securityStatusLabel(language, status string) string {
	switch status {
	case "received":
		return i18n.Text(language, "security.report_status.received")
	case "triaged":
		return i18n.Text(language, "security.report_status.triaged")
	case "confirmed":
		return i18n.Text(language, "security.report_status.confirmed")
	case "patching":
		return i18n.Text(language, "security.report_status.patching")
	case "disclosed":
		return i18n.Text(language, "security.report_status.disclosed")
	case "wont_fix":
		return i18n.Text(language, "security.report_status.wont_fix")
	default:
		return i18n.Text(language, "security.report_status.unknown")
	}
}

func (s *Server) securityID(now time.Time) string {
	s.rateLimiter.mu.Lock()
	key := append([]byte(nil), s.rateLimiter.contactKey...)
	s.rateLimiter.mu.Unlock()
	if len(key) == 0 {
		return ""
	}
	window := now.Unix() / int64(securityIDWindow/time.Second)
	mac := hmac.New(sha256.New, key)
	_, _ = fmt.Fprintf(mac, "%d", window)
	return hex.EncodeToString(mac.Sum(nil))[:16]
}

func (s *Server) validSecurityID(value string, now time.Time) bool {
	if len(value) != 16 {
		return false
	}
	decoded, err := hex.DecodeString(value)
	if err != nil || len(decoded) != 8 {
		return false
	}
	current := s.securityID(now)
	previous := s.securityID(now.Add(-securityIDWindow))
	return hmac.Equal([]byte(value), []byte(current)) || hmac.Equal([]byte(value), []byte(previous))
}

func (s *Server) securityIDWindowForValue(value string, now time.Time) (int64, bool) {
	if !s.validSecurityID(value, now) {
		return 0, false
	}
	currentWindow := now.Unix() / int64(securityIDWindow/time.Second)
	if hmac.Equal([]byte(value), []byte(s.securityID(now))) {
		return currentWindow, true
	}
	if hmac.Equal([]byte(value), []byte(s.securityID(now.Add(-securityIDWindow)))) {
		return currentWindow - 1, true
	}
	return 0, false
}

func (s *Server) securityEncryptionKeySnapshot() []byte {
	s.operatorTokenMu.RLock()
	defer s.operatorTokenMu.RUnlock()
	return append([]byte(nil), s.ownerTokenKey...)
}

func (s *Server) requestSecurityID(r *http.Request) (string, bool) {
	values := r.URL.Query()["security_id"]
	if len(values) == 0 {
		return "", false
	}
	if len(values) == 1 && s.validSecurityID(values[0], time.Now()) {
		return values[0], true
	}
	s.recordInvalidSecurityID(r, values)
	return "", false
}

func (s *Server) recordInvalidSecurityID(r *http.Request, values []string) {
	value := strings.Join(values, "\x00")
	digest := sha256.Sum256([]byte(value))
	s.appendRequestAudit(r, auditlog.Event{
		Name: "security.security_id_invalid", Category: "security", Severity: "warn", Result: "failure",
		Details: map[string]any{"security_id_sha256_prefix": hex.EncodeToString(digest[:])[:8]},
	})
}

func (s *Server) securityOverview(r *http.Request) securityOverviewData {
	settings := s.currentPageSettings()
	reportURL := strings.TrimSpace(settings.SecurityReportURL)
	if reportURL == "" {
		reportURL = "https://github.com/apimgr/dict/security/advisories/new"
	}
	if !safeSecurityReportURL(reportURL) {
		reportURL = "https://github.com/apimgr/dict/security/advisories/new"
	}

	result := securityOverviewData{
		Contacts: []securityOverviewContact{{Type: "github", Value: reportURL}},
		Expires:  securityExpiry(settings.SecurityExpires, time.Now().UTC()),
		PGP:      securityPGPOverview{},
	}
	if value, ok := s.BuildAbsoluteURL(r, "/server/security/policy"); ok {
		result.PolicyURL = &value
	}
	if value, ok := s.BuildAbsoluteURL(r, "/server/security/thanks"); ok {
		result.ThanksURL = &value
	}
	if !settings.ContactDisabled {
		var absoluteReportURL *string
		if value, ok := s.BuildAbsoluteURL(r, "/server/contact"); ok {
			absoluteReportURL = &value
		}
		result.ReportURL = &absoluteReportURL
		securityID := s.securityID(time.Now())
		if securityID != "" {
			contactPath := "/server/contact?" + url.Values{"security_id": []string{securityID}}.Encode()
			if value, ok := s.BuildAbsoluteURL(r, contactPath); ok {
				result.Contacts = append(result.Contacts, securityOverviewContact{Type: "contact_form", Value: value})
			}
		}
	}
	securityEmail := strings.TrimSpace(settings.ContactSecurityEmail)
	_, fqdn, _ := s.GetURLVars(r)
	securityEmail = strings.ReplaceAll(securityEmail, "{fqdn}", fqdn)
	if address, err := mail.ParseAddress(securityEmail); err == nil && address.Address == securityEmail && !strings.ContainsAny(securityEmail, "\r\n") {
		result.Contacts = append(result.Contacts, securityOverviewContact{Type: "email", Value: "mailto:" + securityEmail})
	}
	return result
}

func safeSecurityReportURL(value string) bool {
	parsed, err := url.Parse(value)
	return err == nil && strings.EqualFold(parsed.Scheme, "https") && parsed.Host != "" && parsed.User == nil
}

func securityExpiry(configured string, now time.Time) string {
	configured = strings.TrimSpace(configured)
	for _, layout := range []string{time.RFC3339, "2006-01-02"} {
		if parsed, err := time.Parse(layout, configured); err == nil {
			return parsed.UTC().Format(time.RFC3339)
		}
	}
	return now.UTC().AddDate(1, 0, 0).Truncate(time.Second).Format(time.RFC3339)
}

func (s *Server) securityPolicy(r *http.Request) string {
	policy := strings.TrimSpace(s.currentPageSettings().SecurityPolicy)
	if policy == "" {
		policy = defaultSecurityPolicy
	}
	_, fqdn, _ := s.GetURLVars(r)
	appName := strings.TrimSpace(s.AppName)
	if appName == "" {
		appName = "dict"
	}
	policy = strings.ReplaceAll(policy, "{app_name}", appName)
	policy = strings.ReplaceAll(policy, "{fqdn}", fqdn)
	return policy
}

func (s *Server) securityTxt(w http.ResponseWriter, r *http.Request) {
	info := s.securityOverview(r)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	for _, contact := range info.Contacts {
		_, _ = fmt.Fprintf(w, "Contact: %s\n", contact.Value)
	}
	if languages := s.securityPreferredLanguages(r, s.currentLanguage()); languages != "" {
		_, _ = fmt.Fprintf(w, "Preferred-Languages: %s\n", languages)
	}
	policyURL := s.BuildURL(r, "/server/security/policy")
	if info.PolicyURL != nil {
		policyURL = *info.PolicyURL
	}
	_, _ = fmt.Fprintf(w, "Policy: %s\nExpires: %s\n", policyURL, info.Expires)
}

func (s *Server) securityPreferredLanguages(r *http.Request, defaultLanguage string) string {
	if s.isOverlayRequest(r) {
		return ""
	}
	languages := i18n.Supported()
	if len(languages) <= 1 {
		return ""
	}
	ordered := make([]string, 0, len(languages))
	defaultLanguage = strings.ToLower(strings.TrimSpace(defaultLanguage))
	if defaultLanguage == "" {
		defaultLanguage = "en"
	}
	knownDefault := false
	for _, language := range languages {
		if language.Language == defaultLanguage {
			knownDefault = true
			break
		}
	}
	if !knownDefault {
		defaultLanguage = "en"
	}
	ordered = append(ordered, defaultLanguage)
	for _, language := range languages {
		if language.Language != defaultLanguage {
			ordered = append(ordered, language.Language)
		}
	}
	return strings.Join(ordered, ", ")
}

func (s *Server) securityOverviewAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	info := s.securityOverview(r)
	writeJSON(w, http.StatusOK, securityOverviewResponse{OK: true, Data: info})
}

func (s *Server) securityPolicyAPI(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, securityPolicyResponse{OK: true, Data: securityPolicyData{Policy: s.securityPolicy(r)}})
}

func (s *Server) securityPGPKey(w http.ResponseWriter, r *http.Request) {
	publicKey, err := readSecurityPGPPublicKey(s.securityPGPPublicKeyPath)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/pgp-keys; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="pgp-key.asc"`)
	w.Header().Set("Cache-Control", "public, max-age=300")
	_, _ = w.Write(publicKey)
}

func (s *Server) securityPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	locale := i18n.Resolve(r)
	info := s.securityOverview(r)
	contacts := make([]pageLink, 0, len(info.Contacts))
	for _, contact := range info.Contacts {
		label := contact.Type
		switch contact.Type {
		case "github":
			label = "GitHub"
		case "contact_form":
			label = locale.Messages["contact.type.security"]
		case "email":
			label = locale.Messages["contact.form.email"]
		}
		contacts = append(contacts, pageLink{Label: label, URL: contact.Value})
	}
	sections := []pageSection{{
		Title:      locale.Messages["contact.security.heading"],
		Paragraphs: []string{locale.Messages["contact.security.text"], locale.Messages["security.expires"] + " " + info.Expires},
		Links:      contacts,
	}}
	if !s.currentPageSettings().ContactDisabled {
		sections = append(sections, pageSection{Title: locale.Messages["contact.abuse.heading"], Paragraphs: []string{locale.Messages["contact.abuse.text"]}, Links: []pageLink{{Label: locale.Messages["contact.choose.heading"], URL: s.BuildURL(r, "/server/contact")}}})
	}
	links := []pageLink{{Label: locale.Messages["contact.security.link"], URL: s.BuildURL(r, "/server/security/policy")}, {Label: "security.txt", URL: s.BuildURL(r, "/.well-known/security.txt")}}
	sections = append(sections, pageSection{Links: links})
	s.render(w, r, pageData{Page: "security", Title: "contact.security.heading", PublicPage: pageContent{Page: "security", Title: locale.Messages["contact.security.heading"], Sections: sections}})
}

func (s *Server) securityPolicyPage(w http.ResponseWriter, r *http.Request) {
	policy := s.securityPolicy(r)
	s.render(w, r, pageData{Page: "security", Title: "contact.security.heading", PublicPage: pageContent{Page: "security-policy", Title: "contact.security.heading", Sections: securityPolicySections(policy)}})
}

func securityPolicySections(policy string) []pageSection {
	rendered, err := markdown.Render(policy)
	if err != nil {
		return []pageSection{{Paragraphs: []string{strings.TrimSpace(policy)}}}
	}
	return []pageSection{{HTML: template.HTML(rendered)}}
}
