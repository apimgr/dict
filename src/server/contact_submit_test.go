package server

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	auditlog "github.com/apimgr/dict/src/audit"
	"github.com/apimgr/dict/src/notify"
)

func TestContactRateLimitWritesSecurityAuditEvent(t *testing.T) {
	app := contactTestHandler(t)
	auditPath := filepath.Join(t.TempDir(), "audit.log")
	logger, err := auditlog.Open(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	app.SetAuditLogger(logger)
	request := httptest.NewRequest(http.MethodPost, "/server/contact", nil)
	request.RemoteAddr = "203.0.113.5:4000"
	response := httptest.NewRecorder()
	app.contactRateLimited(response, request, "rate_ip", time.Minute, true)
	if response.Code != http.StatusTooManyRequests || response.Header().Get("Retry-After") != "60" {
		t.Fatalf("contact rate-limit response = %d, retry-after %q", response.Code, response.Header().Get("Retry-After"))
	}
	var body struct {
		OK      bool   `json:"ok"`
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode contact rate-limit response: %v", err)
	}
	if body.OK || body.Error != "RATE_LIMITED" || body.Message != "Rate limit exceeded; retry after the indicated delay." {
		t.Fatalf("contact rate-limit error = %#v", body)
	}
	contents, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	var entry auditlog.Entry
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(contents))), &entry); err != nil {
		t.Fatal(err)
	}
	if entry.Event != "security.rate_limit_exceeded" || entry.Actor.IP != "203.0.113.5" ||
		entry.Details["endpoint"] != "/server/contact" || entry.Details["limit"] != float64(contactIPLimit) {
		t.Fatalf("contact rate-limit audit event is incomplete: %#v", entry)
	}
}

func TestContactBrowserRateLimitUsesLocalizedRateLimitMessage(t *testing.T) {
	app := contactTestHandler(t)
	request := httptest.NewRequest(http.MethodPost, "/server/contact", nil)
	request.Header.Set("Accept-Language", "fr")
	response := httptest.NewRecorder()
	app.contactRateLimited(response, request, "rate_ip", time.Minute, false)
	if response.Code != http.StatusTooManyRequests || response.Header().Get("Retry-After") != "60" {
		t.Fatalf("contact browser rate-limit response = %d, retry-after %q", response.Code, response.Header().Get("Retry-After"))
	}
	if !strings.Contains(response.Body.String(), "Limite de requêtes dépassée") || strings.Contains(response.Body.String(), "temporairement indisponible") {
		t.Fatalf("contact browser rate-limit body does not use localized rate-limit message: %s", response.Body.String())
	}
}

func TestContactAPISubmitReturnsReviewWithoutDelivering(t *testing.T) {
	app := contactTestHandler(t)
	app.PublicDomains = []string{"dict.example.test"}
	const challengeID = "0123456789abcdef0123456789abcdef"
	if err := app.rateLimiter.store.CreateCaptchaChallenge(t.Context(), challengeID, "10", time.Now().Add(time.Minute).Unix()); err != nil {
		t.Fatal(err)
	}
	formToken, ok := app.issueContactFormToken(time.Now().Add(-4 * time.Second))
	if !ok {
		t.Fatal("could not issue form token")
	}
	payload := map[string]any{
		"type": "abuse", "step": "submit", "form_token": formToken,
		"captcha_id": challengeID, "captcha_answer": "10", "name": "Example Reporter",
		"email": "reporter@example.test", "reported_url": "https://dict.example.test/server/about",
		"reason": "terms_violation", "subject": "Report", "message": "A report body",
	}
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/contact", bytes.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("contact submit status = %d: %s", response.Code, response.Body.String())
	}
	var result contactSubmitResponse
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if !result.OK || result.Data.ReviewToken == "" || result.Data.Review.Email != payload["email"] {
		t.Fatalf("submit did not return review data: %#v", result)
	}
}

func TestContactAPIHoneypotKeepsNormalReviewAndDropsDelivery(t *testing.T) {
	app := contactTestHandler(t)
	mailCapture := &contactMailCapture{}
	app.SetContactMailSender(mailCapture)
	values := map[string]any{
		"type": "abuse", "step": "submit", "form_token": "form-token", "website": "automated submission",
		"captcha_id": "captcha-id", "captcha_answer": "answer", "name": "Reporter",
		"email": "reporter@example.test", "reported_url": "https://dict.example.test/server/about",
		"reason": "other", "subject": "Report", "message": "A report body",
	}
	body, err := json.Marshal(values)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/contact", bytes.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	var review contactSubmitResponse
	if err := json.Unmarshal(response.Body.Bytes(), &review); err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusOK || !review.OK || review.Data.ReviewToken == "" || review.Data.Review.Email != values["email"] {
		t.Fatalf("honeypot submit response = %d %#v: %s", response.Code, review, response.Body.String())
	}
	time.Sleep(contactReviewMinimum + 100*time.Millisecond)
	values["step"] = "confirm"
	values["review_token"] = review.Data.ReviewToken
	values["confirmed"] = true
	delete(values, "captcha_id")
	delete(values, "captcha_answer")
	body, err = json.Marshal(values)
	if err != nil {
		t.Fatal(err)
	}
	request = httptest.NewRequest(http.MethodPost, "/api/v1/server/contact", bytes.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	var result contactSubmitResponse
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusOK || !result.OK || !result.Data.Success || len(mailCapture.messages) != 0 {
		t.Fatalf("honeypot confirm response = %d %#v, deliveries=%d: %s", response.Code, result, len(mailCapture.messages), response.Body.String())
	}
}

func TestContactAPIUnconfirmedReviewReturnsValidationStatus(t *testing.T) {
	app := contactTestHandler(t)
	values := map[string]string{
		"type": "abuse", "step": "confirm", "form_token": "form-token", "name": "Reporter",
		"email": "reporter@example.test", "reported_url": "https://dict.example.test/server/about",
		"reason": "other", "subject": "Report", "message": "A report body",
	}
	token, err := app.issueContactReviewToken(values, false, time.Now().Add(-contactReviewMinimum-time.Second))
	if err != nil {
		t.Fatal(err)
	}
	payload := map[string]any{
		"type": values["type"], "step": values["step"], "form_token": values["form_token"], "name": values["name"],
		"email": values["email"], "reported_url": values["reported_url"],
		"reason": values["reason"], "subject": values["subject"], "message": values["message"],
		"confirmed": false, "review_token": token,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/contact", bytes.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusUnprocessableEntity || !strings.Contains(response.Body.String(), `"error":"VALIDATION_FAILED"`) {
		t.Fatalf("unconfirmed contact review = %d: %s", response.Code, response.Body.String())
	}
}

func TestSecurityContactConfirmStoresEncryptedReportAndReturnsTrackingID(t *testing.T) {
	app := contactTestHandler(t)
	store := app.rateLimiter.store
	app.SetSecurityReportStore(store)
	app.SetOwnerTokenStore(store, []byte(strings.Repeat("k", 32)), 25)
	securityID := app.securityID(time.Now())
	const challengeID = "abcdef0123456789abcdef0123456789"
	if err := store.CreateCaptchaChallenge(t.Context(), challengeID, "10", time.Now().Add(time.Minute).Unix()); err != nil {
		t.Fatal(err)
	}
	formToken, ok := app.issueContactFormToken(time.Now().Add(-4 * time.Second))
	if !ok {
		t.Fatal("could not issue contact form token")
	}
	values := map[string]any{
		"type": "security", "step": "submit", "security_id": securityID, "form_token": formToken,
		"captcha_id": challengeID, "captcha_answer": "10", "name": "Example Reporter",
		"email": "researcher@example.test", "component": "api", "severity": "high",
		"summary": "Authorization bypass", "steps": "Send the request", "impact": "Read private records",
		"credit_preference": "no", "coordinated_disclosure": true,
	}
	body, err := json.Marshal(values)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/contact", bytes.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("security review status = %d: %s", response.Code, response.Body.String())
	}
	var review contactSubmitResponse
	if err := json.Unmarshal(response.Body.Bytes(), &review); err != nil {
		t.Fatal(err)
	}
	if !review.OK || review.Data.Review.Type != "security" || review.Data.Review.Subject != "Authorization bypass" || review.Data.ReviewToken == "" {
		t.Fatalf("security review response = %#v", review)
	}
	time.Sleep(contactReviewMinimum + 100*time.Millisecond)
	delete(values, "captcha_id")
	delete(values, "captcha_answer")
	values["step"] = "confirm"
	values["review_token"] = review.Data.ReviewToken
	values["confirmed"] = true
	body, err = json.Marshal(values)
	if err != nil {
		t.Fatal(err)
	}
	request = httptest.NewRequest(http.MethodPost, "/api/v1/server/contact", bytes.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("security confirmation status = %d: %s", response.Code, response.Body.String())
	}
	var result securitySubmitResponse
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if !result.OK || !validSecurityTrackingID(result.Data.TrackingID) || strings.Contains(response.Body.String(), "researcher@example.test") || strings.Contains(response.Body.String(), "Authorization bypass") {
		t.Fatalf("security confirmation response = %s", response.Body.String())
	}
	if err := store.Read(t.Context(), func(ctx context.Context, db *sql.DB) error {
		var bodyEncrypted, contactEncrypted []byte
		var algorithm, component, severity, tokenHash string
		if err := db.QueryRowContext(ctx, `SELECT body_enc, body_alg, contact_enc, component, severity, token_hash FROM security_reports WHERE tracking_id = ?`, result.Data.TrackingID).Scan(&bodyEncrypted, &algorithm, &contactEncrypted, &component, &severity, &tokenHash); err != nil {
			return err
		}
		if len(bodyEncrypted) < 28 || algorithm != "aes-256-gcm" || len(contactEncrypted) < 28 || component != "api" || severity != "high" || len(tokenHash) != 64 {
			return fmt.Errorf("stored security report metadata = %q, %q, %q, %d, %d", algorithm, component, severity, len(bodyEncrypted), len(contactEncrypted))
		}
		if bytes.Contains(bodyEncrypted, []byte("Authorization bypass")) || bytes.Contains(contactEncrypted, []byte("researcher@example.test")) {
			return fmt.Errorf("security report plaintext appeared in encrypted fields")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestContactContentRejectsMarkupAndExternalLinks(t *testing.T) {
	app := testHandler(t)
	app.PublicDomains = []string{"dict.example.test"}
	_ = app.Handler()
	request := httptest.NewRequest(http.MethodPost, "https://dict.example.test/server/contact", nil)
	values := map[string]string{
		"type": "privacy", "name": "Reporter", "email": "r@example.test", "request_kind": "access",
		"subject": "Access request", "message": "Please review my request.",
	}
	if reason := app.contactContentFailure(request, "privacy", values); reason != "" {
		t.Fatalf("plain text was rejected: %s", reason)
	}
	values["message"] = "Please review <a href=\"https://dict.example.test/server/about\">this page</a>."
	if reason := app.contactContentFailure(request, "privacy", values); reason != "markup" {
		t.Fatalf("markup rejection reason = %q, want markup", reason)
	}
	values["message"] = "Please review https://outside.example.org/report."
	if reason := app.contactContentFailure(request, "privacy", values); reason != "content" {
		t.Fatalf("external link rejection reason = %q, want content", reason)
	}
	values["message"] = "Please review https://dict.example.test/server/about."
	if reason := app.contactContentFailure(request, "privacy", values); reason != "" {
		t.Fatalf("same-site link was rejected: %s", reason)
	}
}

func TestContactRateLimitsAndStrikeBan(t *testing.T) {
	app := &Server{}
	now := time.Unix(1800000000, 0)
	request := httptest.NewRequest(http.MethodPost, "/server/contact", nil)
	request.RemoteAddr = "203.0.113.40:43120"
	emails := []string{"one@example.test", "two@example.test", "three@example.test", "four@example.test", "five@example.test"}
	for attempt := 0; attempt < contactIPLimit; attempt++ {
		if reason, _ := app.contactRateLimit(request, emails[attempt], true, now.Add(time.Duration(attempt)*time.Second)); reason != "" {
			t.Fatalf("attempt %d was limited: %s", attempt+1, reason)
		}
	}
	if reason, retry := app.contactRateLimit(request, "reporter@example.test", false, now.Add(10*time.Second)); reason != "rate_ip" || retry <= 0 {
		t.Fatalf("sixth request = %q with retry %s, want rate_ip", reason, retry)
	}
	for strike := 0; strike < contactStrikeLimit; strike++ {
		app.contactRecordStrike(request, "content", now.Add(time.Duration(strike)*time.Second))
	}
	if reason, _ := app.contactRateLimit(request, "reporter@example.test", false, now.Add(10*time.Second)); reason != "banned" {
		t.Fatalf("request after third strike = %q, want banned", reason)
	}
}

func TestContactEmailAndGlobalRateLimits(t *testing.T) {
	now := time.Unix(1800000000, 0)
	emailLimited := &Server{}
	for attempt := 0; attempt < contactEmailLimit; attempt++ {
		request := httptest.NewRequest(http.MethodPost, "/server/contact", nil)
		request.RemoteAddr = "203.0.113." + string(rune('1'+attempt)) + ":43120"
		if reason, _ := emailLimited.contactRateLimit(request, "reporter@example.test", true, now.Add(time.Duration(attempt)*time.Second)); reason != "" {
			t.Fatalf("email attempt %d was limited: %s", attempt+1, reason)
		}
	}
	request := httptest.NewRequest(http.MethodPost, "/server/contact", nil)
	request.RemoteAddr = "203.0.113.99:43120"
	if reason, retry := emailLimited.contactRateLimit(request, "reporter@example.test", false, now.Add(10*time.Second)); reason != "rate_email" || retry <= 0 {
		t.Fatalf("fourth email attempt = %q with retry %s, want rate_email", reason, retry)
	}

	globalLimited := &Server{}
	for attempt := 0; attempt < contactGlobalLimit; attempt++ {
		request := httptest.NewRequest(http.MethodPost, "/server/contact", nil)
		request.RemoteAddr = "198.51.100." + strconv.Itoa(attempt+1) + ":43120"
		if reason, _ := globalLimited.contactRateLimit(request, "reporter"+strconv.Itoa(attempt)+"@example.test", true, now.Add(time.Duration(attempt)*time.Second)); reason != "" {
			t.Fatalf("global attempt %d was limited: %s", attempt+1, reason)
		}
	}
	request = httptest.NewRequest(http.MethodPost, "/server/contact", nil)
	request.RemoteAddr = "192.0.2.1:43120"
	if reason, retry := globalLimited.contactRateLimit(request, "last@example.test", false, now.Add(2*time.Minute)); reason != "rate_global" || retry <= 0 {
		t.Fatalf("global limit result = %q with retry %s, want rate_global", reason, retry)
	}
}

func TestContactDuplicateWindowNormalizesContent(t *testing.T) {
	app := &Server{}
	now := time.Unix(1800000000, 0)
	first := map[string]string{"email": "Reporter@Example.test", "subject": "Access request", "message": "Please   help\nwith this request"}
	second := map[string]string{"email": " reporter@example.test ", "subject": "ACCESS REQUEST", "message": "Please help with this request"}
	if app.contactIsDuplicate(first, now) {
		t.Fatal("first report was marked duplicate")
	}
	if !app.contactIsDuplicate(second, now.Add(time.Minute)) {
		t.Fatal("normalized duplicate report was not detected")
	}
}

type contactMailCapture struct {
	messages []notify.EmailMessage
}

func (capture *contactMailCapture) Send(_ context.Context, message notify.EmailMessage) error {
	capture.messages = append(capture.messages, message)
	return nil
}

func TestContactConfirmSendsOneMessageAndSuppressesDuplicate(t *testing.T) {
	app := contactTestHandler(t)
	app.SetPageSettings(PageSettings{ContactAbuseEmail: "abuse@example.test", ContactEmail: "general@example.test", ContactAdminEmail: "admin@example.test"})
	mailCapture := &contactMailCapture{}
	app.SetContactMailSender(mailCapture)
	request := httptest.NewRequest(http.MethodPost, "https://dict.example.test/api/v1/server/contact", nil)
	values := map[string]string{
		"type": "abuse", "step": "confirm", "form_token": "form-token",
		"name": "Reporter", "email": "reporter@example.test", "reported_url": "https://dict.example.test/server/about",
		"reason": "other", "subject": "Review this page", "message": "Please review this page.", "confirmed": "true",
	}
	for attempt := 0; attempt < 2; attempt++ {
		token, err := app.issueContactReviewToken(values, false, time.Now().Add(-contactReviewMinimum-time.Second))
		if err != nil {
			t.Fatal(err)
		}
		values["review_token"] = token
		response := httptest.NewRecorder()
		app.processContactSubmission(response, request, "abuse", values, true)
		if response.Code != http.StatusOK {
			t.Fatalf("contact confirmation status = %d: %s", response.Code, response.Body.String())
		}
	}
	if len(mailCapture.messages) != 1 {
		t.Fatalf("sent %d messages, want one", len(mailCapture.messages))
	}
	message := mailCapture.messages[0]
	if message.To != "abuse@example.test" || message.ReplyTo != "reporter@example.test" || message.Subject != "[dict contact] Review this page" {
		t.Fatalf("contact email headers = %#v", message)
	}
	if !message.TextOnly || message.HTML != "" ||
		!strings.Contains(message.Text, "Reported URL: https://dict.example.test/server/about") ||
		!strings.Contains(message.Text, "Please review this page.") {
		t.Fatalf("contact email body omitted report fields: %#v", message)
	}
}

func TestContactRecipientResolvesConfiguredFQDNPlaceholder(t *testing.T) {
	if got := resolveContactRecipient("webmaster@{fqdn}", "dict.example.test"); got != "webmaster@dict.example.test" {
		t.Fatalf("resolved admin recipient = %q", got)
	}
	if got := resolveContactRecipient("webmaster@{fqdn}", ""); got != "" {
		t.Fatalf("unresolved admin recipient = %q, want empty", got)
	}
}

func TestContactReviewRendersTheSelectedTypeAndSubmittedValues(t *testing.T) {
	app := contactTestHandler(t)
	request := httptest.NewRequest(http.MethodPost, "/server/contact", nil)
	values := map[string]string{
		"type": "abuse", "form_token": "fresh-form-token", "name": "Reporter Name",
		"email": "reporter@example.test", "reported_url": "https://dict.example.test/server/about",
		"reason": "terms_violation", "subject": "Reported title", "message": "Details",
	}
	response := httptest.NewRecorder()
	app.renderContactReview(response, request, "abuse", values, "signed-review-token", false)
	body := response.Body.String()
	for _, expected := range []string{"reporter@example.test", "Reported title", `name="reported_url"`, `value="https://dict.example.test/server/about"`, `name="review_token"`} {
		if !strings.Contains(body, expected) {
			t.Fatalf("review page omitted %q", expected)
		}
	}
	if strings.Contains(body, `name="request_kind"`) || strings.Contains(body, `name="copyrighted_work"`) {
		t.Fatal("review page rendered fields from another report type")
	}
}

func TestContactShapeRejectsUnknownFieldsAndHeaderInjection(t *testing.T) {
	valid := map[string]string{
		"type": "abuse", "form_token": "token", "name": "Reporter", "email": "r@example.test",
		"reported_url": "https://dict.example.test/entry", "reason": "other",
		"subject": "Report", "message": "Details", "captcha_id": "id", "captcha_answer": "10",
	}
	if !contactFieldsValid("abuse", valid, "submit") || !contactTextSafe(valid) {
		t.Fatal("valid report was rejected")
	}
	valid["extra"] = "value"
	if contactFieldsValid("abuse", valid, "submit") {
		t.Fatal("unknown field was accepted")
	}
	delete(valid, "extra")
	valid["subject"] = "Report\r\nBcc: victim@example.test"
	if contactTextSafe(valid) {
		t.Fatal("header injection was accepted")
	}
}

func TestContactReviewTokenBindsFieldsAndIsSingleUse(t *testing.T) {
	app := &Server{}
	app.SetRateLimitSettings(RateLimitSettings{}, "installation-secret")
	issuedAt := time.Unix(1800000000, 0)
	values := map[string]string{"type": "privacy", "name": "Reporter", "email": "r@example.test", "subject": "Access", "message": "Request"}
	token, err := app.issueContactReviewToken(values, false, issuedAt)
	if err != nil {
		t.Fatal(err)
	}
	if len(strings.Split(token, ".")) != 4 {
		t.Fatalf("review token format has %d segments, want 4", len(strings.Split(token, ".")))
	}
	if _, ok := app.consumeContactReviewToken(token, values, issuedAt.Add(contactReviewMinimum)); !ok {
		t.Fatal("valid review token was rejected")
	}
	if _, ok := app.consumeContactReviewToken(token, values, issuedAt.Add(contactReviewMinimum+time.Second)); ok {
		t.Fatal("review token was accepted more than once")
	}
	changed := map[string]string{"type": "privacy", "name": "Reporter", "email": "r@example.test", "subject": "Changed", "message": "Request"}
	changedToken, err := app.issueContactReviewToken(values, false, issuedAt)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := app.consumeContactReviewToken(changedToken, changed, issuedAt.Add(contactReviewMinimum)); ok {
		t.Fatal("review token accepted changed fields")
	}
}

func TestContactBlockedLogContainsOnlyReasonAndClientIP(t *testing.T) {
	app := &Server{}
	request := httptest.NewRequest(http.MethodPost, "/server/contact", nil)
	var output bytes.Buffer
	previousOutput := log.Writer()
	previousFlags := log.Flags()
	log.SetOutput(&output)
	log.SetFlags(0)
	t.Cleanup(func() {
		log.SetOutput(previousOutput)
		log.SetFlags(previousFlags)
	})
	app.contactLogBlocked(request, "duplicate", "203.0.113.40")
	line := strings.TrimSpace(output.String())
	if line != `contact.spam_blocked reason="duplicate" client_ip="203.0.113.40"` {
		t.Fatalf("blocked log = %q", line)
	}
}

func TestContactOverlayHostCannotBypassIPRateLimitOrStrikeBan(t *testing.T) {
	now := time.Unix(1800000000, 0)
	for _, host := range []string{"spoofed.example.onion", "spoofed.example.b32.i2p"} {
		t.Run(host, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "http://"+host+"/server/contact", nil)
			request.Host = host
			request.RemoteAddr = "203.0.113.40:43120"
			limited := &Server{}
			for attempt := 0; attempt < contactIPLimit; attempt++ {
				if reason, _ := limited.contactRateLimit(request, "reporter"+strconv.Itoa(attempt)+"@example.test", true, now.Add(time.Duration(attempt)*time.Second)); reason != "" {
					t.Fatalf("attempt %d was limited: %s", attempt+1, reason)
				}
			}
			if reason, _ := limited.contactRateLimit(request, "next@example.test", false, now.Add(10*time.Second)); reason != "rate_ip" {
				t.Fatalf("rate limit for spoofed overlay Host = %q, want rate_ip", reason)
			}

			banned := &Server{}
			for strike := 0; strike < contactStrikeLimit; strike++ {
				banned.contactRecordStrike(request, "content", now.Add(time.Duration(strike)*time.Second))
			}
			if reason, _ := banned.contactRateLimit(request, "next@example.test", false, now.Add(10*time.Second)); reason != "banned" {
				t.Fatalf("strike ban for spoofed overlay Host = %q, want banned", reason)
			}
		})
	}
}

func TestContactSpamStatePrunesExpiredIdentities(t *testing.T) {
	app := &Server{}
	now := time.Unix(1800000000, 0)
	expired := now.Add(-contactSpamWindow - time.Second)
	state := app.contactSpamStateLocked()
	state.ipAttempts["203.0.113.1"] = []time.Time{expired}
	state.emailAttempts["old@example.test"] = []time.Time{expired}
	state.strikes["203.0.113.2"] = []time.Time{expired}
	state.bans["203.0.113.3"] = now.Add(-time.Second)
	request := httptest.NewRequest(http.MethodPost, "/server/contact", nil)
	request.RemoteAddr = "203.0.113.40:43120"
	if reason, _ := app.contactRateLimit(request, "current@example.test", false, now); reason != "" {
		t.Fatalf("current request was rejected: %s", reason)
	}
	for name, values := range map[string]map[string][]time.Time{
		"ip attempts": state.ipAttempts, "email attempts": state.emailAttempts, "strikes": state.strikes,
	} {
		for key := range values {
			if strings.HasPrefix(key, "old") || key == "203.0.113.1" || key == "203.0.113.2" {
				t.Errorf("expired %s entry %q was retained", name, key)
			}
		}
	}
	if _, exists := state.bans["203.0.113.3"]; exists {
		t.Fatal("expired ban was retained")
	}
}

func TestContactMarkupRejectsAnyClosingBBCodeTag(t *testing.T) {
	app := testHandler(t)
	request := httptest.NewRequest(http.MethodPost, "https://dict.example.test/server/contact", nil)
	values := map[string]string{
		"type": "privacy", "name": "Reporter", "email": "r@example.test", "request_kind": "access",
		"subject": "Access request", "message": "[/i] hidden markup",
	}
	if reason := app.contactContentFailure(request, "privacy", values); reason != "markup" {
		t.Fatalf("closing BBCode tag rejection reason = %q, want markup", reason)
	}
}

func TestContactDuplicateCacheUsesLeastRecentlyUsedEviction(t *testing.T) {
	app := &Server{}
	state := app.contactSpamStateLocked()
	now := time.Unix(1800000000, 0)
	firstSeen := now.Add(-4 * time.Hour)
	valuesFor := func(index int) map[string]string {
		return map[string]string{
			"email": "reporter@example.test", "subject": "Report " + strconv.Itoa(index),
			"message": "Duplicate cache item " + strconv.Itoa(index),
		}
	}
	for index := 0; index < contactDuplicateMaxSize; index++ {
		state.duplicates[contactDuplicateKey(valuesFor(index))] = firstSeen.Add(time.Duration(index) * time.Second)
	}
	if !app.contactIsDuplicate(valuesFor(0), now) {
		t.Fatal("existing duplicate was not detected")
	}
	newValues := valuesFor(contactDuplicateMaxSize)
	if app.contactIsDuplicate(newValues, now.Add(time.Second)) {
		t.Fatal("new report was incorrectly marked as duplicate")
	}
	if _, exists := state.duplicates[contactDuplicateKey(valuesFor(0))]; !exists {
		t.Fatal("recently touched duplicate was evicted")
	}
	if _, exists := state.duplicates[contactDuplicateKey(valuesFor(1))]; exists {
		t.Fatal("least recently used duplicate was retained")
	}
}
