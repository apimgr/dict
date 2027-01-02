package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestContactAPIFieldsMatchEachReportType(t *testing.T) {
	tests := []struct {
		formType string
		want     []string
	}{
		{formType: "abuse", want: []string{"name", "email", "reported_url", "reason", "subject", "message", "captcha"}},
		{formType: "dmca", want: []string{"name", "email", "reported_url", "copyrighted_work", "good_faith", "accuracy", "signature", "subject", "message", "captcha"}},
		{formType: "privacy", want: []string{"name", "email", "request_kind", "subject", "message", "captcha"}},
		{formType: "security", want: []string{"name", "email", "researcher_gpg", "component", "component_other", "affected_endpoint", "severity", "summary", "steps", "impact", "suggested_fix", "cve_requested", "disclosure_days", "credit_preference", "credit_handle", "coordinated_disclosure", "captcha"}},
		{formType: "unknown", want: []string{}},
	}
	for _, test := range tests {
		t.Run(test.formType, func(t *testing.T) {
			fields := contactAPIFields(map[string]string{}, "en", test.formType)
			got := make([]string, len(fields))
			for index, field := range fields {
				got[index] = field.Name
			}
			if !reflect.DeepEqual(got, test.want) {
				t.Fatalf("field names = %#v, want %#v", got, test.want)
			}
			if test.formType == "abuse" || test.formType == "dmca" {
				if fields[2].Required || fields[2].RequiredWhen == nil || fields[2].RequiredWhen.Field != "type" || !reflect.DeepEqual(fields[2].RequiredWhen.In, []string{"abuse", "dmca"}) {
					t.Fatalf("reported URL requirement = %#v", fields[2])
				}
				if fields[2].MaxLength == nil || *fields[2].MaxLength != 2048 || fields[2].MaxLengthWhen != nil {
					t.Fatalf("reported URL length descriptor = %#v", fields[2])
				}
			}
			if test.formType == "security" {
				if fields[2].MaxLength == nil || *fields[2].MaxLength != 16384 || len(fields[2].MaxLengthWhen) != 1 || fields[2].MaxLengthWhen[0] != (contactMaxLengthWhen{Prefix: "https://", MaxLength: 2048}) {
					t.Fatalf("researcher GPG descriptor = %#v", fields[2])
				}
				if fields[4].Required || fields[4].RequiredWhen == nil || fields[4].RequiredWhen.Field != "component" || fields[4].RequiredWhen.Equals != "other" {
					t.Fatalf("component detail conditional descriptor = %#v", fields[4])
				}
				if fields[14].Required || fields[14].RequiredWhen == nil || fields[14].RequiredWhen.Field != "credit_preference" || fields[14].RequiredWhen.Equals != "handle" {
					t.Fatalf("credit handle conditional descriptor = %#v", fields[14])
				}
			}
			for _, field := range fields {
				if field.MaxLength == nil && (field.RequiredWhen != nil || field.MaxLengthWhen != nil) {
					t.Fatalf("field has conditional rules without a maximum: %#v", field)
				}
			}
		})
	}
}

func TestContactAPIFieldDescriptorKeepsNullableRules(t *testing.T) {
	fields := contactAPIFields(map[string]string{}, "en", "dmca")
	var message contactAPIField
	for _, field := range fields {
		if field.Name == "good_faith" {
			message = field
			break
		}
	}
	encoded, err := json.Marshal(message)
	if err != nil {
		t.Fatal(err)
	}
	var descriptor map[string]any
	if err := json.Unmarshal(encoded, &descriptor); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"max_length", "required_when", "max_length_when"} {
		value, ok := descriptor[key]
		if !ok || value != nil {
			t.Fatalf("%s = %#v (present %t), want explicit null: %s", key, value, ok, encoded)
		}
	}
}

func TestContactAPIProvidesFreshSingleUseFormAndCaptchaTokens(t *testing.T) {
	app := contactTestHandler(t)
	handler := app.Handler()
	var first contactAPIResponse
	for attempt := 0; attempt < 2; attempt++ {
		request := httptest.NewRequest(http.MethodGet, "/api/v1/server/contact?type=abuse", nil)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("contact API status = %d: %s", response.Code, response.Body.String())
		}
		var current contactAPIResponse
		if err := json.Unmarshal(response.Body.Bytes(), &current); err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(response.Body.Bytes(), []byte(`"captcha_id"`)) {
			t.Fatal("contact CAPTCHA descriptor omitted captcha_id")
		}
		if !current.OK || current.Data.FormToken == "" || current.Data.Captcha.CaptchaID == "" || current.Data.Captcha.Question == "" {
			t.Fatalf("contact API omitted its form or captcha descriptor: %#v", current)
		}
		if current.Data.Captcha.Provider != "simple" || len(current.Data.Fields) != 7 {
			t.Fatalf("contact API fields or captcha = %#v", current.Data)
		}
		if attempt == 0 {
			first = current
			continue
		}
		if current.Data.FormToken == first.Data.FormToken || current.Data.Captcha.CaptchaID == first.Data.Captcha.CaptchaID {
			t.Fatal("a repeated contact GET reused single-use values")
		}
	}
}

func TestContactAPIUsesSecurityModeOnlyForValidSecurityID(t *testing.T) {
	app := contactTestHandler(t)
	securityID := app.securityID(time.Now())
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/contact?security_id="+securityID, nil)
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("security contact API status = %d: %s", response.Code, response.Body.String())
	}
	var result contactAPIResponse
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if !result.OK || result.Data.Type != "security" || !reflect.DeepEqual(result.Data.Types, []string{"security"}) {
		t.Fatalf("valid security ID did not select security mode: %#v", result.Data)
	}
	if bytes.Contains(response.Body.Bytes(), []byte(securityID)) {
		t.Fatal("security API echoed the security ID in its response body")
	}
	invalidRequest := httptest.NewRequest(http.MethodGet, "/api/v1/server/contact?security_id=invalid", nil)
	invalidResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(invalidResponse, invalidRequest)
	var fallback contactAPIResponse
	if err := json.Unmarshal(invalidResponse.Body.Bytes(), &fallback); err != nil {
		t.Fatal(err)
	}
	if fallback.Data.Type != "" || !reflect.DeepEqual(fallback.Data.Types, []string{"abuse", "dmca", "privacy"}) {
		t.Fatalf("invalid security ID did not fall back to ordinary report mode: %#v", fallback.Data)
	}
}

func TestContactOpenAPIDocumentsSecurityIDMode(t *testing.T) {
	document := testHandler(t).openapiDocument()
	paths := document["paths"].(map[string]interface{})
	operation := paths["/api/v1/server/contact"].(map[string]interface{})["get"].(map[string]interface{})
	parameters := operation["parameters"].([]map[string]interface{})
	for _, candidate := range parameters {
		if candidate["name"] != "security_id" {
			continue
		}
		if candidate["in"] != "query" || candidate["required"] != false || !strings.Contains(candidate["description"].(string), "valid ID selects the security form") {
			t.Fatalf("security_id parameter is incomplete: %#v", candidate)
		}
		return
	}
	t.Fatal("contact GET OpenAPI operation omits security_id")
}

func TestContactOpenAPIRetryAfterMatchesHTTPHeaderWireType(t *testing.T) {
	document := testHandler(t).openapiDocument()
	paths := document["paths"].(map[string]interface{})
	operation := paths["/api/v1/server/contact"].(map[string]interface{})["post"].(map[string]interface{})
	response := operation["responses"].(map[string]interface{})["429"].(map[string]interface{})
	header := response["headers"].(map[string]interface{})["Retry-After"].(map[string]interface{})
	schema := header["schema"].(map[string]interface{})
	if schema["type"] != "string" || schema["pattern"] != "^[1-9][0-9]*$" {
		t.Fatalf("contact Retry-After OpenAPI schema = %#v, want positive integer seconds encoded as an HTTP string", schema)
	}
}

func TestContactOpenAPISeparatesShapeAndValidationErrors(t *testing.T) {
	document := testHandler(t).openapiDocument()
	paths := document["paths"].(map[string]interface{})
	operation := paths["/api/v1/server/contact"].(map[string]interface{})["post"].(map[string]interface{})
	responses := operation["responses"].(map[string]interface{})
	if responses["400"] == nil || responses["413"] == nil || responses["422"] == nil {
		t.Fatalf("contact POST error statuses = %#v, want 400, 413, and 422", responses)
	}
	validation := responses["422"].(map[string]interface{})
	if !strings.Contains(validation["description"].(string), "unconfirmed review") {
		t.Fatalf("contact 422 response description = %#v", validation["description"])
	}
}

func TestContactPageShowsSecurityFieldsOnlyForValidSecurityID(t *testing.T) {
	app := contactTestHandler(t)
	securityID := app.securityID(time.Now())
	request := httptest.NewRequest(http.MethodGet, "/server/contact?security_id="+securityID, nil)
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("security contact page status = %d: %s", response.Code, response.Body.String())
	}
	page := response.Body.String()
	for _, expected := range []string{`value="security"`, `name="security_id" value="` + securityID + `"`, `name="researcher_gpg"`, `name="coordinated_disclosure"`, `name="component_other"`, `data-required-when-field="component" data-required-when-equals="other"`, `data-required-when-field="credit_preference" data-required-when-equals="handle"`, `data-max-length-when-prefix="https://" data-max-length-when-limit="2048"`} {
		if !strings.Contains(page, expected) {
			t.Errorf("security contact form omitted %q", expected)
		}
	}
	if strings.Contains(page, `name="message"`) || strings.Contains(page, `name="subject"`) {
		t.Fatal("security mode displayed ordinary report fields")
	}
	invalidRequest := httptest.NewRequest(http.MethodGet, "/server/contact?security_id=invalid", nil)
	invalidResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(invalidResponse, invalidRequest)
	if invalidResponse.Code != http.StatusOK || strings.Contains(invalidResponse.Body.String(), `name="security_id"`) || strings.Contains(invalidResponse.Body.String(), `value="security"`) {
		t.Fatalf("invalid security ID did not render the ordinary chooser: status=%d", invalidResponse.Code)
	}
}

func TestContactAPIEditReturnsFreshDescriptor(t *testing.T) {
	app := contactTestHandler(t)
	payload := map[string]string{
		"type": "abuse", "step": "edit", "form_token": "stale-token",
		"name": "Reporter", "email": "reporter@example.test",
		"reported_url": "https://dict.example.test/server/about", "reason": "other",
		"subject": "Report", "message": "Please review this page.",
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
		t.Fatalf("contact edit status = %d: %s", response.Code, response.Body.String())
	}
	var descriptor contactAPIResponse
	if err := json.Unmarshal(response.Body.Bytes(), &descriptor); err != nil {
		t.Fatal(err)
	}
	if !descriptor.OK || descriptor.Data.Type != "abuse" || descriptor.Data.FormToken == "" || descriptor.Data.Captcha.CaptchaID == "" {
		t.Fatalf("contact edit did not return a fresh descriptor: %#v", descriptor)
	}
	if bytes.Contains(response.Body.Bytes(), []byte("stale-token")) || bytes.Contains(response.Body.Bytes(), []byte("reporter@example.test")) {
		t.Fatal("contact edit response echoed stale form values")
	}
}

func TestContactAPIInvalidFormTokenReturnsFreshDescriptor(t *testing.T) {
	app := contactTestHandler(t)
	payload := map[string]string{
		"type": "abuse", "form_token": "invalid-token", "captcha_id": "captcha-id",
		"captcha_answer": "answer", "name": "Reporter", "email": "reporter@example.test",
		"reported_url": "https://dict.example.test/server/about", "reason": "other",
		"subject": "Report", "message": "Please review this page.",
	}
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/contact?lang=fr", bytes.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid contact token status = %d: %s", response.Code, response.Body.String())
	}
	var envelope struct {
		OK      bool   `json:"ok"`
		Message string `json:"message"`
		Details struct {
			Field     string            `json:"field"`
			FormToken string            `json:"form_token"`
			Captcha   contactAPICaptcha `json:"captcha"`
		} `json:"details"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	if envelope.OK || envelope.Message != "Veuillez patienter un instant avant de réessayer." || envelope.Details.Field != "form_token" || envelope.Details.FormToken == "" || envelope.Details.Captcha.CaptchaID == "" {
		t.Fatalf("invalid contact token response omitted replacement values: %#v", envelope)
	}
}

func TestContactAPIMissingRequiredFieldReturns422AndFreshDescriptor(t *testing.T) {
	app := contactTestHandler(t)
	payload := map[string]string{
		"type": "abuse", "step": "submit", "form_token": "form-token",
		"captcha_id": "captcha-id", "captcha_answer": "answer", "email": "reporter@example.test",
		"reported_url": "https://dict.example.test/server/about", "reason": "other",
		"subject": "Report", "message": "Please review this page.",
	}
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/contact", bytes.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	var envelope struct {
		Error   string `json:"error"`
		Details struct {
			Field     string `json:"field"`
			FormToken string `json:"form_token"`
		} `json:"details"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusUnprocessableEntity || envelope.Error != "VALIDATION_FAILED" || envelope.Details.Field != "name" || envelope.Details.FormToken == "" {
		t.Fatalf("missing-name contact response = %d %#v: %s", response.Code, envelope, response.Body.String())
	}
}

func TestContactAPIInvalidReviewTokenReturnsFreshReviewToken(t *testing.T) {
	app := contactTestHandler(t)
	payload := map[string]any{
		"type": "abuse", "step": "confirm", "form_token": "form-token", "name": "Reporter",
		"email": "reporter@example.test", "reported_url": "https://dict.example.test/server/about",
		"reason": "other", "subject": "Report", "message": "A report body",
		"confirmed": true, "review_token": "invalid-token",
	}
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/contact", bytes.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	var envelope struct {
		Error   string `json:"error"`
		Details struct {
			Field       string `json:"field"`
			ReviewToken string `json:"review_token"`
		} `json:"details"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusUnprocessableEntity || envelope.Error != "VALIDATION_FAILED" || envelope.Details.Field != "review_token" || envelope.Details.ReviewToken == "" || envelope.Details.ReviewToken == "invalid-token" {
		t.Fatalf("invalid-review-token contact response = %d %#v: %s", response.Code, envelope, response.Body.String())
	}
}

func TestContactAPIOversizedBodyReturnsContentTooLarge(t *testing.T) {
	app := contactTestHandler(t)
	body := "{" + strings.Repeat(" ", contactRequestLimit)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/contact", strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusRequestEntityTooLarge || !strings.Contains(response.Body.String(), `"error":"CONTENT_TOO_LARGE"`) {
		t.Fatalf("oversized contact body = %d: %s", response.Code, response.Body.String())
	}
}
