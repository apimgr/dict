package server

import (
	"fmt"
	"net/http"
	"time"

	"github.com/apimgr/dict/src/common/i18n"
)

type contactAPIField struct {
	Name          string                 `json:"name"`
	Label         string                 `json:"label"`
	Type          string                 `json:"type"`
	Required      bool                   `json:"required"`
	MaxLength     *int                   `json:"max_length"`
	RequiredWhen  *contactRequiredWhen   `json:"required_when"`
	MaxLengthWhen []contactMaxLengthWhen `json:"max_length_when"`
	Options       []string               `json:"options,omitempty"`
}

type contactRequiredWhen struct {
	Field  string   `json:"field"`
	Equals string   `json:"equals,omitempty"`
	In     []string `json:"in,omitempty"`
}

type contactMaxLengthWhen struct {
	Prefix    string `json:"prefix"`
	MaxLength int    `json:"max_length"`
}

type contactAPIRequest struct {
	Lang       string `json:"lang,omitempty"`
	Type       string `json:"type,omitempty"`
	SecurityID string `json:"security_id,omitempty"`
}

type contactAPICaptcha struct {
	Provider      string                     `json:"provider"`
	SiteKey       string                     `json:"site_key,omitempty"`
	ResponseField string                     `json:"response_field,omitempty"`
	CaptchaID     string                     `json:"captcha_id,omitempty"`
	Question      string                     `json:"question,omitempty"`
	Fallback      *contactAPICaptchaFallback `json:"fallback,omitempty"`
}

type contactAPICaptchaFallback struct {
	CaptchaID string `json:"captcha_id"`
	Question  string `json:"question"`
}

type contactAPIData struct {
	Type        string            `json:"type,omitempty"`
	Fields      []contactAPIField `json:"fields"`
	Captcha     contactAPICaptcha `json:"captcha"`
	FormToken   string            `json:"form_token"`
	Types       []string          `json:"types"`
	SecurityURL string            `json:"security_url"`
	AbuseEmail  string            `json:"abuse_email"`
}

type contactAPIResponse struct {
	OK   bool           `json:"ok"`
	Data contactAPIData `json:"data"`
}

func (s *Server) contactAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	_, securityMode := s.requestSecurityID(r)
	if s.currentPageSettings().ContactDisabled {
		apiError(w, r, http.StatusNotFound, "error.unknown_page")
		return
	}
	formType := normalizedContactType(r.URL.Query().Get("type"))
	if securityMode {
		formType = "security"
	}
	data, err := s.contactAPIDescriptor(r, formType)
	if err != nil {
		apiError(w, r, http.StatusServiceUnavailable, "error.unavailable")
		return
	}
	writeJSON(w, http.StatusOK, contactAPIResponse{OK: true, Data: data})
}

func (s *Server) contactAPIDescriptor(r *http.Request, formType string) (contactAPIData, error) {
	token, ok := s.issueContactFormToken(time.Now())
	if !ok {
		return contactAPIData{}, fmt.Errorf("issue contact form token")
	}
	descriptor, err := s.issueSimpleCaptcha(r.Context(), i18n.Resolve(r).Meta.Language)
	if err != nil {
		return contactAPIData{}, err
	}
	types := []string{"abuse", "dmca", "privacy"}
	if formType == "security" {
		types = []string{"security"}
	}
	locale := i18n.Resolve(r)
	fields := contactAPIFields(locale.Messages, locale.Meta.Language, formType)
	settings := s.currentPageSettings()
	captcha := contactAPICaptcha{Provider: "simple", CaptchaID: descriptor.ID, Question: descriptor.Question}
	if provider, siteKey := s.contactCaptchaProvider(r); provider != "simple" {
		captcha = contactAPICaptcha{
			Provider: provider, SiteKey: siteKey, ResponseField: "captcha_response",
			Fallback: &contactAPICaptchaFallback{CaptchaID: descriptor.ID, Question: descriptor.Question},
		}
	}
	return contactAPIData{
		Type:        formType,
		Fields:      fields,
		Captcha:     captcha,
		FormToken:   token,
		Types:       types,
		SecurityURL: s.BuildURL(r, "/server/security"),
		AbuseEmail:  publicAbuseEmail(settings),
	}, nil
}

func (s *Server) contactAPIValidationError(w http.ResponseWriter, r *http.Request, formType, field, messageKey string) {
	descriptor, err := s.contactAPIDescriptor(r, formType)
	if err != nil {
		apiError(w, r, http.StatusServiceUnavailable, "error.unavailable")
		return
	}
	writeJSON(w, http.StatusUnprocessableEntity, map[string]any{
		"ok": false, "error": "VALIDATION_FAILED", "message": i18nText(r, messageKey),
		"details": map[string]any{"field": field, "form_token": descriptor.FormToken, "captcha": descriptor.Captcha},
	})
}

func contactAPIFields(messages map[string]string, language, formType string) []contactAPIField {
	fields := contactFieldsForType(formType, "", messages, language)
	if len(fields) == 0 {
		return []contactAPIField{}
	}
	apiFields := make([]contactAPIField, 0, len(fields)+1)
	for _, field := range fields {
		var maxLength *int
		if field.MaxLength > 0 {
			value := field.MaxLength
			maxLength = &value
		}
		apiField := contactAPIField{
			Name: field.Name, Label: field.Label, Type: field.Type, Required: field.Required, MaxLength: maxLength,
			RequiredWhen: field.RequiredWhen, MaxLengthWhen: field.MaxLengthWhen,
		}
		for _, option := range field.Options {
			apiField.Options = append(apiField.Options, option.Value)
		}
		if field.Name == "reported_url" {
			apiField.Required = false
			apiField.RequiredWhen = &contactRequiredWhen{Field: "type", In: []string{"abuse", "dmca"}}
		}
		apiFields = append(apiFields, apiField)
	}
	label := messages["contact.captcha.heading"]
	if label == "" {
		label = "captcha"
	}
	apiFields = append(apiFields, contactAPIField{Name: "captcha", Label: label, Type: "captcha", Required: true})
	return apiFields
}
