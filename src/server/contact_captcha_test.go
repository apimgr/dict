package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestVerifyCaptchaProviderSendsProofAndRequiresSuccess(t *testing.T) {
	var got url.Values
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
			t.Errorf("provider request = %s %q", r.Method, r.Header.Get("Content-Type"))
		}
		if err := r.ParseForm(); err != nil {
			t.Errorf("parse provider form: %v", err)
		}
		got = r.PostForm
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"success":true}`))
	}))
	defer provider.Close()

	verified, err := verifyCaptchaProvider(context.Background(), provider.URL, "private-secret", "provider-proof", "203.0.113.10")
	if err != nil || !verified {
		t.Fatalf("valid provider result = %t, %v", verified, err)
	}
	if got.Get("secret") != "private-secret" || got.Get("response") != "provider-proof" || got.Get("remoteip") != "203.0.113.10" {
		t.Fatalf("provider form fields = %#v", got)
	}
}

func TestVerifyCaptchaProviderFailsClosed(t *testing.T) {
	for _, test := range []struct {
		name       string
		status     int
		body       string
		wantError  bool
		wantAccept bool
	}{
		{name: "rejected", status: http.StatusOK, body: `{"success":false}`},
		{name: "unavailable", status: http.StatusBadGateway, body: `{"success":true}`, wantError: true},
		{name: "malformed", status: http.StatusOK, body: `not-json`, wantError: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(test.status)
				_, _ = w.Write([]byte(test.body))
			}))
			defer provider.Close()
			verified, err := verifyCaptchaProvider(context.Background(), provider.URL, "secret", "proof", "")
			if (err != nil) != test.wantError || verified != test.wantAccept {
				t.Fatalf("provider result = %t, %v", verified, err)
			}
		})
	}
}

func TestContactAPIProviderCarriesSimpleFallbackWithoutSecret(t *testing.T) {
	app := contactTestHandler(t)
	app.SetPageSettings(PageSettings{ContactCaptcha: "recaptcha", ContactCaptchaSiteKey: "public-site-key", ContactCaptchaSecretKey: "private-secret"})
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/contact?type=privacy", nil)
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("contact descriptor status = %d: %s", response.Code, response.Body.String())
	}
	var result struct {
		OK   bool `json:"ok"`
		Data struct {
			Captcha struct {
				Provider string `json:"provider"`
				SiteKey  string `json:"site_key"`
				Fallback struct {
					CaptchaID string `json:"captcha_id"`
					Question  string `json:"question"`
				} `json:"fallback"`
			} `json:"captcha"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if !result.OK || result.Data.Captcha.Provider != "recaptcha" || result.Data.Captcha.SiteKey != "public-site-key" || result.Data.Captcha.Fallback.CaptchaID == "" || result.Data.Captcha.Fallback.Question == "" {
		t.Fatalf("provider descriptor = %#v", result)
	}
	if strings.Contains(response.Body.String(), "private-secret") {
		t.Fatal("provider secret was exposed in API response")
	}
}

func TestContactProviderFormIncludesWidgetNoScriptFallbackAndScopedCSP(t *testing.T) {
	app := contactTestHandler(t)
	app.SetPageSettings(PageSettings{ContactCaptcha: "hcaptcha", ContactCaptchaSiteKey: "public-site-key", ContactCaptchaSecretKey: "private-secret"})
	request := httptest.NewRequest(http.MethodGet, "/server/contact?type=privacy", nil)
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("contact form status = %d: %s", response.Code, response.Body.String())
	}
	for _, expected := range []string{
		`class="h-captcha" data-sitekey="public-site-key"`,
		`https://js.hcaptcha.com/1/api.js`,
		"<noscript>", `name="captcha_id"`, `name="captcha_answer"`,
	} {
		if !strings.Contains(response.Body.String(), expected) {
			t.Errorf("provider form omitted %q", expected)
		}
	}
	policy := response.Header().Get("Content-Security-Policy")
	if !strings.Contains(policy, "https://*.hcaptcha.com") || !strings.Contains(policy, "https://hcaptcha.com") {
		t.Fatalf("provider CSP = %q", policy)
	}
}

func TestContactCaptchaUsesSimpleOnOverlayAndAddsProviderCSPOnlyOnContact(t *testing.T) {
	app := testHandler(t)
	app.SetPageSettings(PageSettings{ContactCaptcha: "hcaptcha", ContactCaptchaSiteKey: "site", ContactCaptchaSecretKey: "secret"})
	app.SetTorHealth(true, true, "healthy", "dict-example.onion", false)
	request := httptest.NewRequest(http.MethodGet, "https://dict.example.test/server/contact", nil)
	provider, _ := app.contactCaptchaProvider(request)
	if provider != "hcaptcha" {
		t.Fatalf("clearnet CAPTCHA provider = %q", provider)
	}
	policy := app.contentSecurityPolicy(request)
	for _, source := range []string{"https://hcaptcha.com", "https://*.hcaptcha.com"} {
		if !strings.Contains(policy, source) {
			t.Errorf("contact CSP omitted %q", source)
		}
	}
	request.URL.Path = "/server/about"
	if strings.Contains(app.contentSecurityPolicy(request), "hcaptcha.com") {
		t.Fatal("provider CSP was added to an unrelated page")
	}
	request.Host = "dict-example.onion"
	provider, _ = app.contactCaptchaProvider(request)
	if provider != "simple" {
		t.Fatalf("overlay CAPTCHA provider = %q, want simple", provider)
	}
}
