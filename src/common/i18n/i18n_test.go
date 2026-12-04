package i18n

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRequiredLocalesHaveCompleteMessageParity(t *testing.T) {
	if len(Supported()) != 6 {
		t.Fatalf("supported locales = %d, want 6", len(Supported()))
	}
	for _, code := range []string{"en", "es", "fr", "ar", "de", "it"} {
		locale, ok := registry[code]
		if !ok || len(locale.Messages) != len(registry["en"].Messages) {
			t.Errorf("locale %s is missing or incomplete", code)
		}
	}
}

func TestResolveQueryCookieAndHeader(t *testing.T) {
	request := httptest.NewRequest("GET", "/?lang=ar", nil)
	if got := Resolve(request).Meta.Language; got != "ar" {
		t.Fatalf("query locale = %s", got)
	}
	request = httptest.NewRequest("GET", "/", nil)
	request.AddCookie(&http.Cookie{Name: "lang", Value: "fr"})
	request.Header.Set("Accept-Language", "es;q=0.6,de-DE;q=0.9")
	if got := Resolve(request).Meta.Language; got != "fr" {
		t.Fatalf("cookie locale = %s", got)
	}
	request = httptest.NewRequest("GET", "/", nil)
	request.Header.Set("Accept-Language", "es;q=0.6,de-DE;q=0.9")
	if got := Resolve(request).Meta.Language; got != "de" {
		t.Fatalf("header locale = %s", got)
	}
}
