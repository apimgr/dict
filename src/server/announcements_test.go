package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestDismissAnnouncementAppendsCookieAndRedirectsLocally(t *testing.T) {
	app := testHandler(t)
	csrf := signedCSRFToken([]byte(strings.Repeat("k", 32)), []byte(strings.Repeat("n", 32)))
	request := httptest.NewRequest(http.MethodPost, "/server/announcements/dismiss", strings.NewReader(url.Values{
		"csrf_token": {csrf}, "id": {"maintenance-2026-12"}, "return_to": {"/server/privacy?lang=en"},
	}.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", "http://example.test")
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Host = "example.test"
	request.AddCookie(&http.Cookie{Name: csrfCookieName(request), Value: csrf})
	request.AddCookie(&http.Cookie{Name: "dismissed_announcements", Value: "prior"})
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/privacy?lang=en" {
		t.Fatalf("dismiss response = %d, Location %q: %s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == "dismissed_announcements" {
			if cookie.Value != "prior,maintenance-2026-12" || !cookie.HttpOnly || cookie.SameSite != http.SameSiteLaxMode {
				t.Fatalf("dismissed announcements cookie = %#v", cookie)
			}
			return
		}
	}
	t.Fatal("dismissed announcements cookie was not set")
}

func TestDismissAnnouncementRejectsCSRFAndExternalRedirect(t *testing.T) {
	app := testHandler(t)
	for _, test := range []struct {
		name       string
		csrf       string
		returnTo   string
		wantStatus int
		wantPath   string
	}{
		{name: "invalid csrf", csrf: strings.Repeat("b", 64), returnTo: "/server/privacy", wantStatus: http.StatusForbidden},
		{name: "external redirect", csrf: signedCSRFToken([]byte(strings.Repeat("k", 32)), []byte(strings.Repeat("n", 32))), returnTo: "//evil.example/path", wantStatus: http.StatusSeeOther, wantPath: "/"},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "/server/announcements/dismiss", strings.NewReader(url.Values{
				"csrf_token": {test.csrf}, "id": {"notice"}, "return_to": {test.returnTo},
			}.Encode()))
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			request.Header.Set("Origin", "http://example.test")
			request.Header.Set("Sec-Fetch-Site", "same-origin")
			request.Host = "example.test"
			request.AddCookie(&http.Cookie{Name: csrfCookieName(request), Value: signedCSRFToken([]byte(strings.Repeat("k", 32)), []byte(strings.Repeat("n", 32)))})
			response := httptest.NewRecorder()
			app.Handler().ServeHTTP(response, request)
			if response.Code != test.wantStatus {
				t.Fatalf("dismiss status = %d, want %d: %s", response.Code, test.wantStatus, response.Body.String())
			}
			if test.wantPath != "" && response.Header().Get("Location") != test.wantPath {
				t.Fatalf("redirect location = %q, want %q", response.Header().Get("Location"), test.wantPath)
			}
		})
	}
}
