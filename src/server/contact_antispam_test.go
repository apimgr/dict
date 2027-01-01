package server

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"
)

func TestContactSpamIdentityMapsStayBounded(t *testing.T) {
	attempts := make(map[string][]time.Time, contactSpamIdentityLimit)
	bans := make(map[string]time.Time, contactSpamIdentityLimit)
	now := time.Unix(1800000000, 0)
	for index := 0; index < contactSpamIdentityLimit; index++ {
		key := strconv.Itoa(index)
		attempts[key] = []time.Time{now}
		bans[key] = now.Add(contactBanDuration)
	}
	contactSetBoundedAttempts(attempts, "new-attempt", []time.Time{now})
	contactSetBoundedBan(bans, "new-ban", now.Add(contactBanDuration))
	if len(attempts) != contactSpamIdentityLimit || len(bans) != contactSpamIdentityLimit {
		t.Fatalf("contact identity map sizes = (%d, %d), want (%d, %d)", len(attempts), len(bans), contactSpamIdentityLimit, contactSpamIdentityLimit)
	}
	if _, exists := attempts["new-attempt"]; !exists {
		t.Fatal("new attempt identity was not retained")
	}
	if _, exists := bans["new-ban"]; !exists {
		t.Fatal("new ban identity was not retained")
	}
}

func TestContactTorRequestsSkipPerIPLimitsAndStrikes(t *testing.T) {
	app := contactTestHandler(t)
	now := time.Unix(1800000000, 0)
	var limited string
	for index := 0; index < contactIPLimit+1; index++ {
		request := httptest.NewRequest(http.MethodPost, "http://exampleabcdefghijklmnop.onion/server/contact", nil)
		request.RemoteAddr = "127.0.0.1:9050"
		TorBackendHandler(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			limited, _ = app.contactRateLimit(r, fmt.Sprintf("reporter-%d@example.test", index), true, now.Add(time.Duration(index)*time.Second))
		})).ServeHTTP(httptest.NewRecorder(), request)
		if limited != "" {
			t.Fatalf("Tor submission %d was limited by IP: %q", index+1, limited)
		}
	}
	if len(app.contactSpam.ipAttempts) != 0 {
		t.Fatalf("Tor requests created per-IP attempts: %#v", app.contactSpam.ipAttempts)
	}
	if len(app.contactSpam.emailAttempts) != contactIPLimit+1 {
		t.Fatalf("Tor requests recorded %d email attempts, want %d", len(app.contactSpam.emailAttempts), contactIPLimit+1)
	}
	for strike := 0; strike < contactStrikeLimit; strike++ {
		request := httptest.NewRequest(http.MethodPost, "http://exampleabcdefghijklmnop.onion/server/contact", nil)
		request.RemoteAddr = "127.0.0.1:9050"
		TorBackendHandler(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			app.contactRecordStrike(r, "captcha", now.Add(time.Duration(strike)*time.Second))
		})).ServeHTTP(httptest.NewRecorder(), request)
	}
	if len(app.contactSpam.strikes) != 0 || len(app.contactSpam.bans) != 0 {
		t.Fatalf("Tor requests accumulated per-IP strikes or bans: strikes=%#v bans=%#v", app.contactSpam.strikes, app.contactSpam.bans)
	}
}

func TestContactTorRequestsStillEnforcePerEmailLimit(t *testing.T) {
	app := contactTestHandler(t)
	now := time.Unix(1800000000, 0)
	for attempt := 0; attempt < contactEmailLimit; attempt++ {
		request := httptest.NewRequest(http.MethodPost, "http://exampleabcdefghijklmnop.onion/server/contact", nil)
		request.RemoteAddr = "127.0.0.1:9050"
		TorBackendHandler(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			if reason, _ := app.contactRateLimit(r, "reporter@example.test", true, now.Add(time.Duration(attempt)*time.Second)); reason != "" {
				t.Errorf("Tor email attempt %d returned limit %q", attempt+1, reason)
			}
		})).ServeHTTP(httptest.NewRecorder(), request)
	}
	request := httptest.NewRequest(http.MethodPost, "http://exampleabcdefghijklmnop.onion/server/contact", nil)
	request.RemoteAddr = "127.0.0.1:9050"
	var reason string
	TorBackendHandler(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		reason, _ = app.contactRateLimit(r, "reporter@example.test", false, now.Add(10*time.Second))
	})).ServeHTTP(httptest.NewRecorder(), request)
	if reason != "rate_email" {
		t.Fatalf("fourth Tor request for one email returned %q, want rate_email", reason)
	}
}
