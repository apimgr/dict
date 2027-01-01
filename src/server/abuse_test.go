package server

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"testing"
	"time"
)

func TestRequestFloodCountsRequestsRejectedByRateLimit(t *testing.T) {
	app := &Server{}
	app.SetRateLimitSettings(RateLimitSettings{
		ReadRequests: 1, ReadWindow: time.Minute,
		WriteRequests: 1, WriteWindow: time.Minute,
		HealthRequests: 1, HealthWindow: time.Minute,
		GlobalBurst: 100,
	}, "request-flood-secret")
	handler := app.ipBlockMiddleware(app.rateLimitMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})))
	for count := 1; count <= 11; count++ {
		request := httptest.NewRequest(http.MethodGet, "/api/v1/definitions", nil)
		request.RemoteAddr = "198.51.100.44:43210"
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if count == 1 && response.Code != http.StatusNoContent {
			t.Fatalf("first request status = %d, want 204", response.Code)
		}
		if count > 1 && response.Code != http.StatusTooManyRequests {
			t.Fatalf("request %d status = %d, want 429", count, response.Code)
		}
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/definitions", nil)
	request.RemoteAddr = "198.51.100.44:43210"
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("request after flood status = %d, want 403", response.Code)
	}
}

func TestAPIAbuseThrottleIsTokenScopedAndDoesNotBlockSharedIP(t *testing.T) {
	app := &Server{}
	settings := RateLimitSettings{ReadRequests: 1, ReadWindow: time.Minute, WriteRequests: 1, WriteWindow: time.Minute, HealthRequests: 1, HealthWindow: time.Minute, GlobalBurst: 100}
	app.SetRateLimitSettings(settings, "api-abuse-secret")
	now := time.Now()
	tokenHash := hashAbuseToken("own_secret")
	for count := 0; count < 11; count++ {
		app.detectAbuse(nil, settings, "198.51.100."+strconv.Itoa(count+1), "read", tokenHash, now)
	}
	if retry := app.activeTokenThrottle(tokenHash, now); retry <= 0 || retry > 15*time.Minute {
		t.Fatalf("token throttle duration = %s, want between 0 and 15m", retry)
	}
	if retry := app.activeTokenThrottle(hashAbuseToken("own_other"), now); retry != 0 {
		t.Fatalf("unrelated token throttle duration = %s, want 0", retry)
	}
	if _, blocked := app.matchingIPBlock(netip.MustParseAddr("198.51.100.1"), now); blocked {
		t.Fatal("token-scoped API abuse blocked the shared IP")
	}
}

func TestAllowlistedIPBypassesRateLimitingAndAbuseDetectionButAuthStillApplies(t *testing.T) {
	app := &Server{}
	app.SetRateLimitSettings(RateLimitSettings{ReadRequests: 1, ReadWindow: time.Minute, WriteRequests: 1, WriteWindow: time.Minute, HealthRequests: 1, HealthWindow: time.Minute, GlobalBurst: 1}, "allowlist-secret")
	app.SetSecurityIPEntries([]SecurityIPEntry{{Prefix: netip.MustParsePrefix("198.51.100.8/32")}}, nil)
	handler := app.ipBlockMiddleware(app.rateLimitMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !IsAllowlisted(r.Context()) {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		if app.validOperatorBearerToken(r) {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})))
	for count := 0; count < 20; count++ {
		request := httptest.NewRequest(http.MethodGet, "/api/v1/definitions", nil)
		request.RemoteAddr = "198.51.100.8:43210"
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusNoContent {
			t.Fatalf("allowlisted request %d status = %d, want 204", count+1, response.Code)
		}
	}
	if len(app.abuseWindows) != 0 {
		t.Fatalf("allowlisted requests recorded %d abuse counters, want 0", len(app.abuseWindows))
	}
}

func TestPermanentConfigBlockUsesAllowlistPrecedence(t *testing.T) {
	app := &Server{}
	app.SetSecurityIPEntries(nil, []SecurityIPEntry{{Prefix: netip.MustParsePrefix("198.51.100.0/24"), Description: "blocked range"}})
	handler := app.ipBlockMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.RemoteAddr = "198.51.100.8:43210"
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("permanent config block status = %d, want 403", response.Code)
	}
	app.SetSecurityIPEntries([]SecurityIPEntry{{Prefix: netip.MustParsePrefix("198.51.100.8/32")}}, []SecurityIPEntry{{Prefix: netip.MustParsePrefix("198.51.100.0/24"), Description: "blocked range"}})
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent {
		t.Fatalf("allowlist precedence status = %d, want 204", response.Code)
	}
}

func TestAbuseWindowStatePrunesExpiredIdentitiesAndEvictsOldestAtCapacity(t *testing.T) {
	app := &Server{}
	now := time.Now()
	for index := 0; index < maxAbuseWindows+1; index++ {
		app.recordAbuseRequest("identity:"+strconv.Itoa(index), now)
	}
	if len(app.abuseWindows) != maxAbuseWindows {
		t.Fatalf("abuse window identity count = %d, want cap %d", len(app.abuseWindows), maxAbuseWindows)
	}
	if _, exists := app.abuseWindows["identity:0"]; exists {
		t.Fatal("least-recently-used abuse identity was not evicted at capacity")
	}
	if count := app.recordAbuseRequest("identity:"+strconv.Itoa(maxAbuseWindows), now); count != 2 {
		t.Fatalf("new identity request count = %d, want 2", count)
	}
	app.recordAbuseRequest("identity:after-expiry", now.Add(abuseWindowDuration+abusePruneInterval))
	if len(app.abuseWindows) != 1 {
		t.Fatalf("abuse window identity count after expiry = %d, want 1", len(app.abuseWindows))
	}
}

func TestAbuseWindowPruningPreservesActiveLRUEntries(t *testing.T) {
	app := &Server{}
	now := time.Now()
	if count := app.recordAbuseRequest("identity:active", now); count != 1 {
		t.Fatalf("initial abuse window count = %d, want 1", count)
	}
	if count := app.recordAbuseRequest("identity:active", now.Add(abusePruneInterval)); count != 2 {
		t.Fatalf("abuse window count after prune = %d, want 2", count)
	}
	if window := app.abuseWindows["identity:active"]; window.element == nil {
		t.Fatal("active abuse window lost its LRU element during pruning")
	}
}
