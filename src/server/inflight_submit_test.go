package server

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestSubmissionGuardReplaysConcurrentAndRecentDuplicateForms(t *testing.T) {
	app := &Server{}
	guard := newSubmissionGuard(time.Second)
	var calls atomic.Int32
	started := make(chan struct{})
	release := make(chan struct{})
	handler := guard.middleware(app, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read original form body: %v", err)
		}
		close(started)
		<-release
		w.Header().Set("X-Submission", "first")
		w.WriteHeader(http.StatusSeeOther)
		_, _ = w.Write(append([]byte("saved:"), body...))
	}))
	newRequest := func() *http.Request {
		request := httptest.NewRequest(http.MethodPost, "/server/preferences", strings.NewReader("action=save&theme=dark"))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.RemoteAddr = "192.0.2.20:43000"
		return request
	}
	responses := make(chan *httptest.ResponseRecorder, 2)
	go func() {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, newRequest())
		responses <- response
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("first form submission did not start")
	}
	go func() {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, newRequest())
		responses <- response
	}()
	deadline := time.Now().Add(time.Second)
	for {
		guard.mu.Lock()
		waiting := false
		for _, entry := range guard.entries {
			waiting = entry.waiters > 0
		}
		guard.mu.Unlock()
		if waiting {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("duplicate form did not wait for the active submission")
		}
		time.Sleep(time.Millisecond)
	}
	close(release)
	first, second := <-responses, <-responses
	for _, response := range []*httptest.ResponseRecorder{first, second} {
		if response.Code != http.StatusSeeOther || response.Header().Get("X-Submission") != "first" || response.Body.String() != "saved:action=save&theme=dark" {
			t.Errorf("duplicate form response = %d %#v %q", response.Code, response.Header(), response.Body.String())
		}
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("identical submissions ran %d times, want one", got)
	}
	recent := httptest.NewRecorder()
	handler.ServeHTTP(recent, newRequest())
	if got := calls.Load(); got != 1 || recent.Body.String() != first.Body.String() {
		t.Fatalf("recent duplicate ran action again or changed response: calls=%d body=%q", got, recent.Body.String())
	}
}

func TestSubmissionGuardSeparatesRequestBodiesAndIdentities(t *testing.T) {
	app := &Server{}
	guard := newSubmissionGuard(time.Second)
	var calls atomic.Int32
	handler := guard.middleware(app, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusNoContent)
	}))
	request := func(body, remote string) *http.Request {
		result := httptest.NewRequest(http.MethodPost, "/server/preferences", strings.NewReader(body))
		result.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		result.RemoteAddr = remote
		return result
	}
	for _, item := range []struct{ body, remote string }{
		{"action=save", "192.0.2.1:40000"},
		{"action=reset", "192.0.2.1:40000"},
		{"action=save", "192.0.2.2:40000"},
	} {
		handler.ServeHTTP(httptest.NewRecorder(), request(item.body, item.remote))
	}
	if got := calls.Load(); got != 3 {
		t.Fatalf("distinct body or client requests ran %d times, want three", got)
	}
}

func TestSubmissionGuardExpiresResultsAndSkipsNonFormPosts(t *testing.T) {
	app := &Server{}
	guard := newSubmissionGuard(20 * time.Millisecond)
	var calls atomic.Int32
	handler := guard.middleware(app, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	form := func() *http.Request {
		request := httptest.NewRequest(http.MethodPost, "/server/preferences", strings.NewReader("action=save"))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.RemoteAddr = "192.0.2.1:40000"
		return request
	}
	handler.ServeHTTP(httptest.NewRecorder(), form())
	handler.ServeHTTP(httptest.NewRecorder(), form())
	if got := calls.Load(); got != 1 {
		t.Fatalf("recent form duplicate ran %d times, want one", got)
	}
	deadline := time.NewTimer(time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	for {
		guard.mu.Lock()
		expired := len(guard.entries) == 0
		guard.mu.Unlock()
		if expired {
			break
		}
		select {
		case <-deadline.C:
			t.Fatal("submission result did not expire")
		case <-ticker.C:
		}
	}
	handler.ServeHTTP(httptest.NewRecorder(), form())
	jsonRequest := httptest.NewRequest(http.MethodPost, "/api/v1/server/graphql", strings.NewReader(`{"query":"{ health { status } }"}`))
	jsonRequest.Header.Set("Content-Type", "application/json")
	jsonRequest.RemoteAddr = "192.0.2.1:40000"
	handler.ServeHTTP(httptest.NewRecorder(), jsonRequest)
	if got := calls.Load(); got != 3 {
		t.Fatalf("expiration or non-form POST handling ran %d times, want three", got)
	}
}

func TestServerHandlerGuardsBrowserFormRoutes(t *testing.T) {
	app := testHandler(t)
	handler := app.Handler()
	request := func() *http.Request {
		csrf := testSignedCSRF("")
		result := httptest.NewRequest(http.MethodPost, "/search", strings.NewReader("q=hello&lang=en&csrf_token="+csrf))
		result.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		result.AddCookie(&http.Cookie{Name: csrfTokenCookieName, Value: csrf})
		result.RemoteAddr = "192.0.2.30:41000"
		return result
	}
	first := httptest.NewRecorder()
	handler.ServeHTTP(first, request())
	second := httptest.NewRecorder()
	handler.ServeHTTP(second, request())
	if first.Code != http.StatusSeeOther || second.Code != first.Code || second.Header().Get("Location") != first.Header().Get("Location") {
		t.Fatalf("browser form responses differ: first=%d %q second=%d %q", first.Code, first.Header().Get("Location"), second.Code, second.Header().Get("Location"))
	}
	app.submissionGuardMu.Lock()
	defer app.submissionGuardMu.Unlock()
	entries := 0
	if app.submissionGuard != nil {
		entries = len(app.submissionGuard.entries)
	}
	if entries != 1 {
		t.Fatalf("server handler stored %d form submissions, want one", entries)
	}
}
