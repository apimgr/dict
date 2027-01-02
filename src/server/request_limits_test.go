package server

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
)

type requestDeadlineRecorder struct {
	*httptest.ResponseRecorder
	readSet  bool
	writeSet bool
}

func (w *requestDeadlineRecorder) SetReadDeadline(deadline time.Time) error {
	w.readSet = w.readSet || !deadline.IsZero()
	return nil
}

func (w *requestDeadlineRecorder) SetWriteDeadline(deadline time.Time) error {
	w.writeSet = w.writeSet || !deadline.IsZero()
	return nil
}

func TestRequestBodyLimitRejectsDeclaredOversize(t *testing.T) {
	app := &Server{}
	app.SetRateLimitSettings(RateLimitSettings{MaxBodySizeBytes: 4}, "request-limit-test")
	handler := app.requestLimitsMiddleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("oversized request reached the handler")
	}))
	request := httptest.NewRequest(http.MethodPost, "/api/v1/test", strings.NewReader("12345"))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized request status = %d, want %d", response.Code, http.StatusRequestEntityTooLarge)
	}
}

func TestRequestBodyLimitReturns413ForStreamedOversize(t *testing.T) {
	app := &Server{}
	app.SetRateLimitSettings(RateLimitSettings{MaxBodySizeBytes: 4}, "request-limit-test")
	handler := app.requestLimitsMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.ReadAll(r.Body); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	request := httptest.NewRequest(http.MethodPost, "/api/v1/test", nil)
	request.ContentLength = -1
	request.Body = io.NopCloser(strings.NewReader("12345"))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("streamed oversized request status = %d, want %d", response.Code, http.StatusRequestEntityTooLarge)
	}
}

func TestRouteRegistryMatchesRequestClass(t *testing.T) {
	router := chi.NewRouter()
	registry := NewRouteRegistry()
	route := Route{
		Method: http.MethodGet, Kind: "api", Path: "/api/v1/sources/{source}/archive",
		PathParams: sourceRoutePathParams{}, OperationID: "getSourceArchive",
		Summary: "Download a source archive", Auth: "none", Class: "download",
		Handler: func(http.ResponseWriter, *http.Request) {},
	}
	if err := registry.Add(router, route); err != nil {
		t.Fatal(err)
	}
	matched, ok := registry.Match(http.MethodGet, "/api/v1/sources/example/archive")
	if !ok || matched.Class != "download" {
		t.Fatalf("matched route = %+v, %t; want download route", matched, ok)
	}
}

func TestJobRequestsUseConfiguredStandardDeadlines(t *testing.T) {
	app := &Server{routes: &RouteRegistry{routes: []Route{{Method: http.MethodPost, Path: "/api/v1/jobs", Class: "job"}}}}
	app.SetRateLimitSettings(RateLimitSettings{MaxBodySizeBytes: 1024, RequestReadTimeout: 12 * time.Second, RequestWriteTimeout: 15 * time.Second}, "request-limit-test")
	response := &requestDeadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	handler := app.requestLimitsMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusAccepted)
	}))
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/api/v1/jobs", strings.NewReader("{}")))
	if response.Code != http.StatusAccepted || !response.readSet || !response.writeSet {
		t.Fatalf("job request response = %d, read deadline set = %t, write deadline set = %t", response.Code, response.readSet, response.writeSet)
	}
}

func TestTransferLimitBoundsConcurrentRequestsPerClient(t *testing.T) {
	app := &Server{}
	for index := 0; index < maxConcurrentTransfersPerClient; index++ {
		if !app.acquireTransfer("client-a") {
			t.Fatalf("transfer %d was rejected below the per-client limit", index+1)
		}
	}
	if app.acquireTransfer("client-a") {
		t.Fatal("transfer above the per-client limit was accepted")
	}
	if !app.acquireTransfer("client-b") {
		t.Fatal("a separate client was rejected by another client's transfer limit")
	}
	app.releaseTransfer("client-a")
	if !app.acquireTransfer("client-a") {
		t.Fatal("transfer was rejected after a previous transfer completed")
	}
}

func TestSetRateLimitSettingsAppliesRequestDefaults(t *testing.T) {
	app := &Server{}
	app.SetRateLimitSettings(RateLimitSettings{}, "request-limit-test")
	settings := app.currentRateLimitSettings()
	if settings.MaxActiveRequests < 32 || settings.MaxActiveRequests > 4096 || settings.MaxBodySizeBytes != 10<<20 || settings.RequestReadTimeout != 30*time.Second || settings.RequestWriteTimeout != 30*time.Second {
		t.Fatalf("request defaults = active %d, body %d, read %s, write %s", settings.MaxActiveRequests, settings.MaxBodySizeBytes, settings.RequestReadTimeout, settings.RequestWriteTimeout)
	}
}

func TestRequestLimitRejectsExcessConcurrentHandler(t *testing.T) {
	app := &Server{}
	app.SetRateLimitSettings(RateLimitSettings{MaxActiveRequests: 1}, "request-limit-test")
	started := make(chan struct{})
	release := make(chan struct{})
	handler := app.requestLimitsMiddleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		close(started)
		<-release
	}))
	firstResponse := httptest.NewRecorder()
	firstRequest := httptest.NewRequest(http.MethodGet, "/api/v1/test", nil)
	finished := make(chan struct{})
	go func() {
		handler.ServeHTTP(firstResponse, firstRequest)
		close(finished)
	}()
	<-started
	secondResponse := httptest.NewRecorder()
	secondRequest := httptest.NewRequest(http.MethodGet, "/api/v1/test", nil)
	handler.ServeHTTP(secondResponse, secondRequest)
	close(release)
	<-finished
	if secondResponse.Code != http.StatusServiceUnavailable || secondResponse.Header().Get("Retry-After") != "1" {
		t.Fatalf("excess request response = %d, Retry-After %q", secondResponse.Code, secondResponse.Header().Get("Retry-After"))
	}
}
