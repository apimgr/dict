package remotelog

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestLokiWriteBatchesRedactedEventsWithBoundedLabels(t *testing.T) {
	received := make(chan payload, 1)
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodPost || request.Header.Get("Content-Type") != "application/json" {
			t.Errorf("unexpected request: %s %s %q", request.Method, request.URL.Path, request.Header.Get("Content-Type"))
		}
		if request.Header.Get("X-Scope-OrgID") != "tenant-a" || request.Header.Get("Authorization") != "Bearer push-token" {
			t.Errorf("Loki tenant or bearer authorization missing")
		}
		var body payload
		if err := json.NewDecoder(request.Body).Decode(&body); err != nil {
			t.Errorf("decode Loki payload: %v", err)
		}
		received <- body
		writer.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	status := make(chan string, 4)
	sink, err := New(Options{
		URL: server.URL + "/loki/api/v1/push", Tenant: "tenant-a", Token: "push-token", Service: "dict",
		Environment: "test", Secrets: []string{"private-value"}, Client: server.Client(),
		OnStatus: func(state string, _ int, _ *time.Time, _ *string) { status <- state },
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sink.Write([]byte("INFO: private-value\n")); err != nil {
		t.Fatal(err)
	}
	select {
	case body := <-received:
		if len(body.Streams) != 1 || len(body.Streams[0].Values) != 1 {
			t.Fatalf("unexpected Loki payload: %#v", body)
		}
		labels := body.Streams[0].Stream
		if len(labels) != 3 || labels["service"] != "dict" || labels["environment"] != "test" || labels["level"] != "info" {
			t.Fatalf("unexpected Loki labels: %#v", labels)
		}
		value := body.Streams[0].Values[0]
		if _, err := strconv.ParseInt(value[0], 10, 64); err != nil {
			t.Fatalf("timestamp is not decimal nanoseconds: %q", value[0])
		}
		if strings.Contains(value[1], "private-value") || !strings.Contains(value[1], "[REDACTED]") {
			t.Fatalf("secret was not redacted: %q", value[1])
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Loki batch was not delivered")
	}
	sink.Close()
	if sink.QueueDepth() != 0 {
		t.Fatalf("queue depth after close = %d", sink.QueueDepth())
	}
}

func TestLokiRejectsPublicHTTPAndURLCredentials(t *testing.T) {
	for _, target := range []string{
		"http://example.com/loki/api/v1/push",
		"https://user:password@example.com/loki/api/v1/push",
		"https://example.com/loki/api/v1/push?token=secret",
		"https://example.com/other",
	} {
		if sink, err := New(Options{URL: target}); err == nil {
			sink.Close()
			t.Errorf("accepted unsafe Loki URL %q", target)
		}
	}
}

func TestLokiBasicAuthAndDebugGate(t *testing.T) {
	got := make(chan string, 1)
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		user, password, ok := request.BasicAuth()
		if !ok || user != "loki-user" || password != "loki-pass" {
			t.Errorf("Loki Basic authentication missing")
		}
		body, _ := io.ReadAll(request.Body)
		got <- string(body)
		writer.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	sink, err := New(Options{URL: server.URL + "/loki/api/v1/push", Username: "loki-user", Password: "loki-pass", Client: server.Client()})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = sink.Write([]byte("DEBUG: hidden\nINFO: visible\n"))
	select {
	case body := <-got:
		if strings.Contains(body, "hidden") || !strings.Contains(body, "visible") {
			t.Fatalf("debug gate failed: %s", body)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Loki batch was not delivered")
	}
	sink.Close()
}
