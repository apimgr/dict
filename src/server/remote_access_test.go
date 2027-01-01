package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRemoteAccessEventsUseRequestMetadataAndOmitQuery(t *testing.T) {
	app := &Server{}
	var output bytes.Buffer
	app.SetRemoteAccessWriter(&output)
	handler := app.requestID(app.requestStats(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.WriteHeader(http.StatusCreated)
		_, _ = writer.Write([]byte("ok"))
	})))
	request := httptest.NewRequest(http.MethodGet, "/api/v1/definitions?term=private-term", nil)
	request.RemoteAddr = "192.0.2.14:5234"
	request.Header.Set("User-Agent", "dict-test/1.0")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusCreated {
		t.Fatalf("response status = %d, want %d", response.Code, http.StatusCreated)
	}
	lines := strings.Split(strings.TrimSpace(output.String()), "\n")
	if len(lines) != 1 {
		t.Fatalf("access event count = %d, output %q", len(lines), output.String())
	}
	var event remoteAccessEvent
	if err := json.Unmarshal([]byte(lines[0]), &event); err != nil {
		t.Fatal(err)
	}
	if event.Event != "access" || event.Level != "info" || event.IP != "192.0.2.14" || event.Method != http.MethodGet || event.Path != "/api/v1/definitions" || event.Status != http.StatusCreated || event.Bytes != 2 || event.UserAgent != "dict-test/1.0" || event.RequestID != response.Header().Get("X-Request-ID") {
		t.Fatalf("access event did not capture request metadata: %#v", event)
	}
	if strings.Contains(output.String(), "private-term") || strings.Contains(output.String(), "?") {
		t.Fatalf("access event included the request query: %q", output.String())
	}
}

func TestRemoteAccessSuppressesOnlySuccessfulHealthChecks(t *testing.T) {
	for _, test := range []struct {
		name   string
		path   string
		status int
		want   bool
	}{
		{name: "healthy suppressed", path: "/server/healthz", status: http.StatusOK},
		{name: "health failure logged", path: "/server/healthz", status: http.StatusServiceUnavailable, want: true},
		{name: "ordinary response logged", path: "/api/v1/homepage", status: http.StatusOK, want: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			app := &Server{}
			var output bytes.Buffer
			app.SetRemoteAccessWriter(&output)
			handler := app.requestStats(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
				writer.WriteHeader(test.status)
			}))
			handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, test.path, nil))
			if got := output.Len() > 0; got != test.want {
				t.Fatalf("access logging = %t, want %t; output %q", got, test.want, output.String())
			}
		})
	}
}
