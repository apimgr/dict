package server

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type accessLogLines struct {
	lines []string
}

func (lines *accessLogLines) AppendLine(line string) error {
	lines.lines = append(lines.lines, line)
	return nil
}

func TestAccessLogFormatsCarryRequestIDAndExcludeQueryByDefault(t *testing.T) {
	for _, format := range []string{"apache", "apache_common", "nginx", "json"} {
		t.Run(format, func(t *testing.T) {
			access := &accessLogLines{}
			logger, err := NewAccessLogger(access, nil, format, "", "text")
			if err != nil {
				t.Fatal(err)
			}
			request := httptest.NewRequest("GET", "https://example.test/search?term=private-interest&token=credential", nil)
			if err := logger.write(request, 200, 32, 4*time.Millisecond, "request-1", "192.0.2.8", "example.test"); err != nil {
				t.Fatal(err)
			}
			if len(access.lines) != 1 || !strings.HasSuffix(access.lines[0], "\n") {
				t.Fatalf("access lines = %#v", access.lines)
			}
			line := access.lines[0]
			if !strings.Contains(line, "request-1") || strings.Contains(line, "private-interest") || strings.Contains(line, "credential") {
				t.Fatalf("default access line omitted request id or exposed query data: %q", line)
			}
			if format == "json" {
				var record map[string]any
				if err := json.Unmarshal([]byte(line), &record); err != nil {
					t.Fatal(err)
				}
				if record["path"] != "/search" || record["request_id"] != "request-1" || record["status"] != float64(200) {
					t.Fatalf("JSON access record = %#v", record)
				}
			}
		})
	}
}

func TestCustomAccessFormatUsesDocumentedVariablesAndRedactsCredentials(t *testing.T) {
	access := &accessLogLines{}
	logger, err := NewAccessLogger(access, nil, "custom", "{method} {path} {query} {referer}", "text")
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest("GET", "http://example.test/search?term=private-interest&token=credential", nil)
	request.Header.Set("Referer", "https://example.test/server/contact?security_id=security-credential&token=status-credential&campaign=public")
	if err := logger.write(request, 200, 9, 1500*time.Microsecond, "request-1", "192.0.2.8", "example.test"); err != nil {
		t.Fatal(err)
	}
	line := access.lines[0]
	if !strings.Contains(line, "term=private-interest") || !strings.Contains(line, "token=xxxxx") || !strings.Contains(line, "request_id=request-1") {
		t.Fatalf("custom access format variables = %q", line)
	}
	for _, credential := range []string{"security-credential", "status-credential"} {
		if strings.Contains(line, credential) {
			t.Errorf("custom access log referer exposed %q: %q", credential, line)
		}
	}
	if !strings.Contains(line, "security_id=xxxxx") || !strings.Contains(line, "campaign=public") {
		t.Errorf("custom access log referer redaction = %q", line)
	}
}

func TestRedactQueryCoversCredentialKeySpellings(t *testing.T) {
	query := "term=public&apiKey=credential-one&accessToken=credential-two&authToken=credential-three&jwt=credential-four&pwd=credential-five&db.password=credential-six&security_id=credential-seven"
	redacted := redactQuery(query)
	for _, credential := range []string{"credential-one", "credential-two", "credential-three", "credential-four", "credential-five", "credential-six", "credential-seven"} {
		if strings.Contains(redacted, credential) {
			t.Errorf("redacted query exposes %q: %q", credential, redacted)
		}
	}
	for _, expected := range []string{"apiKey=xxxxx", "accessToken=xxxxx", "authToken=xxxxx", "jwt=xxxxx", "pwd=xxxxx", "db.password=xxxxx", "security_id=xxxxx", "term=public"} {
		if !strings.Contains(redacted, expected) {
			t.Errorf("redacted query omitted %q: %q", expected, redacted)
		}
	}
}

func TestAccessLogSuppressesSuccessfulHealthAndLogsFailures(t *testing.T) {
	access := &accessLogLines{}
	errors := &accessLogLines{}
	logger, err := NewAccessLogger(access, errors, "apache", "", "text")
	if err != nil {
		t.Fatal(err)
	}
	service := &Server{}
	service.SetAccessLogger(logger)
	request := httptest.NewRequest("GET", "http://example.test/server/healthz", nil)
	request = request.WithContext(context.WithValue(request.Context(), requestIDContextKey{}, "request-1"))
	service.recordAccessLogEvent(request, 200, 0, time.Millisecond)
	if len(access.lines) != 0 || len(errors.lines) != 0 {
		t.Fatalf("successful health request was logged: access=%#v errors=%#v", access.lines, errors.lines)
	}
	service.recordAccessLogEvent(request, 503, 17, time.Millisecond)
	if len(access.lines) != 1 || len(errors.lines) != 1 || !strings.Contains(errors.lines[0], "503") {
		t.Fatalf("failed health request logs = access:%#v errors:%#v", access.lines, errors.lines)
	}
}
