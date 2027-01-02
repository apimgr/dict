package securitylog

import (
	"compress/gzip"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestFormatsWriteSingleSanitizedEvents(t *testing.T) {
	formats := []string{"fail2ban", "syslog", "cef", "json", "text"}
	for _, format := range formats {
		t.Run(format, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "security.log")
			logger, err := Open(Options{Path: path, Format: format, Rotate: "never", Keep: "none", AppName: "dict-test", Hostname: "example.test"})
			if err != nil {
				t.Fatal(err)
			}
			if err := logger.Append(Event{
				Name: "security.security_id_invalid", Level: "WARN", Message: "Invalid security id\nignored",
				Source: "web", Result: "failure", Details: map[string]any{"ip": "203.0.113.4", "security_id_sha256_prefix": "abcdef12"},
			}); err != nil {
				t.Fatal(err)
			}
			contents, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if len(contents) == 0 || contents[len(contents)-1] != '\n' || strings.Count(string(contents), "\n") != 1 || strings.Contains(string(contents), "ignored\n") {
				t.Fatalf("log output is not one sanitized line: %q", contents)
			}
			if format == "json" {
				var event map[string]any
				if err := json.Unmarshal(contents, &event); err != nil {
					t.Fatal(err)
				}
				if event["event"] != "security.security_id_invalid" || event["source"] != "web" {
					t.Fatalf("JSON event = %#v", event)
				}
			}
			if format == "fail2ban" && (!strings.Contains(string(contents), "[security]") || !strings.Contains(string(contents), "ip=203.0.113.4")) {
				t.Fatalf("fail2ban output omitted security fields: %q", contents)
			}
			info, err := os.Stat(path)
			if err != nil || info.Mode().Perm() != 0o600 {
				t.Fatalf("security log permissions = %v, %v", info, err)
			}
		})
	}
}

func TestAppendLineValidatesSingleFormattedRecordAndUsesPrivateFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "access.log")
	logger, err := Open(Options{Path: path, Format: "text", Rotate: "never", Keep: "none"})
	if err != nil {
		t.Fatal(err)
	}
	if err := logger.AppendLine(`{"method":"GET","request_id":"request-1"}` + "\n"); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []string{"", "missing newline", "two\nlines\n", "carriage\rreturn\n", "escape\x1b[31mred\n"} {
		if err := logger.AppendLine(invalid); err == nil {
			t.Errorf("AppendLine accepted %q", invalid)
		}
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(contents) != "{\"method\":\"GET\",\"request_id\":\"request-1\"}\n" {
		t.Fatalf("formatted line was not written exactly once: %q", contents)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("formatted log permissions = %v, %v", info, err)
	}
}

func TestRotationCompressionAndRetentionIgnoreLockFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "security.log")
	logger, err := Open(Options{Path: path, Format: "json", Rotate: "1kb", Keep: "forever", Compress: true})
	if err != nil {
		t.Fatal(err)
	}
	for index := 0; index < 8; index++ {
		if err := logger.Append(Event{Name: "security.test", Message: strings.Repeat("x", 300)}); err != nil {
			t.Fatal(err)
		}
	}
	matches, err := filepath.Glob(path + ".*.gz")
	if err != nil || len(matches) == 0 {
		t.Fatalf("compressed archives = %v, %v", matches, err)
	}
	lockPath := path + ".lock"
	if info, err := os.Lstat(lockPath); err != nil || !info.Mode().IsRegular() {
		t.Fatalf("rotation damaged the lock file: %v", err)
	}
	archive, err := os.Open(matches[0])
	if err != nil {
		t.Fatal(err)
	}
	reader, err := gzip.NewReader(archive)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(io.Discard, reader); err != nil {
		t.Fatal(err)
	}
	_ = reader.Close()
	_ = archive.Close()
}

func TestRotateIfNeededRunsWithoutAnAdditionalLogEntry(t *testing.T) {
	path := filepath.Join(t.TempDir(), "security.log")
	logger, err := Open(Options{Path: path, Format: "json", Rotate: "weekly", Keep: "forever"})
	if err != nil {
		t.Fatal(err)
	}
	if err := logger.Append(Event{Name: "security.test"}); err != nil {
		t.Fatal(err)
	}
	old := time.Now().UTC().Add(-14 * 24 * time.Hour)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
	if err := logger.RotateIfNeeded(time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	archives, err := filepath.Glob(path + ".*")
	if err != nil || len(archives) != 2 {
		t.Fatalf("weekly rotation archives = %v, %v", archives, err)
	}
	if info, err := os.Stat(path); err != nil || info.Size() != 0 {
		t.Fatalf("active security log after scheduled rotation = %v, %v", info, err)
	}
}

func TestMainLogWriterKeepsEventsSingleLineAndSupportsScheduledRotation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.log")
	logger, err := Open(Options{Path: path, Format: "text", Rotate: "weekly", Keep: "forever", Compress: true})
	if err != nil {
		t.Fatal(err)
	}
	input := []byte("server event\nsecond line\x00\n")
	if written, err := logger.Write(input); err != nil || written != len(input) {
		t.Fatalf("Write() = %d, %v; want %d bytes", written, err, len(input))
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(contents) != "server event\\nsecond line�\n" {
		t.Fatalf("main log output is not a sanitized single line: %q", contents)
	}
	old := time.Now().UTC().Add(-14 * 24 * time.Hour)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
	if err := logger.RotateIfNeeded(time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	archives, err := filepath.Glob(path + ".*.gz")
	if err != nil || len(archives) != 1 {
		t.Fatalf("scheduled main-log archives = %v, %v", archives, err)
	}
}

func TestInvalidFormatAndRotationAreRejected(t *testing.T) {
	if _, err := Open(Options{Path: filepath.Join(t.TempDir(), "security.log"), Format: "custom"}); err == nil {
		t.Fatal("unsupported security format was accepted")
	}
	if _, err := parseRotation("weekly,invalid"); err == nil {
		t.Fatal("invalid rotation was accepted")
	}
	if _, err := parseRetention("zero"); err == nil {
		t.Fatal("invalid retention was accepted")
	}
	if _, err := parseRotation("50k"); err != nil {
		t.Fatalf("AI.md size unit k was rejected: %v", err)
	}
	if _, err := parseRotation("50KiB"); err == nil {
		t.Fatal("unlisted KiB size unit was accepted")
	}
	if got, err := parseRetention("2mo"); err != nil || got.age != 60*24*time.Hour {
		t.Fatalf("month retention = %+v, %v; want 60 days", got, err)
	}
	if got, err := parseRetention("2m"); err != nil || got.age != 2*time.Minute {
		t.Fatalf("minute retention = %+v, %v; want 2 minutes", got, err)
	}
}
