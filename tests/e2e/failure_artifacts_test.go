//go:build e2e

package e2e

import (
	"bytes"
	"context"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chromedp/chromedp"
)

type lockedE2ELog struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedE2ELog) Write(value []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(value)
}

func (b *lockedE2ELog) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func registerE2EFailureArtifacts(t *testing.T, ctx context.Context) {
	t.Helper()
	serverLog := &lockedE2ELog{}
	previousWriter := log.Writer()
	log.SetOutput(serverLog)
	t.Cleanup(func() { log.SetOutput(previousWriter) })
	t.Cleanup(func() {
		if !t.Failed() {
			return
		}
		writeE2EFailureArtifacts(t, ctx, serverLog.String())
	})
}

func writeE2EFailureArtifacts(t *testing.T, ctx context.Context, serverLog string) {
	t.Helper()
	root, err := e2EFailureArtifactRoot()
	if err != nil {
		t.Logf("could not prepare E2E failure artifact directory: %v", err)
		return
	}
	directory := filepath.Join(root, safeE2EArtifactName(t.Name()))
	if err := os.MkdirAll(directory, 0700); err != nil {
		t.Logf("could not create E2E failure artifact directory: %v", err)
		return
	}
	if err := os.Chmod(directory, 0700); err != nil {
		t.Logf("could not protect E2E failure artifact directory: %v", err)
		return
	}

	captureContext, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	pageURL, err := chromedp.Run(captureContext, chromedp.Evaluate[string]("location.href"))
	if err == nil {
		parsed, parseErr := url.Parse(pageURL)
		if parseErr == nil && !sensitiveE2EPage(parsed) {
			screenshot, screenshotErr := chromedp.Run(captureContext, chromedp.CaptureScreenshot())
			if screenshotErr == nil && len(screenshot) > 0 {
				if err := os.WriteFile(filepath.Join(directory, "page.png"), screenshot, 0600); err != nil {
					t.Logf("could not write E2E failure screenshot: %v", err)
				}
			}
		}
	}

	if err == nil {
		parsed, parseErr := url.Parse(pageURL)
		if parseErr == nil && sensitiveE2EPage(parsed) {
			writeE2EArtifact(t, directory, "page.html", "<!doctype html><html><body>[redacted sensitive page]</body></html>\n")
		} else {
			pageHTML, htmlErr := chromedp.Run(captureContext, chromedp.OuterHTML("html"))
			if htmlErr == nil {
				writeE2EArtifact(t, directory, "page.html", redactE2EHTML(pageHTML))
			}
		}
	}
	writeE2EArtifact(t, directory, "server.log", redactE2EServerLog(serverLog))
}

func e2EFailureArtifactRoot() (string, error) {
	if configured := strings.TrimSpace(os.Getenv("DICT_E2E_ARTIFACT_DIR")); configured != "" {
		if err := os.MkdirAll(configured, 0700); err != nil {
			return "", err
		}
		return configured, nil
	}
	projectTemp := strings.TrimSpace(os.Getenv("PROJECT_TMP_DIR"))
	if projectTemp == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		projectTemp = filepath.Join(home, ".local", "tmp", "apimgr", "dict")
	}
	runs := filepath.Join(projectTemp, "runs")
	if err := os.MkdirAll(runs, 0700); err != nil {
		return "", err
	}
	return os.MkdirTemp(runs, "dict-e2e-failure-")
}

func sensitiveE2EPage(pageURL *url.URL) bool {
	path := strings.ToLower(pageURL.Path)
	for _, segment := range []string{"/contact", "/security", "/tokens", "/preferences/sync"} {
		if strings.Contains(path, segment) {
			return true
		}
	}
	for key := range pageURL.Query() {
		key = strings.ToLower(key)
		for _, part := range []string{"token", "secret", "password", "csrf", "email", "report", "challenge"} {
			if strings.Contains(key, part) {
				return true
			}
		}
	}
	return false
}

func writeE2EArtifact(t *testing.T, directory, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(directory, name), []byte(content), 0600); err != nil {
		t.Logf("could not write E2E failure artifact %s: %v", name, err)
	}
}

var (
	e2eInputTagPattern = regexp.MustCompile(`(?is)<input\b[^>]*>`)
	e2eValuePattern    = regexp.MustCompile(`(?i)\bvalue\s*=\s*("[^"]*"|'[^']*'|[^\s>]+)`)
	e2eTextareaPattern = regexp.MustCompile(`(?is)(<textarea\b[^>]*>).*?(</textarea\s*>)`)
	e2eScriptPattern   = regexp.MustCompile(`(?is)<script\b[^>]*>.*?</script\s*>`)
	e2eTokenPattern    = regexp.MustCompile(`\b(?:adm|own|mtr|csrf|tok)_[A-Za-z0-9_-]{8,}\b`)
	e2eQuerySecret     = regexp.MustCompile(`(?i)([?&](?:token|csrf_token|secret|password|challenge|review_token)=)[^&#\s"'<>]+`)
	e2eSensitiveLine   = regexp.MustCompile(`(?i)(authorization|cookie|password|secret|csrf|owner.?token|contact|report|submitted|email|request body)`)
)

func redactE2EHTML(value string) string {
	value = e2eScriptPattern.ReplaceAllString(value, "")
	value = e2eInputTagPattern.ReplaceAllStringFunc(value, func(tag string) string {
		return e2eValuePattern.ReplaceAllString(tag, `value="[REDACTED]"`)
	})
	value = e2eTextareaPattern.ReplaceAllString(value, `${1}[REDACTED]${2}`)
	value = e2eQuerySecret.ReplaceAllString(value, `${1}[REDACTED]`)
	return e2eTokenPattern.ReplaceAllString(value, "[REDACTED]")
}

func redactE2EServerLog(value string) string {
	var safe strings.Builder
	for _, line := range strings.Split(value, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		if e2eSensitiveLine.MatchString(line) {
			safe.WriteString("[redacted sensitive server log entry]\n")
			continue
		}
		line = e2eQuerySecret.ReplaceAllString(line, `${1}[REDACTED]`)
		line = e2eTokenPattern.ReplaceAllString(line, "[REDACTED]")
		safe.WriteString(line)
		safe.WriteByte('\n')
	}
	return safe.String()
}

func safeE2EArtifactName(value string) string {
	var safe strings.Builder
	for _, character := range value {
		if character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z' || character >= '0' && character <= '9' || character == '-' || character == '_' || character == '.' {
			safe.WriteRune(character)
		} else {
			safe.WriteByte('_')
		}
	}
	name := strings.Trim(safe.String(), "._-")
	if name == "" {
		return "failed-test"
	}
	return name
}

func TestE2EFailureArtifactRedaction(t *testing.T) {
	html := `<html><body><input name="csrf_token" value="csrf_0123456789abcdef"><textarea>private report text</textarea><a href="/view?token=own_0123456789abcdef">view</a></body></html>`
	redactedHTML := redactE2EHTML(html)
	for _, secret := range []string{"csrf_0123456789abcdef", "private report text", "own_0123456789abcdef"} {
		if strings.Contains(redactedHTML, secret) {
			t.Errorf("redacted HTML still contains sensitive value %q", secret)
		}
	}
	if !strings.Contains(redactedHTML, "[REDACTED]") {
		t.Fatal("redacted HTML does not mark removed values")
	}

	serverLog := redactE2EServerLog("2026/12/28 contact report private report text\n2026/12/28 server ready\n")
	if strings.Contains(serverLog, "private report text") || strings.Contains(serverLog, "contact report") {
		t.Fatal("redacted server log still contains sensitive report details")
	}
	if !strings.Contains(serverLog, "server ready") {
		t.Fatal("redacted server log omitted a non-sensitive diagnostic")
	}
}

func TestE2EFailureArtifactRootUsesProjectTemp(t *testing.T) {
	projectTemp := t.TempDir()
	t.Setenv("DICT_E2E_ARTIFACT_DIR", "")
	t.Setenv("PROJECT_TMP_DIR", projectTemp)

	path, err := e2EFailureArtifactRoot()
	if err != nil {
		t.Fatalf("resolve E2E failure artifact root: %v", err)
	}
	relative, err := filepath.Rel(filepath.Join(projectTemp, "runs"), path)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) || filepath.IsAbs(relative) {
		t.Fatalf("E2E failure artifact root %q escaped project temp runs: relative=%q err=%v", path, relative, err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat E2E failure artifact root: %v", err)
	}
	if info.Mode().Perm() != 0700 {
		t.Fatalf("E2E failure artifact root mode = %04o, want 0700", info.Mode().Perm())
	}
}
