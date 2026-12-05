package main

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
)

func TestValidateServer(t *testing.T) {
	if _, err := validateServer("http://127.0.0.1:64580/base"); err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"", "file:///tmp/dict", "https://user@example.com", "https://example.com/?token=x", "https://example.com/#fragment"} {
		if _, err := validateServer(value); err == nil {
			t.Errorf("validateServer(%q) unexpectedly succeeded", value)
		}
	}
}

func TestCommandPathAndQuery(t *testing.T) {
	for input, expected := range map[string]string{"dictionaries": "/api/v1/dictionaries", "list": "/api/v1/dictionaries", "define": "/api/v1/definitions", "match": "/api/v1/matches", "entry": "/api/v1/entries"} {
		args := []string{input}
		if input == "define" || input == "match" {
			args = append(args, "two", "words")
		}
		if input == "entry" {
			args = append(args, "eng-fra", "good", "morning")
		}
		path, err := commandPath(args)
		if err != nil || path != expected {
			t.Errorf("commandPath(%v) = %q, %v; want %q", args, path, err, expected)
		}
	}
	query := commandQuery([]string{"match", "good", "morning"}, "eng-fra", "prefix", "")
	if query.Get("term") != "good morning" || query.Get("database") != "eng-fra" || query.Get("strategy") != "prefix" {
		t.Fatalf("unexpected match query: %v", query)
	}
	query = commandQuery([]string{"list"}, "", "exact", "fr")
	if query.Get("language") != "fr" {
		t.Fatalf("language query = %q", query.Get("language"))
	}
}

func TestConfigWritePreservesOtherValues(t *testing.T) {
	path := t.TempDir() + "/nested/cli.yml"
	config := clientConfig{server: "https://example.org", original: []byte("server:\n  token: keep-this\nupdate:\n  auto: false\n")}
	if err := writeConfig(path, config); err != nil {
		t.Fatal(err)
	}
	loaded, err := readConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.server != config.server || !strings.Contains(string(loaded.original), "token: keep-this") {
		t.Fatalf("config was not preserved: %s", loaded.original)
	}
}

func TestRequestAndPrint(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/dictionaries" {
			t.Errorf("request path = %s", r.URL.Path)
		}
		if r.Header.Get("User-Agent") != "dict-cli/devel" {
			t.Errorf("unexpected user agent %q", r.Header.Get("User-Agent"))
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[{"name":"eng-fra"}]`))
	}))
	defer server.Close()
	base, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	var output strings.Builder
	if err := requestAndPrint(base, []string{"dictionaries"}, "", "exact", "", "fr", "text", &output); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "eng-fra") {
		t.Fatalf("missing API response: %s", output.String())
	}
}

func TestInterfaceLanguageIsIndependentFromContentLanguage(t *testing.T) {
	for input, expected := range map[string]string{"EN": "en", "fr-CA": "fr", "ar": "ar"} {
		if got, ok := normalizeLanguage(input); !ok || got != expected {
			t.Errorf("normalizeLanguage(%q) = %q, %v; want %q", input, got, ok, expected)
		}
	}
	if got, ok := normalizeLanguage("zz"); !ok || got != "en" {
		t.Fatalf("unsupported language fallback = %q, %v; want en, true", got, ok)
	}
	query := commandQuery([]string{"list"}, "", "exact", "it")
	if query.Get("language") != "it" {
		t.Fatalf("content language filter = %q, want it", query.Get("language"))
	}
}

func TestRunRejectsMissingServerAndHandlesHelp(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	var output strings.Builder
	if err := run([]string{"define", "word"}, strings.NewReader(""), &output, &output); err == nil {
		t.Fatal("missing server was accepted")
	}
	if err := run([]string{"--help"}, strings.NewReader(""), &output, &output); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "Commands:") {
		t.Fatalf("help output missing commands: %s", output.String())
	}
	output.Reset()
	err := run(nil, strings.NewReader(""), &output, &output)
	var usage usageError
	if !errors.As(err, &usage) || !strings.Contains(err.Error(), "requires a terminal") || !strings.Contains(err.Error(), "server.primary") {
		t.Fatalf("headless interactive run error = %v", err)
	}
	if code := exitCode(err); code != 2 {
		t.Fatalf("headless usage exit code = %d, want 2", code)
	}
	output.Reset()
	if err := run([]string{"--shell", "--help"}, strings.NewReader(""), &output, &output); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "--shell bash") {
		t.Fatalf("shell command help missing completion usage: %s", output.String())
	}
}

func TestIsTerminalRejectsPipesAndReaders(t *testing.T) {
	if isTerminal(strings.NewReader("")) {
		t.Fatal("reader was treated as a terminal")
	}
	file, err := os.CreateTemp(t.TempDir(), "stdin")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	if isTerminal(file) {
		t.Fatal("regular file was treated as a terminal")
	}
}

func TestInteractiveSetupSavesValidatedServer(t *testing.T) {
	path := t.TempDir() + "/cli.yml"
	var output, stderr strings.Builder
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/autodiscover" {
			t.Errorf("unexpected setup request path %q", r.URL.Path)
		}
		_, _ = w.Write([]byte(`{"ok":true,"data":{"name":"dict"}}`))
	}))
	defer server.Close()
	input := strings.NewReader(server.URL + "\nquit\n")
	if err := runInteractive(input, &output, &stderr, "", "en", path, clientConfig{}, "auto"); err != nil {
		t.Fatal(err)
	}
	config, err := readConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if config.server != server.URL {
		t.Fatalf("saved server = %q", config.server)
	}
	if stderr.Len() != 0 {
		t.Fatalf("unexpected stderr: %s", stderr.String())
	}
}
