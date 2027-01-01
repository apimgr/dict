package main

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/apimgr/dict/src/common/i18n"
)

func TestInvalidClientOptionsUseUsageExitCode(t *testing.T) {
	for _, arguments := range [][]string{{"--color=maybe"}, {"--shell=unknown"}, {"--format=xml"}, {"--unknown"}} {
		err := run(arguments, strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{})
		if err == nil || exitCode(err) != 2 {
			t.Errorf("run(%q) error = %v, exit = %d; want usage exit 2", arguments, err, exitCode(err))
		}
	}
}

func TestInvalidClientOptionsUseSelectedLocale(t *testing.T) {
	for _, test := range []struct {
		arguments []string
		want      string
	}{
		{arguments: []string{"--color=maybe", "--lang=fr"}, want: "--color doit être auto"},
		{arguments: []string{"--shell=unknown", "--lang=fr"}, want: "--shell doit être completions ou init"},
		{arguments: []string{"--lang=fr", "--unknown"}, want: "Les options de la ligne de commande sont invalides"},
	} {
		var stderr bytes.Buffer
		err := run(test.arguments, strings.NewReader(""), &bytes.Buffer{}, &stderr)
		if err == nil || !strings.Contains(err.Error(), test.want) {
			t.Errorf("run(%q) error = %v; want localized text containing %q", test.arguments, err, test.want)
		}
		if strings.Contains(stderr.String(), "flag provided but not defined") {
			t.Errorf("run(%q) wrote untranslated flag parser output: %q", test.arguments, stderr.String())
		}
	}
}

func TestClientHelpUsesSelectedLocale(t *testing.T) {
	var output bytes.Buffer
	if err := run([]string{"--lang", "fr", "--help"}, strings.NewReader(""), &output, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"Utilisation :", "Commandes :", "Options :", "Afficher cette aide"} {
		if !strings.Contains(output.String(), expected) {
			t.Errorf("French help omitted %q", expected)
		}
	}
	if strings.Contains(output.String(), "Usage:") || strings.Contains(output.String(), "Commands:") {
		t.Fatalf("French help contains English headings: %s", output.String())
	}
	output.Reset()
	if err := run([]string{"--shell", "--help", "--lang", "fr"}, strings.NewReader(""), &output, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "Intégration shell de") || strings.Contains(output.String(), "Generate shell completion scripts") {
		t.Fatalf("French shell help = %q", output.String())
	}
}

func TestClientImmediateExitSkipsUpdateBackupCleanup(t *testing.T) {
	previousCleanup := cleanupClientUpdateBackup
	cleanupCalls := 0
	cleanupClientUpdateBackup = func() {
		cleanupCalls++
	}
	t.Cleanup(func() {
		cleanupClientUpdateBackup = previousCleanup
	})

	for _, arguments := range [][]string{
		{"--help"},
		{"--version"},
		{"--shell", "--help"},
		{"--update", "--help"},
		{"--shell", "completions", "bash"},
		{"--__complete", "shell", "bash", "0"},
	} {
		if err := run(arguments, strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{}); err != nil {
			t.Errorf("run(%q) error = %v", arguments, err)
		}
	}
	if cleanupCalls != 0 {
		t.Fatalf("immediate exits ran update backup cleanup %d times", cleanupCalls)
	}
}

func TestClientUpdateCommandHelpUsesSelectedLocale(t *testing.T) {
	for _, test := range []struct {
		locale string
		marker string
	}{
		{locale: "en", marker: "CLI updates"},
		{locale: "es", marker: "Actualizaciones del cliente CLI"},
		{locale: "fr", marker: "Mises à jour du client CLI"},
		{locale: "de", marker: "CLI-Aktualisierungen"},
		{locale: "it", marker: "Aggiornamenti CLI"},
		{locale: "ar", marker: "تحديثات واجهة CLI"},
	} {
		var output bytes.Buffer
		arguments := []string{"--update", "--help", "--lang", test.locale}
		if err := run(arguments, strings.NewReader(""), &output, &bytes.Buffer{}); err != nil {
			t.Fatalf("run(%q) error = %v", arguments, err)
		}
		if !strings.Contains(output.String(), test.marker) {
			t.Errorf("update help for %s omitted %q: %s", test.locale, test.marker, output.String())
		}
	}
}

func TestStandardCommandHelpUsesSelectedLocale(t *testing.T) {
	for _, test := range []struct {
		locale string
		prefix string
	}{
		{locale: "en", prefix: "Commands:"},
		{locale: "es", prefix: "Comandos:"},
		{locale: "fr", prefix: "Commandes :"},
		{locale: "de", prefix: "Befehle:"},
		{locale: "it", prefix: "Comandi:"},
		{locale: "ar", prefix: "الأوامر:"},
	} {
		output := standardCommandHelp(test.locale)
		if !strings.HasPrefix(output, test.prefix) || !strings.Contains(output, "dictionaries, define ") || !strings.Contains(output, ", match ") || !strings.Contains(output, ", entry ") || !strings.HasSuffix(output, ", quit") {
			t.Errorf("standard command help for %s = %q", test.locale, output)
		}
		if prompt := i18n.Text(test.locale, "cli.standard.prompt"); prompt == "" {
			t.Errorf("standard command prompt for %s is empty", test.locale)
		}
	}
}

func TestClientServerResponseErrorUsesSelectedLocale(t *testing.T) {
	for _, test := range []struct {
		locale string
		prefix string
	}{
		{locale: "en", prefix: "Server returned"},
		{locale: "es", prefix: "El servidor respondió"},
		{locale: "fr", prefix: "Le serveur a répondu"},
		{locale: "de", prefix: "Der Server antwortete mit"},
		{locale: "it", prefix: "Il server ha risposto"},
		{locale: "ar", prefix: "أعاد الخادم الحالة"},
	} {
		message := clientServerResponseError(test.locale, "404 Not Found", "entry not found")
		if !strings.HasPrefix(message, test.prefix) || !strings.Contains(message, "404 Not Found") || !strings.Contains(message, "entry not found") || strings.Contains(message, "{status}") || strings.Contains(message, "{message}") {
			t.Errorf("server response error for %s = %q", test.locale, message)
		}
	}
}

func TestCommandErrorsAreLocalizedAndUseSelectedBinaryName(t *testing.T) {
	if _, err := commandPathForVersion([]string{"define"}, "v1", "fr", "mot-cli"); err == nil || err.Error() != "Utilisation : mot-cli define TERM [--server URL]" {
		t.Fatalf("French definition usage error = %v", err)
	}
	if _, err := commandPathForVersion([]string{"missing"}, "v1", "fr", "mot-cli"); err == nil || !strings.Contains(err.Error(), "Commande inconnue") || !strings.Contains(err.Error(), "missing") {
		t.Fatalf("French unknown command error = %v", err)
	}
}

func TestNoVerifiedServerErrorUsesSelectedLocale(t *testing.T) {
	message := noServerMessage([]string{"https://one.example", "https://two.example"}, "fr")
	if !strings.Contains(message, "https://one.example, https://two.example") {
		t.Fatalf("no-server error omitted attempted URLs: %q", message)
	}
	if strings.Contains(message, "No verified dict server") || !strings.Contains(message, "Aucun serveur dict vérifié") {
		t.Fatalf("no-server error did not use French translation: %q", message)
	}
	if got := noServerMessage(nil, "en"); !strings.Contains(got, "URLs tried: none") {
		t.Fatalf("no-server error without attempts = %q", got)
	}
	if got := noServerMessage(nil, "fr"); !strings.Contains(got, "URL essayées : aucune.") {
		t.Fatalf("French no-server error without attempts = %q", got)
	}
}

func TestReadOnlySetupErrorUsesSelectedLocale(t *testing.T) {
	err := persistSetupConfig("", false, clientConfig{}, "https://dict.example", "", true, false, "fr")
	if err == nil || !strings.Contains(err.Error(), "lecture seule") {
		t.Fatalf("French read-only setup error = %v", err)
	}
}

func TestSetupServerPromptUsesSelectedLocale(t *testing.T) {
	var output bytes.Buffer
	_, err := setupServer(bufio.NewReader(strings.NewReader("not a url\n")), &output, "", false, nil, "fr")
	if err == nil || !strings.Contains(err.Error(), setupText("fr", "invalid_server")) {
		t.Fatalf("French setup validation error = %v", err)
	}
	if want := setupText("fr", "prompt_server") + ": "; !strings.Contains(output.String(), want) {
		t.Fatalf("setup prompt = %q; want localized prefix %q", output.String(), want)
	}
}

func TestUnsupportedClientLanguageFallsBackToEnglish(t *testing.T) {
	var output bytes.Buffer
	if err := run([]string{"--lang", "unsupported", "--help"}, strings.NewReader(""), &output, &bytes.Buffer{}); err != nil {
		t.Fatalf("unsupported language help error = %v", err)
	}
	if !strings.Contains(output.String(), "Usage:") || strings.Contains(output.String(), "Utilisation :") {
		t.Fatalf("unsupported language did not fall back to English: %s", output.String())
	}
}

func TestClientInteractiveAvailabilityErrorsUseConfiguredLanguage(t *testing.T) {
	cases := []struct {
		name, config, term, expected string
	}{
		{"gui", "display:\n  mode: gui\ndefaults:\n  lang: fr\n", "xterm", "Le mode GUI est indisponible"},
		{"tui", "display:\n  mode: tui\ndefaults:\n  lang: fr\n", "dumb", "Le mode TUI nécessite"},
		{"disabled", "tui:\n  enabled: false\ndefaults:\n  lang: fr\n", "xterm", "Le mode interactif est désactivé"},
		{"nonterminal", "defaults:\n  lang: fr\n", "xterm", "Le mode interactif nécessite un terminal"},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "cli.yml")
			if err := os.WriteFile(path, []byte(test.config), 0600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("TERM", test.term)
			err := run([]string{"--config", path}, strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{})
			if err == nil || !strings.Contains(err.Error(), test.expected) {
				t.Fatalf("interactive error = %v; want French text %q", err, test.expected)
			}
		})
	}
}

func TestClientFormatAndDebugMessagesUseSelectedLanguage(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cli.yml")
	if err := os.WriteFile(path, []byte("defaults:\n  lang: fr\n"), 0600); err != nil {
		t.Fatal(err)
	}
	err := run([]string{"--config", path, "--format", "xml", "list"}, strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{})
	if err == nil || err.Error() != "--format doit être table, json ou plain." {
		t.Fatalf("French format error = %v", err)
	}
	var stderr bytes.Buffer
	_ = run([]string{"--config", path, "--server", "http://127.0.0.1:1", "--debug", "list"}, strings.NewReader(""), &bytes.Buffer{}, &stderr)
	if !strings.Contains(stderr.String(), "Mode débogage activé.") {
		t.Fatalf("French debug message = %q", stderr.String())
	}
}

func TestSetupWizardTokenCheckErrorUsesLocale(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/autodiscover" {
			_, _ = io.WriteString(w, `{"ok":true,"data":{"name":"dict"}}`)
			return
		}
		connection, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Errorf("hijack token check request: %v", err)
			return
		}
		_ = connection.Close()
	}))
	defer server.Close()

	model := setupWizardModel{locale: "fr", server: server.URL, token: "own_" + strings.Repeat("a", 32), apiVersion: "v1", timeout: time.Second}
	result := model.submit()().(setupWizardResult)
	if result.err == nil || !strings.HasPrefix(result.err.Error(), "Impossible de vérifier le jeton API:") {
		t.Fatalf("token check error = %v; want localized French prefix", result.err)
	}
}

func TestInlineSetupWizardChecksConnectionAndPersistsRequestedServer(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/autodiscover" {
			t.Errorf("request path = %q", r.URL.Path)
		}
		_, _ = io.WriteString(w, `{"ok":true,"data":{"name":"dict"}}`)
	}))
	defer server.Close()
	path := filepath.Join(t.TempDir(), "cli.yml")
	if err := ensureClientConfig(path, true); err != nil {
		t.Fatal(err)
	}
	config, err := readConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	input := bufio.NewReader(strings.NewReader(server.URL + "\n\ny\nn\n"))
	var output bytes.Buffer
	parsed, token, err := setupInlineWizard(input, &output, path, true, config, "en", "existing-token", "v1", time.Second, func() (string, error) {
		return "", nil
	})
	if err != nil || token != "existing-token" || parsed.String() != server.URL {
		t.Fatalf("inline setup = %v, %q, %v", parsed, token, err)
	}
	updated, err := readConfig(path)
	if err != nil || updated.server != server.URL {
		t.Fatalf("saved config server = %q, %v", updated.server, err)
	}
	for _, prompt := range []string{"API token (optional", "Save to configuration", "Set as default server"} {
		if !strings.Contains(output.String(), prompt) {
			t.Errorf("inline wizard omitted prompt %q", prompt)
		}
	}
}

func TestInlineSetupWizardRejectsInvalidTokenBeforePersistence(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"ok":true,"data":{"name":"dict"}}`)
	}))
	defer server.Close()
	path := filepath.Join(t.TempDir(), "cli.yml")
	if err := ensureClientConfig(path, true); err != nil {
		t.Fatal(err)
	}
	config, err := readConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	input := bufio.NewReader(strings.NewReader(server.URL + "\n\ny\nn\n"))
	_, _, err = setupInlineWizard(input, &bytes.Buffer{}, path, true, config, "en", "", "v1", time.Second, func() (string, error) {
		return "invalid", nil
	})
	if err == nil || !strings.Contains(err.Error(), "unsupported characters") {
		t.Fatalf("invalid inline setup token error = %v", err)
	}
	updated, err := readConfig(path)
	if err != nil || updated.server != "" {
		t.Fatalf("invalid token setup persisted server %q: %v", updated.server, err)
	}
}

func TestSetupChoiceAcceptsLocalizedAffirmativeForms(t *testing.T) {
	for _, value := range []string{"y", "j", "s", "sí", "o", "oui", "ja", "نعم"} {
		if accepted, err := parseSetupChoice(value, false, "en"); err != nil || !accepted {
			t.Errorf("parseSetupChoice(%q) = %t, %v; want true", value, accepted, err)
		}
	}
	for _, value := range []string{"n", "no", "non", "nein"} {
		if accepted, err := parseSetupChoice(value, true, "en"); err != nil || accepted {
			t.Errorf("parseSetupChoice(%q) = %t, %v; want false", value, accepted, err)
		}
	}
	if _, err := parseSetupChoice("maybe", false, "fr"); err == nil || !strings.Contains(err.Error(), "options") {
		t.Fatalf("invalid localized setup choice error = %v", err)
	}
}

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

func TestValidateServerLocalizesInvalidURL(t *testing.T) {
	if _, err := validateServer("file:///tmp/dict", "fr"); err == nil || !strings.Contains(err.Error(), "L’URL du serveur") {
		t.Fatalf("invalid French server URL error = %v", err)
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
	if path, err := commandPathForVersion([]string{"dictionaries"}, "v2"); err != nil || path != "/api/v2/dictionaries" {
		t.Fatalf("configured API version path = %q, %v", path, err)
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
	config := clientConfig{server: "https://example.org", original: []byte("# operator preference\nauth:\n  token: keep-this\nupdate:\n  auto_install: false\n")}
	if err := writeConfig(path, config); err != nil {
		t.Fatal(err)
	}
	loaded, err := readConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.server != config.server || !strings.Contains(string(loaded.original), "# operator preference") || !strings.Contains(string(loaded.original), "token: keep-this") {
		t.Fatalf("config was not preserved: %s", loaded.original)
	}
}

func TestConfigWriteResolvesSymlinkChainsAndWritesAtomically(t *testing.T) {
	root := t.TempDir()
	targetDirectory := filepath.Join(root, "target")
	if err := os.MkdirAll(targetDirectory, 0700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(targetDirectory, "cli.yml")
	firstLink := filepath.Join(root, "first.yml")
	configPath := filepath.Join(root, "cli.yml")
	if err := os.Symlink(target, firstLink); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(firstLink, configPath); err != nil {
		t.Fatal(err)
	}

	config := clientConfig{server: "https://example.org", original: []byte("output:\n  format: json\n")}
	if err := writeConfig(configPath, config); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Lstat(configPath); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("config path is no longer a symlink: info=%v err=%v", info, err)
	}
	if info, err := os.Lstat(firstLink); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("intermediate config path is no longer a symlink: info=%v err=%v", info, err)
	}
	contents, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(contents), "url: \"https://example.org\"") || !strings.Contains(string(contents), "format: json") {
		t.Fatalf("symlink target does not contain the update and preserved value: %s", contents)
	}
	info, err := os.Stat(target)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("config target mode = %v, err=%v; want 0600", info, err)
	}
	entries, err := os.ReadDir(targetDirectory)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "cli.yml" {
		t.Fatalf("atomic config write left temporary files: %v", entries)
	}
}

func TestClientConfigAtomicWriteKeepsOldFileWhenRenameFails(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "cli.yml")
	oldContents := []byte("server:\n  url: https://old.example.test\n")
	if err := os.WriteFile(path, oldContents, 0600); err != nil {
		t.Fatal(err)
	}
	wantErr := errors.New("rename denied")
	err := writeClientConfigAtomicWithRename(path, []byte("server:\n  url: https://new.example.test\n"), func(string, string) error {
		return wantErr
	})
	if !errors.Is(err, wantErr) {
		t.Fatalf("atomic config write error = %v, want %v", err, wantErr)
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(contents) != string(oldContents) {
		t.Fatalf("failed atomic config write changed the existing file: %s", contents)
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "cli.yml" {
		t.Fatalf("failed atomic config write left temporary files: %v", entries)
	}
}

func TestConfigWriteCreatesDanglingSymlinkTarget(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "external", "nested", "cli.yml")
	path := filepath.Join(root, "cli.yml")
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	config := clientConfig{server: "https://example.org", original: []byte("output:\n  format: plain\n")}
	if err := writeConfig(path, config); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Lstat(path); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("dangling config path is no longer a symlink: info=%v err=%v", info, err)
	}
	contents, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(contents), "url: \"https://example.org\"") || !strings.Contains(string(contents), "format: plain") {
		t.Fatalf("dangling config target does not contain the update and preserved value: %s", contents)
	}
}

func TestResolveConfigPathSelectsProfilesAndProtectsExternalFiles(t *testing.T) {
	root := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", root)
	path, writable, err := resolveConfigPath("")
	if err != nil || !writable || path != filepath.Join(root, "apimgr", "dict", "cli.yml") {
		t.Fatalf("default config path = %q, writable=%v, err=%v", path, writable, err)
	}
	path, writable, err = resolveConfigPath("test")
	if err != nil || !writable || path != filepath.Join(root, "apimgr", "dict", "test.yml") {
		t.Fatalf("profile config path = %q, writable=%v, err=%v", path, writable, err)
	}
	external := t.TempDir() + "/custom.yaml"
	if err := os.WriteFile(external, []byte("server:\n  url: https://dict.example.test\n"), 0600); err != nil {
		t.Fatal(err)
	}
	path, writable, err = resolveConfigPath(external)
	if err != nil || writable || path != external {
		t.Fatalf("external config path = %q, writable=%v, err=%v", path, writable, err)
	}
	if _, _, err := resolveConfigPath(t.TempDir() + "/missing.yml"); err == nil {
		t.Fatal("missing external config file was accepted")
	}
}

func TestEnsureClientConfigCreatesPrivateDefaultsOnlyForWritableProfiles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "cli.yml")
	if err := ensureClientConfig(path, true); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("config mode = %04o; want 0600", info.Mode().Perm())
	}
	config, err := readConfig(path)
	if err != nil || config.timeout != "30s" || config.retry != 3 || config.retryDelay != "1s" || config.outputFormat != "table" || config.specVersion != currentClientSpecVersion() {
		t.Fatalf("default config = %#v, %v", config, err)
	}
	external := filepath.Join(t.TempDir(), "external.yml")
	if err := ensureClientConfig(external, false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(external); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("read-only external config was created: %v", err)
	}
}

func TestInvalidClientConfigUsesConfigurationExitCode(t *testing.T) {
	for _, content := range []string{"server: [invalid", "server:\n  timeout: invalid\n", "server:\n  api_version: v0\n", "output:\n  format: yaml\n", "terminal:\n  color: automatic\n", "terminal:\n  emoji: maybe\n", "terminal:\n  pager: sometimes\n", "cache:\n  response_expiry: invalid\n", "cache:\n  max_size: 0MB\n", "logging:\n  level: trace\n", "logging:\n  rotate: never,1MB\n", "logging:\n  retention: 0d\n"} {
		path := filepath.Join(t.TempDir(), "cli.yml")
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := readConfig(path); err == nil || exitCode(err) != 78 {
			t.Fatalf("invalid config %q exit = %d, err = %v; want 78", content, exitCode(err), err)
		}
	}
}

func TestClientDiagnosticCatalogCoverageAcrossLocales(t *testing.T) {
	keys := []string{
		"cli.action.close_configuration", "cli.action.close_replacement", "cli.action.close_update",
		"cli.action.connect_server", "cli.action.create_configuration", "cli.action.create_config_directory",
		"cli.action.create_download_request", "cli.action.create_log_directory", "cli.action.create_request",
		"cli.action.create_staging_file", "cli.action.create_update_directory", "cli.action.download_update",
		"cli.action.encode_audit_event", "cli.action.flush_replacement", "cli.action.flush_update",
		"cli.action.flush_audit_event", "cli.action.inspect", "cli.action.inspect_config",
		"cli.action.locate_client", "cli.action.locate_update_directory", "cli.action.open",
		"cli.action.open_audit_log", "cli.action.read", "cli.action.read_api_response",
		"cli.action.read_update_confirmation", "cli.action.replace_client", "cli.action.send_request",
		"cli.action.resolve_config_path", "cli.action.resolve_default_config_directory",
		"cli.action.resolve_home_directory", "cli.action.resolve_client_path",
		"cli.action.resolve_config_directory", "cli.action.rotate_audit_log", "cli.action.secure_audit_log",
		"cli.action.secure_configuration", "cli.action.secure_config_directory",
		"cli.action.secure_log_directory", "cli.action.set_replacement_permissions",
		"cli.action.stage_replacement", "cli.action.write_configuration", "cli.action.write_update",
		"cli.action.write_audit_event",
		"cli.error.api_detail", "cli.error.api_no_response",
		"cli.error.config_path", "cli.error.config_missing_external", "cli.error.config_io",
		"cli.error.config_parse", "cli.error.config_syntax", "cli.error.config_multiple_documents",
		"cli.error.config_too_large", "cli.error.config_symlink_loop", "cli.error.config_invalid", "cli.error.cache_path",
		"cli.error.client_already_running", "cli.error.client_lock_invalid", "cli.error.localappdata_missing",
		"cli.setup.connected",
		"cli.error.discovery_empty_server", "cli.error.discovery_detail", "cli.error.discovery_redirect_host",
		"cli.error.discovery_redirect_limit", "cli.error.discovery_status", "cli.error.discovery_invalid",
		"cli.error.discovery_project", "cli.error.update_redirect_https", "cli.error.update_redirect_host",
		"cli.error.update_redirect_limit", "cli.error.update_metadata_invalid", "cli.error.update_detail",
		"cli.error.update_file_invalid", "cli.error.update_status", "cli.error.update_write_denied",
		"cli.error.update_owner_missing", "cli.error.update_audit_failed", "cli.error.log_fallback",
		"cli.error.log_detail", "cli.error.log_not_regular", "cli.error.log_policy_invalid",
		"cli.error.log_archive_exists", "cli.error.log_path_invalid", "cli.error.log_parent_missing",
		"cli.error.log_owner_missing", "cli.error.log_localappdata_missing",
	}
	for _, locale := range []string{"en", "es", "fr", "de", "it", "ar"} {
		for _, key := range keys {
			message := clientDiagnostic(locale, key, "{action}", "test", "{detail}", "detail", "{field}", "field", "{expected}", "expected", "{path}", "/path", "{directory}", "/directory", "{project}", "dict", "{status}", "503", "{server}", "dict", "{version}", "1.2.3")
			if message == key || strings.Contains(message, "{") {
				t.Errorf("locale %s key %s rendered unresolved text %q", locale, key, message)
			}
		}
	}
}

func TestClientResetErrorsUseLocalizedMessages(t *testing.T) {
	for _, test := range []struct {
		err error
		key string
	}{
		{errClientAlreadyRunning, "cli.error.client_already_running"},
		{errClientInstanceLockInvalid, "cli.error.client_lock_invalid"},
		{errClientLocalAppDataMissing, "cli.error.localappdata_missing"},
	} {
		if got, want := clientResetError("fr", test.err).Error(), i18n.Text("fr", test.key); got != want {
			t.Errorf("clientResetError(%q) = %q, want %q", test.key, got, want)
		}
	}
}

func TestClientConfigSyntaxErrorsAreLocalized(t *testing.T) {
	for _, test := range []struct {
		name    string
		content []byte
		key     string
	}{
		{name: "invalid YAML", content: []byte("server: [invalid\n"), key: "cli.error.config_syntax"},
		{name: "multiple documents", content: []byte("server:\n  url: https://one.example\n---\nserver:\n  url: https://two.example\n"), key: "cli.error.config_multiple_documents"},
		{name: "too large", content: []byte(strings.Repeat("#", 64<<10+1)), key: "cli.error.config_too_large"},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "cli.yml")
			if err := os.WriteFile(path, test.content, 0600); err != nil {
				t.Fatal(err)
			}
			_, err := readConfig(path, "fr")
			if err == nil || exitCode(err) != 78 || err.Error() != i18n.Text("fr", test.key) {
				t.Fatalf("readConfig error = %v, want localized %s", err, test.key)
			}
		})
	}
}

func TestClientConfigSymlinkLoopErrorIsLocalized(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "cli.yml")
	second := filepath.Join(directory, "second.yml")
	if err := os.Symlink(second, path); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if err := os.Symlink(path, second); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	err := writeConfig(path, clientConfig{server: "https://dict.example", original: []byte("server:\n  url: old\n")}, "fr")
	if err == nil || err.Error() != i18n.Text("fr", "cli.error.config_symlink_loop") {
		t.Fatalf("writeConfig symlink loop error = %v", err)
	}
}

func TestClientServerHelpUsesCurrentConfigurationKeysAcrossLocales(t *testing.T) {
	for _, locale := range []string{"ar", "de", "en", "es", "fr", "it"} {
		for _, key := range []string{"cli.error.interactive_terminal", "cli.error.no_server", "cli.error.interactive_server_required"} {
			message := i18n.Text(locale, key)
			if !strings.Contains(message, "server.url") || !strings.Contains(message, "DICT_SERVER_URL") {
				t.Errorf("locale %s key %s does not name the current server settings: %q", locale, key, message)
			}
			if strings.Contains(message, "server.primary") || strings.Contains(message, "DICT_SERVER_PRIMARY") {
				t.Errorf("locale %s key %s names obsolete server settings: %q", locale, key, message)
			}
		}
	}
}

func TestReadConfigValidationDiagnosticUsesSelectedLocale(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cli.yml")
	if err := os.WriteFile(path, []byte("server:\n  timeout: invalid\n"), 0600); err != nil {
		t.Fatal(err)
	}
	_, err := readConfig(path, "fr")
	if err == nil || !strings.Contains(err.Error(), "Valeur de configuration CLI invalide") || !strings.Contains(err.Error(), "server.timeout") {
		t.Fatalf("readConfig error = %v; want a localized timeout diagnostic", err)
	}
}

func TestClientConfigReadsRuntimeSettings(t *testing.T) {
	path := t.TempDir() + "/cli.yml"
	contents := "server:\n  url: https://dict.example.test\n  api_version: v2\n  timeout: 12s\noutput:\n  format: plain\n  quiet: true\n  verbose: true\nterminal:\n  color: false\n  emoji: true\n  pager: never\ncache:\n  response_expiry: 8s\n  max_size: 2MB\ndefaults:\n  lang: fr\n  database: eng-fra\n  strategy: prefix\n  language: fr\ndebug: false\n"
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	config, err := readConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if config.server != "https://dict.example.test" || config.apiVersion != "v2" || config.timeout != "12s" || config.outputFormat != "plain" || config.outputColor != "false" || config.outputEmoji != "true" || config.outputPager != "never" || !config.outputQuiet || !config.outputVerbose || !config.cache.enabled || config.cache.ttl != 8*time.Second || config.cache.maxBytes != 2<<20 || config.language != "fr" || config.defaultFlags["database"] != "eng-fra" || config.defaultFlags["strategy"] != "prefix" || config.defaultFlags["language"] != "fr" || config.debug {
		t.Fatalf("client config settings were not loaded: %#v", config)
	}
}

func TestClientConfigReadsTUIPreferencesAndUsesDocumentedDefaults(t *testing.T) {
	defaults, err := readConfig(filepath.Join(t.TempDir(), "missing.yml"))
	if err != nil || !defaults.tuiMouse || !defaults.tuiUnicode || defaults.tuiTheme != "dark" || !defaults.cache.enabled || defaults.cache.ttl != 5*time.Minute || defaults.cache.maxBytes != 100<<20 {
		t.Fatalf("default preferences = mouse:%t unicode:%t theme:%q cache:%+v err=%v", defaults.tuiMouse, defaults.tuiUnicode, defaults.tuiTheme, defaults.cache, err)
	}
	path := filepath.Join(t.TempDir(), "cli.yml")
	if err := os.WriteFile(path, []byte("tui:\n  mouse: false\n  unicode: false\n  theme: light\n"), 0600); err != nil {
		t.Fatal(err)
	}
	config, err := readConfig(path)
	if err != nil || config.tuiMouse || config.tuiUnicode || config.tuiTheme != "light" {
		t.Fatalf("configured TUI preferences = mouse:%t unicode:%t theme:%q err=%v", config.tuiMouse, config.tuiUnicode, config.tuiTheme, err)
	}
	if err := os.WriteFile(path, []byte("tui:\n  theme: invalid\n"), 0600); err != nil {
		t.Fatal(err)
	}
	config, err = readConfig(path)
	if err != nil || config.tuiTheme != "dark" {
		t.Fatalf("invalid TUI theme fallback = %q, err=%v", config.tuiTheme, err)
	}
}

func TestResolveClientTokenPriorityAndFiles(t *testing.T) {
	root := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", root)
	t.Setenv("DICT_TOKEN", "environment-token")
	configPath := filepath.Join(root, "external", "cli.yml")
	configuredFile := filepath.Join(root, "apimgr", projectName, "token.dat")
	if err := os.MkdirAll(filepath.Dir(configuredFile), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configuredFile, []byte("configured-file-token"), 0600); err != nil {
		t.Fatal(err)
	}
	config := clientConfig{token: "config-token", tokenFile: "token.dat"}
	got, err := resolveClientToken("flag-token", "", config, configPath, "en")
	if err != nil || got.value != "flag-token" {
		t.Fatalf("--token selection = %#v, %v", got, err)
	}
	got, err = resolveClientToken("", "", config, configPath, "en")
	if err != nil || got.value != "environment-token" {
		t.Fatalf("environment selection = %#v, %v", got, err)
	}
	if err := os.Unsetenv("DICT_TOKEN"); err != nil {
		t.Fatal(err)
	}
	got, err = resolveClientToken("", "", config, configPath, "en")
	if err != nil || got.value != "configured-file-token" {
		t.Fatalf("configured token file selection = %#v, %v", got, err)
	}
	if got, err = resolveClientToken("", filepath.Join(root, "missing"), config, configPath, "en"); err == nil || exitCode(err) != 74 || got.value != "" {
		t.Fatalf("unreadable token file = %#v, %v; want exit 74", got, err)
	}
}

func TestPrepareClientTokenPersistenceRequiresConfirmedValidity(t *testing.T) {
	valid := "own_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	invalid := "own_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	for _, test := range []struct {
		name         string
		configured   string
		responses    map[string]int
		wantSaved    bool
		wantRequests int
	}{
		{name: "empty config accepts confirmed valid token", responses: map[string]int{valid: http.StatusOK}, wantSaved: true, wantRequests: 1},
		{name: "valid configured token cannot be replaced", configured: invalid, responses: map[string]int{invalid: http.StatusOK}, wantRequests: 1},
		{name: "invalid configured token can be replaced", configured: invalid, responses: map[string]int{invalid: http.StatusUnauthorized, valid: http.StatusOK}, wantSaved: true, wantRequests: 2},
		{name: "indeterminate existing token blocks replacement", configured: invalid, responses: map[string]int{invalid: http.StatusInternalServerError}, wantRequests: 1},
		{name: "invalid supplied token is not persisted", responses: map[string]int{valid: http.StatusOK}, wantRequests: 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			requests := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests++
				if r.URL.Path != "/api/v2/server/auth/check" {
					t.Errorf("auth check path = %q", r.URL.Path)
				}
				w.WriteHeader(test.responses[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")])
			}))
			defer server.Close()
			parsed, err := url.Parse(server.URL)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "cli.yml")
			config := clientConfig{token: test.configured, server: server.URL, original: []byte("server:\n  url: " + strconvQuote(server.URL) + "\n")}
			candidate := valid
			if test.name == "invalid supplied token is not persisted" {
				candidate = "malformed"
			}
			selected := tokenSelection{value: candidate, flagValue: candidate}
			got, err := prepareClientToken(parsed, path, true, &config, selected, candidate, "v2", time.Second)
			if err != nil || got != candidate {
				t.Fatalf("prepareClientToken() = %q, %v", got, err)
			}
			if requests != test.wantRequests {
				t.Fatalf("auth check requests = %d; want %d", requests, test.wantRequests)
			}
			if test.wantSaved {
				loaded, err := readConfig(path)
				if err != nil || loaded.token != candidate {
					t.Fatalf("persisted token = %q, %v", loaded.token, err)
				}
			} else if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("config changed without confirmation: stat error %v", err)
			}
		})
	}
}

func TestRequestAndPrint(t *testing.T) {
	t.Setenv("DICT_TOKEN", "client-test-token")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/dictionaries" {
			t.Errorf("request path = %s", r.URL.Path)
		}
		if r.Header.Get("User-Agent") != "dict-cli/devel" {
			t.Errorf("unexpected user agent %q", r.Header.Get("User-Agent"))
		}
		if r.Header.Get("Authorization") != "Bearer client-test-token" {
			t.Errorf("unexpected authorization header %q", r.Header.Get("Authorization"))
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
	if err := requestAndPrint(base, []string{"dictionaries"}, "", "exact", "", "fr", "table", clientToken(), "v1", 30*time.Second, 0, time.Second, false, &output, responseCacheConfig{}, false, nil); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "eng-fra") {
		t.Fatalf("missing API response: %s", output.String())
	}
}

func TestClientRequestVerboseDetailsAreLocalized(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Request-ID", "req-test-1")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"data":[]}`))
	}))
	defer server.Close()
	base, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	var output, details bytes.Buffer
	err = requestAndPrint(base, []string{"dictionaries"}, "", "exact", "", "fr", "json", "", "v1", time.Second, 0, time.Second, false, &output, responseCacheConfig{}, true, &details)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"Serveur : " + server.URL, "ID de requête : req-test-1", "Durée de la requête : "} {
		if !strings.Contains(details.String(), expected) {
			t.Errorf("verbose details omitted %q: %s", expected, details.String())
		}
	}
}

func TestPresentCLIOutputNeverUsesPager(t *testing.T) {
	t.Setenv("PAGER", "command-that-must-not-run")
	var output bytes.Buffer
	content := []byte("result\n")
	if err := presentCLIOutput(&output, content, "plain", "never"); err != nil {
		t.Fatal(err)
	}
	if output.String() != string(content) {
		t.Fatalf("direct output = %q, want %q", output.String(), content)
	}
}

func TestClientRequestKeepsTimeoutContextUntilResponseBodyClose(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		time.Sleep(20 * time.Millisecond)
		_, _ = io.WriteString(w, `{"result":"`+strings.Repeat("x", 4096)+`"}`)
	}))
	defer server.Close()
	request, err := http.NewRequest(http.MethodGet, server.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := doClientRequest(&http.Client{Timeout: time.Second}, request, 0, 0)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	body, readErr := io.ReadAll(response.Body)
	closeErr := response.Body.Close()
	if readErr != nil {
		t.Fatalf("read response body after headers: %v", readErr)
	}
	if closeErr != nil {
		t.Fatalf("close response body: %v", closeErr)
	}
	if !strings.Contains(string(body), strings.Repeat("x", 128)) {
		t.Fatalf("response body was incomplete: %d bytes", len(body))
	}
}

func TestRequestAndPrintAuthenticationExitCodeAndRedaction(t *testing.T) {
	secret := "own_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(status)
			_, _ = w.Write([]byte("invalid credential " + secret))
		}))
		base, err := url.Parse(server.URL)
		if err != nil {
			server.Close()
			t.Fatal(err)
		}
		err = requestAndPrint(base, []string{"dictionaries"}, "", "exact", "", "en", "json", secret, "v1", time.Second, 0, time.Second, false, &bytes.Buffer{}, responseCacheConfig{}, false, nil)
		server.Close()
		if err == nil || exitCode(err) != 77 {
			t.Errorf("HTTP %d exit = %d, err = %v; want 77", status, exitCode(err), err)
		}
		if strings.Contains(err.Error(), secret) || !strings.Contains(err.Error(), "[redacted]") {
			t.Errorf("HTTP %d error leaked or did not redact the token: %v", status, err)
		}
	}
}

func TestRequestAndPrintUnreachableUsesConnectionExitCode(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	base, err := url.Parse(server.URL)
	if err != nil {
		server.Close()
		t.Fatal(err)
	}
	server.Close()
	err = requestAndPrint(base, []string{"dictionaries"}, "", "exact", "", "en", "json", "", "v1", time.Second, 0, time.Second, false, &bytes.Buffer{}, responseCacheConfig{}, false, nil)
	if err == nil || exitCode(err) != 69 {
		t.Fatalf("unreachable server exit = %d, err = %v; want 69", exitCode(err), err)
	}
}

func TestClientRequestRetriesOnlySpecifiedTransientStatuses(t *testing.T) {
	for _, status := range []int{http.StatusServiceUnavailable, http.StatusInternalServerError} {
		requests := 0
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requests++
			if requests == 1 {
				w.WriteHeader(status)
				return
			}
			_, _ = w.Write([]byte("ok"))
		}))
		request, err := http.NewRequest(http.MethodGet, server.URL, nil)
		if err != nil {
			server.Close()
			t.Fatal(err)
		}
		response, err := doClientRequest(&http.Client{Timeout: time.Second}, request, 1, time.Millisecond)
		if err != nil {
			server.Close()
			t.Fatalf("status %d request failed: %v", status, err)
		}
		_ = response.Body.Close()
		server.Close()
		wantRequests := 1
		if status == http.StatusServiceUnavailable {
			wantRequests = 2
			if response.StatusCode != http.StatusOK {
				t.Fatalf("retried response status = %d", response.StatusCode)
			}
		}
		if requests != wantRequests {
			t.Errorf("status %d requests = %d; want %d", status, requests, wantRequests)
		}
	}
}

func TestClientRequestReturnsLastHTTPStatusWhenRetryWaitExceedsDeadline(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		w.Header().Set("Retry-After", "30")
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer server.Close()
	request, err := http.NewRequest(http.MethodGet, server.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := doClientRequest(&http.Client{Timeout: time.Second}, request, 1, time.Millisecond)
	var statusError *HTTPStatusError
	if response != nil || !errors.As(err, &statusError) || statusError.Status != http.StatusServiceUnavailable {
		t.Fatalf("response = %#v, error = %v; want last HTTP status error", response, err)
	}
	if requests != 1 {
		t.Fatalf("requests = %d; want 1 when Retry-After exceeds deadline", requests)
	}
}

func TestClientEnvironmentOverridesAndOutputFormats(t *testing.T) {
	t.Setenv("DICT_TOKEN", "dict-token")
	t.Setenv("TOKEN", "fallback-token")
	if got := clientToken(); got != "dict-token" {
		t.Fatalf("client token = %q", got)
	}
	t.Setenv("DICT_TOKEN", "")
	if got := clientToken(); got != "fallback-token" {
		t.Fatalf("fallback token = %q", got)
	}
	t.Setenv("DICT_SERVER_TIMEOUT", "7s")
	if got := clientRequestTimeout(""); got != 7*time.Second {
		t.Fatalf("request timeout = %s", got)
	}
	t.Setenv("DICT_SERVER_TIMEOUT", "invalid")
	if got := clientRequestTimeout(""); got != 30*time.Second {
		t.Fatalf("invalid timeout fallback = %s", got)
	}
	if got := clientRequestTimeout("8s"); got != 8*time.Second {
		t.Fatalf("invalid environment timeout did not fall through to config: %s", got)
	}
	for _, format := range []string{"table", "json", "plain"} {
		if !validOutputFormat(format) {
			t.Errorf("valid output format rejected: %q", format)
		}
	}
	if validOutputFormat("text") {
		t.Fatal("obsolete text format was accepted")
	}
	var output strings.Builder
	if err := printResponse(&output, []byte(`{"ok":true,"data":[{"name":"eng-fra","license":"CC0"}]}`), "plain", false); err != nil {
		t.Fatal(err)
	}
	if output.String() != "eng-fra\n" {
		t.Fatalf("plain output = %q", output.String())
	}
	output.Reset()
	if err := printResponse(&output, []byte(`{"ok":true,"data":[{"name":"eng-fra"}]}`), "table", true); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "\x1b[1;38;5;13m") || !strings.Contains(output.String(), "\x1b[0m") {
		t.Fatalf("enabled table color missing ANSI header styling: %q", output.String())
	}
	output.Reset()
	if err := printResponse(&output, []byte(`{"ok":true,"data":[{"name":"eng-fra"}]}`), "table", false); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(output.String(), "\x1b[") {
		t.Fatalf("disabled table color emitted ANSI: %q", output.String())
	}
}

func TestClientSemanticPaletteStylesCommandStatusAndErrors(t *testing.T) {
	if got, want := styleTerminalText("ready", true, "success", "dark"), "\x1b[38;5;10mready\x1b[0m"; got != want {
		t.Fatalf("dark success style = %q, want %q", got, want)
	}
	if got, want := styleTerminalText("failed", true, "error", "light"), "\x1b[38;5;1mfailed\x1b[0m"; got != want {
		t.Fatalf("light error style = %q, want %q", got, want)
	}
	if got := styleTerminalText("plain", false, "error", "dark"); got != "plain" {
		t.Fatalf("disabled semantic style = %q, want plain text", got)
	}
	if statusColorRole("healthy") != "success" || statusColorRole("degraded") != "warning" || statusColorRole("unhealthy") != "error" {
		t.Fatal("health status values did not map to semantic palette roles")
	}

	var output strings.Builder
	rows := []any{map[string]any{"status": "healthy"}, map[string]any{"status": "unhealthy"}}
	if err := writeTable(&output, rows, true); err != nil {
		t.Fatal(err)
	}
	for _, sequence := range []string{"\x1b[1;38;5;13m", "\x1b[38;5;10mhealthy\x1b[0m", "\x1b[38;5;9munhealthy\x1b[0m"} {
		if !strings.Contains(output.String(), sequence) {
			t.Errorf("semantic table palette missing %q: %q", sequence, output.String())
		}
	}

	wrapped := styledClientError{err: usageError{message: "bad input"}, theme: "dark"}
	if got := wrapped.Error(); got != "\x1b[38;5;9mbad input\x1b[0m" || exitCode(wrapped) != 2 {
		t.Fatalf("styled error = %q with exit %d; want colored error and usage exit 2", got, exitCode(wrapped))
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
	t.Setenv("LC_ALL", "")
	t.Setenv("LANG", "fr_FR.UTF-8")
	if got, ok := normalizeLanguage("auto"); !ok || got != "fr" {
		t.Fatalf("automatic language = %q, %v; want fr, true", got, ok)
	}
	query := commandQuery([]string{"list"}, "", "exact", "it")
	if query.Get("language") != "it" {
		t.Fatalf("content language filter = %q, want it", query.Get("language"))
	}
}

func TestAutomaticLanguageUsesLCALLBeforeLANG(t *testing.T) {
	t.Setenv("LANG", "fr_FR.UTF-8")
	t.Setenv("LC_ALL", "de_DE.UTF-8")
	if got, ok := normalizeLanguage("auto"); !ok || got != "de" {
		t.Fatalf("LC_ALL language = %q, %v; want de, true", got, ok)
	}
	t.Setenv("LC_ALL", "C")
	if got, ok := normalizeLanguage("auto"); !ok || got != "en" {
		t.Fatalf("C locale fallback = %q, %v; want en, true", got, ok)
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
	if !errors.As(err, &usage) || !strings.Contains(err.Error(), "requires a terminal") || !strings.Contains(err.Error(), "server.url") {
		t.Fatalf("headless interactive run error = %v", err)
	}
	if code := exitCode(err); code != 2 {
		t.Fatalf("headless usage exit code = %d, want 2", code)
	}
	output.Reset()
	if err := run([]string{"--shell", "--help"}, strings.NewReader(""), &output, &output); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "--shell completions [SHELL]") {
		t.Fatalf("shell command help missing completion usage: %s", output.String())
	}
}

func TestAutomaticDisplayModeMapsUnavailableGUIToTUIOrHeadless(t *testing.T) {
	tests := []struct {
		name     string
		display  bool
		remote   bool
		gui      bool
		terminal bool
		term     string
		want     clientDisplayMode
	}{
		{name: "local display without GUI build uses TUI", display: true, terminal: true, term: "xterm", want: clientDisplayTUI},
		{name: "remote display uses TUI even with GUI support", display: true, remote: true, gui: true, terminal: true, term: "xterm", want: clientDisplayTUI},
		{name: "local display with GUI build uses GUI", display: true, gui: true, terminal: true, term: "xterm", want: clientDisplayGUI},
		{name: "no terminal maps to headless", display: true, term: "xterm", want: clientDisplayHeadless},
		{name: "dumb terminal uses CLI mode", display: true, gui: true, terminal: true, term: "dumb", want: clientDisplayCLI},
		{name: "terminal without display uses TUI", terminal: true, term: "xterm", want: clientDisplayTUI},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := autoClientDisplayMode(test.display, test.remote, test.gui, test.terminal, test.term); got != test.want {
				t.Fatalf("automatic display mode = %q; want %q", got, test.want)
			}
		})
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
	if err := runInteractive(input, &output, &stderr, "", "en", path, true, clientConfig{}, "", "v1", "table", 30*time.Second, 0, time.Second, false, false, "dark"); err != nil {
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
	if strings.Contains(output.String(), "🚀") || strings.Contains(output.String(), "Server:") {
		t.Fatalf("CLI printed a startup banner: %q", output.String())
	}
}
