package main

import (
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/apimgr/dict/src/common/i18n"
)

func TestResolveClientShellSupportsExplicitAndAutomaticShells(t *testing.T) {
	action, shell, ok := resolveClientShell("completions", nil, "/usr/bin/bash")
	if !ok || action != "completions" || shell != "bash" {
		t.Fatalf("automatic shell resolution = %q, %q, %t", action, shell, ok)
	}
	action, shell, ok = resolveClientShell("init", []string{"pwsh"}, "")
	if !ok || action != "init" || shell != "pwsh" {
		t.Fatalf("explicit shell resolution = %q, %q, %t", action, shell, ok)
	}
	if _, _, ok := resolveClientShell("init", []string{"bash", "zsh"}, ""); ok {
		t.Fatal("multiple shell names were accepted")
	}
	if action, shell, ok := resolveClientShell("completions", nil, ""); !ok || action != "completions" || shell != "bash" {
		t.Fatalf("empty SHELL fallback = %q, %q, %t", action, shell, ok)
	}
}

func TestClientUpdateFlagSupportsEqualsSyntax(t *testing.T) {
	if got, want := normalizeClientFlagArguments([]string{"--update=check", "define", "term"}), []string{"--update", "check", "define", "term"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("normalized update arguments = %v, want %v", got, want)
	}
}

func TestClientShellCompletionScriptsCoverSupportedShells(t *testing.T) {
	for _, shell := range []string{"bash", "zsh", "fish", "powershell", "pwsh"} {
		script, ok := shellCompletionOutput("completions", shell, "dict-cli")
		if !ok || !strings.Contains(script, "--__complete") {
			t.Errorf("completion script for %s = %q, %t", shell, script, ok)
		}
		init, ok := shellInitOutput(shell, "dict-cli")
		if !ok || init == "" {
			t.Errorf("init script for %s = %q, %t", shell, init, ok)
		}
	}
	if _, ok := shellCompletionOutput("completions", "sh", "dict-cli"); ok {
		t.Fatal("sh completion unexpectedly succeeded")
	}
	for _, shell := range []string{"sh", "dash", "ksh"} {
		init, ok := shellInitOutput(shell, "dict-cli")
		if !ok || !strings.HasPrefix(init, "#") {
			t.Errorf("safe no-op init for %s = %q, %t", shell, init, ok)
		}
	}
	if _, ok := shellCompletionOutput("completions", "unknown", "dict-cli"); ok {
		t.Fatal("unknown shell unexpectedly succeeded")
	}
}

func TestClientCompletionSuggestionsHandleValuesOrderAndRepeats(t *testing.T) {
	cases := []struct {
		line string
		want []string
	}{
		{"dict-cli --for", []string{"--format"}},
		{"dict-cli --format ", []string{"table", "json", "plain"}},
		{"dict-cli --format=j", []string{"--format=json"}},
		{"dict-cli --shell ", []string{"completions", "init"}},
		{"dict-cli --shell completions ", clientCompletionShells()},
		{"dict-cli define --color ", []string{"auto", "on", "off", "true", "false", "yes", "no"}},
	}
	for _, test := range cases {
		if got := clientCompletionSuggestions(test.line, -1); !reflect.DeepEqual(got, test.want) {
			t.Errorf("suggestions for %q = %v, want %v", test.line, got, test.want)
		}
	}
	got := clientCompletionSuggestions("dict-cli --format json ", -1)
	if containsString(got, "--format") {
		t.Fatalf("completed flag was suggested again: %v", got)
	}
	if containsString(clientCompletionSuggestions("dict-cli -h ", -1), "--help") || containsString(clientCompletionSuggestions("dict-cli --help ", -1), "-h") {
		t.Fatal("help flag alias was offered after its peer was used")
	}
	if containsString(clientCompletionSuggestions("dict-cli -v ", -1), "--version") || containsString(clientCompletionSuggestions("dict-cli --version ", -1), "-v") {
		t.Fatal("version flag alias was offered after its peer was used")
	}
	if !containsString(clientCompletionSuggestions("dict-cli --format json define ", -1), "--database") {
		t.Fatal("global flags were not offered after a command")
	}
}

func TestClientCompletionSuggestionsReadProfileNamesAtRuntime(t *testing.T) {
	root := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", root)
	profileDir := filepath.Join(root, "apimgr", projectName)
	if err := os.MkdirAll(profileDir, 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"work.yml", "personal.yaml", "not-a-profile.json", "secret.txt"} {
		if err := os.WriteFile(filepath.Join(profileDir, name), []byte("{}\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if got, want := clientCompletionSuggestions("dict-cli --config ", -1), []string{"personal", "work"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("profile suggestions = %v, want %v", got, want)
	}
	if got, want := clientCompletionSuggestions("dict-cli --token-file s", -1), []string{"secret.txt"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("token-file suggestions = %v, want %v", got, want)
	}
}

func TestCompletionCursorUsesShellPositionUnits(t *testing.T) {
	line := "dict-cli define café --for"
	zshCursor := len([]rune(line))
	if got := completionByteCursor(line, "zsh", zshCursor); got != len(line) {
		t.Fatalf("zsh cursor = %d, want byte offset %d", got, len(line))
	}
	line = "dict-cli define 😀 --for"
	powershellCursor := len(utf16.Encode([]rune(line)))
	if got := completionByteCursor(line, "powershell", powershellCursor); got != len(line) {
		t.Fatalf("PowerShell cursor = %d, want byte offset %d", got, len(line))
	}
	if got := clientCompletionSuggestions(line, completionByteCursor(line, "powershell", powershellCursor)); !containsString(got, "--format") {
		t.Fatalf("PowerShell completion after a multibyte argument = %v", got)
	}
}

func TestClientCompletionDefinitionMatchesLocalizedHelp(t *testing.T) {
	for _, locale := range []string{"en", "es", "fr", "ar", "de", "it"} {
		help := i18n.Text(locale, "cli.help")
		for _, command := range clientCompletionCommands() {
			if !strings.Contains(help, command) {
				t.Errorf("%s help does not document completion command %q", locale, command)
			}
		}
		for _, flag := range clientCompletionFlags() {
			if !strings.Contains(help, flag) {
				t.Errorf("%s help does not document completion flag %q", locale, flag)
			}
		}
	}
}

func TestEverySupportedShellCompletesBothCommandAndFlagOrders(t *testing.T) {
	for _, shell := range []string{"bash", "zsh", "fish", "powershell", "pwsh"} {
		t.Run(shell, func(t *testing.T) {
			cases := []struct {
				line   string
				cursor int
				want   string
			}{
				{line: "dict-cli define --for", cursor: len("dict-cli define --for"), want: "--format"},
				{line: "dict-cli --for define", cursor: len("dict-cli --for"), want: "--format"},
				{line: "dict-cli define --format ", cursor: len("dict-cli define --format "), want: "json"},
			}
			for _, test := range cases {
				position := shellCursorPosition(test.line, shell, test.cursor)
				var stdout, stderr strings.Builder
				if err := run([]string{"--__complete", shell, test.line, strconv.Itoa(position)}, strings.NewReader(""), &stdout, &stderr); err != nil {
					t.Fatalf("completion run for %q failed: %v; stderr: %s", test.line, err, stderr.String())
				}
				if !containsString(strings.Split(strings.TrimSpace(stdout.String()), "\n"), test.want) {
					t.Errorf("completion for %q at %d = %q, missing %q", test.line, test.cursor, stdout.String(), test.want)
				}
			}
		})
	}
}

func shellCursorPosition(line, shell string, bytePosition int) int {
	prefix := line[:bytePosition]
	switch shell {
	case "zsh":
		return len([]rune(prefix))
	case "powershell", "pwsh":
		return len(utf16.Encode([]rune(prefix)))
	default:
		return bytePosition
	}
}
