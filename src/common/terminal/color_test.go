package terminal

import (
	"os"
	"testing"
)

func TestColorEnabledHonorsStreamAndOverrides(t *testing.T) {
	pipe, err := os.CreateTemp(t.TempDir(), "output")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pipe.Close() }()
	if ColorEnabled("yes", pipe, "", "xterm") {
		t.Fatal("color enabled for file output")
	}

	if !ColorEnabled("yes", os.Stdout, "1", "dumb") && isTerminal(os.Stdout) {
		t.Fatal("explicit color should override NO_COLOR and TERM=dumb on a terminal")
	}
	if ColorEnabled("auto", os.Stdout, "1", "xterm") && isTerminal(os.Stdout) {
		t.Fatal("auto color ignored NO_COLOR")
	}
	if ColorEnabled("no", os.Stdout, "", "xterm") && isTerminal(os.Stdout) {
		t.Fatal("color=no enabled ANSI output")
	}
}

func isTerminal(file *os.File) bool {
	info, err := file.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

func TestShellCompletion(t *testing.T) {
	for _, shell := range []string{"bash", "zsh", "fish"} {
		if output, ok := ShellCompletion(shell, "dict", "--help --version"); !ok || output == "" {
			t.Errorf("ShellCompletion(%q) = %q, %v", shell, output, ok)
		}
	}
	if _, ok := ShellCompletion("unknown", "dict", "--help"); ok {
		t.Fatal("unknown shell was accepted")
	}
}

func TestCommandHelpPreScan(t *testing.T) {
	for _, argument := range []string{"--help", "-h", "help"} {
		if !HasCommandHelp([]string{"--shell", argument}, "shell") {
			t.Errorf("command help not detected for %q", argument)
		}
	}
	if HasCommandHelp([]string{"--color", "--help"}, "shell") {
		t.Fatal("help for another flag was treated as shell help")
	}
}
