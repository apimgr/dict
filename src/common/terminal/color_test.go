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

	if ColorEnabledFor("on", true, "1", "dumb") {
		t.Fatal("NO_COLOR must disable color even with --color=on")
	}
	if !ColorEnabledFor("on", true, "", "dumb") {
		t.Fatal("--color=on should enable ANSI on a TTY under TERM=dumb")
	}
	for _, value := range []string{"yes", "true", "1"} {
		if ColorEnabledFor(value, true, "", "dumb") {
			t.Errorf("truthy alias %q must not override TERM=dumb", value)
		}
	}
	if ColorEnabledFor("auto", true, "1", "xterm") {
		t.Fatal("auto color ignored NO_COLOR")
	}
	if ColorEnabledFor("off", true, "", "xterm") {
		t.Fatal("color=off enabled ANSI output")
	}
	for _, value := range []string{"yes", "true", "1", "enabled"} {
		if !ValidateColorMode(value) || !ColorEnabledFor(value, true, "", "xterm") {
			t.Errorf("truthy color value %q was not accepted", value)
		}
	}
	for _, value := range []string{"no", "false", "0", "disabled"} {
		if !ValidateColorMode(value) || ColorEnabledFor(value, true, "", "xterm") {
			t.Errorf("falsey color value %q was not accepted", value)
		}
	}
	if ValidateColorMode("maybe") {
		t.Fatal("invalid color value was accepted")
	}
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
