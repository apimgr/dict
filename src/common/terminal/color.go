package terminal

import (
	"flag"
	"io"
	"os"
	"strings"

	"github.com/apimgr/dict/src/config"
)

func AddColorFlag(flags *flag.FlagSet) *string {
	return flags.String("color", "auto", "Color output: auto, on, off, or any truthy/falsey value")
}

func ColorEnabled(mode string, output io.Writer, noColor string, term string) bool {
	file, ok := output.(*os.File)
	if !ok {
		return false
	}
	info, err := file.Stat()
	if err != nil {
		return false
	}
	return ColorEnabledFor(mode, info.Mode()&os.ModeCharDevice != 0, noColor, term)
}

func ColorEnabledFor(mode string, stdoutIsTerminal bool, noColor, term string) bool {
	if !stdoutIsTerminal || noColor != "" {
		return false
	}
	mode = strings.ToLower(strings.TrimSpace(mode))
	if term == "dumb" {
		return mode == "on"
	}
	if mode != "" && mode != "auto" {
		enabled, err := config.ParseBool(mode, false)
		if err == nil {
			return enabled
		}
	}
	return term != "dumb"
}

func ValidateColorMode(mode string) bool {
	if strings.EqualFold(strings.TrimSpace(mode), "auto") {
		return true
	}
	_, err := config.ParseBool(mode, false)
	return err == nil
}

func HasCommandHelp(args []string, command string) bool {
	for index := 0; index+1 < len(args); index++ {
		if args[index] == "--"+command && (args[index+1] == "--help" || args[index+1] == "-h" || args[index+1] == "help") {
			return true
		}
	}
	return false
}

func ShellCompletion(shell, command, flags string) (string, bool) {
	switch shell {
	case "bash":
		return "complete -W '" + flags + "' " + command + "\n", true
	case "zsh":
		return "#compdef " + command + "\n_arguments '*: :(" + flags + ")'\n", true
	case "fish":
		result := "complete -c " + command
		for _, name := range strings.Fields(flags) {
			if strings.HasPrefix(name, "--") {
				result += " -l " + strings.TrimPrefix(name, "--")
			}
		}
		return result + "\n", true
	default:
		return "", false
	}
}
