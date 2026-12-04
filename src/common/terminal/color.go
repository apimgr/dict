package terminal

import (
	"flag"
	"io"
	"os"
	"strings"
)

func AddColorFlag(flags *flag.FlagSet) *string {
	return flags.String("color", "auto", "Color output: auto, yes, or no")
}

func ColorEnabled(mode string, output io.Writer, noColor string, term string) bool {
	file, ok := output.(*os.File)
	if !ok {
		return false
	}
	info, err := file.Stat()
	if err != nil || info.Mode()&os.ModeCharDevice == 0 {
		return false
	}
	mode = strings.ToLower(mode)
	if mode == "no" {
		return false
	}
	if term == "dumb" {
		return mode == "yes"
	}
	if mode == "yes" {
		return true
	}
	return noColor == ""
}

func ValidateColorMode(mode string) bool {
	switch strings.ToLower(mode) {
	case "auto", "yes", "no":
		return true
	default:
		return false
	}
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
