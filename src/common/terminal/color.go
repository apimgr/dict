package terminal

import (
	"flag"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/apimgr/dict/src/config"
)

func AddColorFlag(flags *flag.FlagSet) *string {
	return flags.String("color", "auto", "Color output: auto, on, or off (boolean values are also accepted)")
}

func ColorEnabled(mode string, output io.Writer, noColor, term string, configured ...*bool) bool {
	return ColorEnabledFor(mode, writerIsTerminal(output), noColor, term, configured...)
}

func IsTerminal(output io.Writer) bool {
	return writerIsTerminal(output)
}

func Width(output *os.File) int {
	if output != nil {
		if width := widthFromTTY(output); width > 0 {
			return width
		}
	}
	if columns, err := strconv.Atoi(os.Getenv("COLUMNS")); err == nil && columns > 0 {
		return columns
	}
	return 80
}

func ColorEnabledFor(mode string, stdoutIsTerminal bool, noColor, term string, configured ...*bool) bool {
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
	if value, ok := environmentBoolean("DICT_OUTPUT_COLOR"); ok {
		return value
	}
	if len(configured) > 0 && configured[0] != nil {
		return *configured[0]
	}
	return true
}

func EmojiEnabled(output io.Writer, noColor, term string, configured ...*bool) bool {
	return EmojiEnabledFor(writerIsTerminal(output), noColor, term, configured...)
}

func EmojiEnabledFor(stdoutIsTerminal bool, noColor, term string, configured ...*bool) bool {
	if !stdoutIsTerminal || noColor != "" || term == "dumb" {
		return false
	}
	if value, ok := environmentBoolean("DICT_OUTPUT_EMOJI"); ok {
		return value
	}
	if len(configured) > 0 && configured[0] != nil {
		return *configured[0]
	}
	return true
}

func writerIsTerminal(output io.Writer) bool {
	file, ok := output.(*os.File)
	if !ok {
		return false
	}
	info, err := file.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

func environmentBoolean(name string) (bool, bool) {
	value, ok := os.LookupEnv(name)
	if !ok || value == "" {
		return false, false
	}
	enabled, err := config.ParseBool(value, false)
	return enabled, err == nil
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
