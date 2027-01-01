package main

import (
	"flag"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf16"
)

type clientCompletionFlag struct {
	name         string
	aliases      []string
	values       []string
	path         string
	kind         string
	defaultValue string
	boolDefault  bool
	usage        string
}

type clientCompletionDefinition struct {
	commands []string
	flags    []clientCompletionFlag
	shells   []string
}

var clientCLICompletionDefinition = clientCompletionDefinition{
	commands: []string{"dictionaries", "list", "define", "search", "match", "entry"},
	flags: []clientCompletionFlag{
		{name: "--help", aliases: []string{"-h"}, kind: "bool", usage: "Show help and exit"},
		{name: "--version", aliases: []string{"-v"}, kind: "bool", usage: "Print version and exit"},
		{name: "--shell", kind: "string", values: []string{"completions", "init"}, usage: "Print shell completions or a shell init command"},
		{name: "--server", kind: "string", defaultValue: "@official", usage: "Server base URL"},
		{name: "--token", kind: "string", usage: "API token for this run"},
		{name: "--token-file", kind: "string", path: "file", usage: "Read the API token from a file"},
		{name: "--config", kind: "string", path: "profile", usage: "Select a cli.yml profile or file"},
		{name: "--update", kind: "bool", values: []string{"check", "yes"}, usage: "Check or install the CLI update"},
		{name: "--debug", kind: "bool", usage: "Enable debug output"},
		{name: "--color", kind: "string", defaultValue: "auto", values: []string{"auto", "on", "off", "true", "false", "yes", "no"}, usage: "Color output: auto, on, or off (boolean values are also accepted)"},
		{name: "--lang", kind: "string", defaultValue: "auto", values: []string{"en", "es", "fr", "ar", "de", "it"}, usage: "Set interface language (default: auto from LC_ALL, then LANG)"},
		{name: "--format", kind: "string", defaultValue: "table", values: []string{"table", "json", "plain"}, usage: "Output format: table, json, or plain"},
		{name: "--database", kind: "string", usage: "Dictionary database name"},
		{name: "--strategy", kind: "string", defaultValue: "exact", usage: "Matching strategy"},
		{name: "--language", kind: "string", usage: "Filter dictionary list by language"},
	},
	shells: []string{"bash", "zsh", "fish", "sh", "dash", "ksh", "powershell", "pwsh"},
}

type clientFlagSet struct {
	strings  map[string]*string
	booleans map[string]*bool
}

func registerClientFlags(flags *flag.FlagSet) clientFlagSet {
	registered := clientFlagSet{strings: make(map[string]*string), booleans: make(map[string]*bool)}
	for _, definition := range clientCLICompletionDefinition.flags {
		name := strings.TrimPrefix(definition.name, "--")
		if definition.kind == "bool" {
			value := flags.Bool(name, definition.boolDefault, definition.usage)
			registered.booleans[definition.name] = value
			for _, alias := range definition.aliases {
				flags.BoolVar(value, strings.TrimPrefix(alias, "-"), definition.boolDefault, definition.usage)
			}
			continue
		}
		defaultValue := definition.defaultValue
		if defaultValue == "@official" {
			defaultValue = OfficialSite
		}
		value := flags.String(name, defaultValue, definition.usage)
		registered.strings[definition.name] = value
		for _, alias := range definition.aliases {
			flags.StringVar(value, strings.TrimPrefix(alias, "-"), defaultValue, definition.usage)
		}
	}
	return registered
}

func clientCompletionCommands() []string {
	return clientCLICompletionDefinition.commands
}

func clientCompletionShells() []string {
	return clientCLICompletionDefinition.shells
}

func clientCompletionFlags() []string {
	var flags []string
	for _, definition := range clientCLICompletionDefinition.flags {
		flags = append(flags, definition.name)
		flags = append(flags, definition.aliases...)
	}
	return flags
}

func clientCompletionForShell(shell, line string, cursor int) []string {
	return clientCompletionSuggestions(line, completionByteCursor(line, shell, cursor))
}

func shellCompletionOutput(action, shell, command string) (string, bool) {
	if action != "completions" && action != "init" {
		return "", false
	}
	if shell == "" {
		return "", false
	}
	if shell == "sh" || shell == "dash" || shell == "ksh" {
		if action == "init" {
			return "# This shell has no programmable completion support.\n", true
		}
		return "", false
	}
	quotedCommand := shellQuote(command)
	switch shell {
	case "bash":
		return "_dict_cli_complete() {\n" +
			"  local line=\"$COMP_LINE\" point=\"$COMP_POINT\"\n" +
			"  local item\n  local -a matches\n" +
			"  while IFS= read -r item; do matches+=(\"$item\"); done < <(" + quotedCommand + " --__complete bash \"$line\" \"$point\" 2>/dev/null)\n" +
			"  COMPREPLY=(\"${matches[@]}\")\n" +
			"}\ncomplete -o default -F _dict_cli_complete " + quotedCommand + "\n", true
	case "zsh":
		functionName := "_dict_cli_" + strings.ReplaceAll(filepath.Base(command), "-", "_")
		return "#compdef " + quotedCommand + "\n" + functionName + "() {\n" +
			"  local output\n  local -a matches\n" +
			"  output=$(" + quotedCommand + " --__complete zsh \"$BUFFER\" \"$CURSOR\" 2>/dev/null)\n" +
			"  matches=(\"${(@f)output}\")\n" +
			"  if (( ${#matches} )); then compadd -- \"${matches[@]}\"; else _files; fi\n" +
			"}\ncompdef " + functionName + " " + quotedCommand + "\n", true
	case "fish":
		functionName := "__dict_cli_complete_" + strings.ReplaceAll(filepath.Base(command), "-", "_")
		return "function " + functionName + "\n" +
			"  set -l line (commandline --cut-at-cursor)\n" +
			"  set -l point (string length --bytes -- \"$line\")\n" +
			"  " + quotedCommand + " --__complete fish \"$line\" \"$point\" 2>/dev/null\n" +
			"end\ncomplete -c " + quotedCommand + " -a '(" + functionName + ")'\n", true
	case "powershell", "pwsh":
		psCommand := strings.ReplaceAll(command, "'", "''")
		return "Register-ArgumentCompleter -CommandName '" + psCommand + "' -ScriptBlock {\n" +
			"  param($wordToComplete, $commandAst, $cursorPosition)\n" +
			"  $line = $commandAst.ToString()\n" +
			"  & '" + psCommand + "' --__complete powershell $line $cursorPosition 2>$null | ForEach-Object {\n" +
			"    [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)\n" +
			"  }\n}\n", true
	default:
		return "", false
	}
}

func shellInitOutput(shell, command string) (string, bool) {
	if shell == "sh" || shell == "dash" || shell == "ksh" {
		return "# This shell has no programmable completion support.\n", true
	}
	_, ok := shellCompletionOutput("completions", shell, command)
	if !ok {
		return "", false
	}
	switch shell {
	case "fish":
		return shellQuote(command) + " --shell completions fish | source\n", true
	case "powershell", "pwsh":
		return "Invoke-Expression (& '" + strings.ReplaceAll(command, "'", "''") + "' --shell completions " + shell + " | Out-String)\n", true
	default:
		return "source <(" + shellQuote(command) + " --shell completions " + shell + ")\n", true
	}
}

func resolveClientShell(value string, positional []string, envShell string) (string, string, bool) {
	if len(positional) > 1 {
		return "", "", false
	}
	shell := ""
	if len(positional) == 1 {
		shell = strings.ToLower(strings.TrimSpace(positional[0]))
	} else {
		shell = strings.ToLower(filepath.Base(strings.TrimSpace(envShell)))
		if shell == "." || shell == "" {
			shell = "bash"
		}
	}
	return strings.ToLower(strings.TrimSpace(value)), shell, shell != ""
}

func normalizeClientFlagArguments(args []string) []string {
	result := make([]string, 0, len(args)+1)
	for _, argument := range args {
		if strings.HasPrefix(argument, "--update=") {
			result = append(result, "--update", strings.TrimPrefix(argument, "--update="))
			continue
		}
		result = append(result, argument)
	}
	return result
}

func clientCompletionSuggestions(line string, cursor int) []string {
	if cursor < 0 || cursor > len(line) {
		cursor = len(line)
	}
	words, trailingSpace := completionWords(line[:cursor])
	active := ""
	if trailingSpace && len(words) > 0 && words[len(words)-1] == "" {
		words = words[:len(words)-1]
	} else if !trailingSpace && len(words) > 0 {
		active = words[len(words)-1]
		words = words[:len(words)-1]
	}
	remaining := line[cursor:]
	if active != "" {
		if split := strings.IndexAny(remaining, " \t\n"); split >= 0 {
			remaining = remaining[split:]
		} else {
			remaining = ""
		}
	}
	trailingWords, _ := completionWords(remaining)
	contextWords := append(append([]string{}, words...), trailingWords...)
	if len(words) == 0 && active == "" {
		return append(append([]string{}, clientCompletionCommands()...), clientCompletionFlags()...)
	}
	current := active
	if separator := strings.IndexByte(current, '='); separator >= 0 {
		flagName := current[:separator]
		prefix := current[:separator+1]
		values := completionValues(flagName)
		switch completionPathKind(flagName) {
		case "profile":
			values = clientConfigSuggestions(current[separator+1:])
		case "file":
			values = clientTokenFileSuggestions(current[separator+1:])
		}
		result := completionFilter(values, current[separator+1:])
		for index := range result {
			result[index] = prefix + result[index]
		}
		return result
	}
	previous := ""
	previousPrevious := ""
	if len(words) > 0 {
		previous = words[len(words)-1]
	}
	if len(words) > 1 {
		previousPrevious = words[len(words)-2]
	}
	if previous == "--shell" {
		return completionFilter(completionValues("--shell"), current)
	}
	if previousParts := strings.SplitN(previous, "=", 2); previousParts[0] == "--shell" && len(previousParts) == 2 && (previousParts[1] == "completions" || previousParts[1] == "init") {
		return completionFilter(clientCompletionShells(), current)
	}
	if (previousPrevious == "--shell" && (previous == "completions" || previous == "init")) || (len(words) > 1 && words[len(words)-2] == "--shell" && (current == "completions" || current == "init")) {
		return completionFilter(clientCompletionShells(), current)
	}
	if values := completionValues(previous); len(values) > 0 {
		return completionFilter(values, current)
	}
	if completionPathKind(previous) == "profile" {
		return completionFilter(clientConfigSuggestions(current), current)
	}
	if completionPathKind(previous) == "file" {
		return completionFilter(clientTokenFileSuggestions(current), current)
	}
	used := make(map[string]bool)
	commandSeen := false
	for _, word := range contextWords[1:] {
		if strings.HasPrefix(word, "--") {
			for _, alias := range completionFlagAliases(strings.SplitN(word, "=", 2)[0]) {
				used[alias] = true
			}
		} else if strings.HasPrefix(word, "-") {
			for _, alias := range completionFlagAliases(word) {
				used[alias] = true
			}
		} else if containsString(clientCompletionCommands(), word) {
			commandSeen = true
		}
	}
	options := make([]string, 0, len(clientCompletionFlags())+len(clientCompletionCommands()))
	for _, option := range clientCompletionFlags() {
		if !used[option] {
			options = append(options, option)
		}
	}
	if !commandSeen {
		options = append(options, clientCompletionCommands()...)
	}
	return completionFilter(options, current)
}

func completionValues(flagName string) []string {
	for _, definition := range clientCLICompletionDefinition.flags {
		if definition.name == flagName || containsString(definition.aliases, flagName) {
			return definition.values
		}
	}
	return nil
}

func completionPathKind(flagName string) string {
	for _, definition := range clientCLICompletionDefinition.flags {
		if definition.name == flagName || containsString(definition.aliases, flagName) {
			return definition.path
		}
	}
	return ""
}

func completionFlagAliases(name string) []string {
	for _, definition := range clientCLICompletionDefinition.flags {
		if definition.name == name || containsString(definition.aliases, name) {
			aliases := append([]string{definition.name}, definition.aliases...)
			return aliases
		}
	}
	return []string{name}
}

func completionWords(line string) ([]string, bool) {
	var words []string
	var word strings.Builder
	quote := rune(0)
	escaped := false
	started := false
	for _, char := range line {
		if escaped {
			word.WriteRune(char)
			escaped = false
			started = true
			continue
		}
		if char == '\\' && quote != '\'' {
			escaped = true
			started = true
			continue
		}
		if quote != 0 {
			if char == quote {
				quote = 0
			} else {
				word.WriteRune(char)
			}
			started = true
			continue
		}
		if char == '\'' || char == '"' {
			quote = char
			started = true
			continue
		}
		if char == ' ' || char == '\t' || char == '\n' {
			if started {
				words = append(words, word.String())
				word.Reset()
				started = false
			}
			continue
		}
		word.WriteRune(char)
		started = true
	}
	trailingSpace := len(line) > 0 && (line[len(line)-1] == ' ' || line[len(line)-1] == '\t' || line[len(line)-1] == '\n')
	if started {
		words = append(words, word.String())
	} else if trailingSpace {
		words = append(words, "")
	}
	return words, trailingSpace
}

func clientConfigProfiles() []string {
	directory, err := os.UserConfigDir()
	if err != nil {
		return nil
	}
	entries, err := os.ReadDir(filepath.Join(directory, "apimgr", projectName))
	if err != nil {
		return nil
	}
	var profiles []string
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		extension := strings.ToLower(filepath.Ext(entry.Name()))
		if extension != ".yml" && extension != ".yaml" {
			continue
		}
		profiles = append(profiles, strings.TrimSuffix(entry.Name(), filepath.Ext(entry.Name())))
	}
	return profiles
}

func clientConfigSuggestions(prefix string) []string {
	if filepath.IsAbs(prefix) || strings.ContainsAny(prefix, `/\\`) || strings.HasPrefix(prefix, "~") {
		root, err := os.UserConfigDir()
		if err != nil {
			return nil
		}
		return clientPathSuggestions(prefix, filepath.Join(root, "apimgr", projectName))
	}
	return clientConfigProfiles()
}

func clientTokenFileSuggestions(prefix string) []string {
	root, err := os.UserConfigDir()
	if err != nil {
		return nil
	}
	return clientPathSuggestions(prefix, filepath.Join(root, "apimgr", projectName))
}

func clientPathSuggestions(prefix, relativeRoot string) []string {
	input := prefix
	if strings.HasPrefix(input, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil
		}
		input = filepath.Join(home, input[2:])
	}
	directoryPart := filepath.Dir(input)
	namePrefix := filepath.Base(input)
	if input == "" {
		directoryPart = "."
		namePrefix = ""
	}
	searchDirectory := directoryPart
	if !filepath.IsAbs(searchDirectory) {
		searchDirectory = filepath.Join(relativeRoot, searchDirectory)
	}
	entries, err := os.ReadDir(searchDirectory)
	if err != nil {
		return nil
	}
	result := make([]string, 0, len(entries))
	for _, entry := range entries {
		if !strings.HasPrefix(entry.Name(), namePrefix) {
			continue
		}
		candidate := entry.Name()
		if directoryPart != "." {
			candidate = filepath.Join(directoryPart, candidate)
		}
		if entry.IsDir() {
			candidate += string(filepath.Separator)
		}
		result = append(result, candidate)
	}
	return result
}

func completionFilter(values []string, prefix string) []string {
	result := make([]string, 0, len(values))
	for _, value := range values {
		if strings.HasPrefix(value, prefix) {
			result = append(result, value)
		}
	}
	return result
}

func containsString(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func shellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "'\\''") + "'"
}

func parseCompletionCursor(value string) int {
	cursor, err := strconv.Atoi(value)
	if err != nil {
		return -1
	}
	return cursor
}

func completionByteCursor(line, shell string, cursor int) int {
	if cursor < 0 {
		return -1
	}
	switch shell {
	case "zsh":
		runes := []rune(line)
		if cursor > len(runes) {
			return len(line)
		}
		return len(string(runes[:cursor]))
	case "powershell", "pwsh":
		units := utf16.Encode([]rune(line))
		if cursor > len(units) {
			return len(line)
		}
		return len(string(utf16.Decode(units[:cursor])))
	default:
		return cursor
	}
}
