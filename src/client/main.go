package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/apimgr/dict/src/common/i18n"
	"github.com/apimgr/dict/src/common/terminal"
)

const projectName = "dict"

var Version = "devel"

type usageError struct {
	message string
}

func (e usageError) Error() string { return e.message }

type clientConfig struct {
	server   string
	original []byte
}

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(exitCode(err))
	}
}

func exitCode(err error) int {
	var usage usageError
	if errors.As(err, &usage) {
		return 2
	}
	return 1
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	if terminal.HasCommandHelp(args, "shell") {
		_, _ = fmt.Fprintln(stdout, "Generate shell completion scripts with --shell bash, --shell zsh, or --shell fish.")
		return nil
	}
	flags := flag.NewFlagSet(projectName+"-cli", flag.ContinueOnError)
	flags.SetOutput(stderr)
	serverFlag := flags.String("server", "", "Server base URL")
	shell := flags.String("shell", "", "Generate shell completions: bash, zsh, or fish")
	debug := flags.Bool("debug", false, "Enable debug output")
	color := terminal.AddColorFlag(flags)
	lang := flags.String("lang", "en", "Set interface language")
	output := flags.String("output", "text", "Output format: text or json")
	database := flags.String("database", "", "Dictionary database name")
	strategy := flags.String("strategy", "exact", "Matching strategy")
	language := flags.String("language", "", "Filter dictionary list by language")
	showVersion := flags.Bool("version", false, "Print version and exit")
	flags.BoolVar(showVersion, "v", false, "Print version and exit")
	showHelp := flags.Bool("help", false, "Show help and exit")
	flags.BoolVar(showHelp, "h", false, "Show help and exit")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if !terminal.ValidateColorMode(*color) {
		return errors.New("--color must be auto or a truthy/falsey value (for example on or off)")
	}
	_ = terminal.ColorEnabled(*color, stdout, os.Getenv("NO_COLOR"), os.Getenv("TERM"))
	if *debug {
		_, _ = fmt.Fprintln(stderr, "debug mode enabled")
	}
	if *shell != "" {
		script, ok := terminal.ShellCompletion(*shell, filepath.Base(os.Args[0]), "--help --version --server --output --database --strategy --language --lang --color --debug")
		if !ok {
			return errors.New("--shell must be bash, zsh, or fish")
		}
		_, err := io.WriteString(stdout, script)
		return err
	}
	locale, ok := normalizeLanguage(*lang)
	if !ok {
		return fmt.Errorf("unsupported interface language %q", *lang)
	}
	if *showHelp {
		printHelp(stdout)
		return nil
	}
	if *showVersion {
		_, _ = fmt.Fprintf(stdout, "%s %s\n", filepath.Base(os.Args[0]), Version)
		return nil
	}
	if *output != "text" && *output != "json" {
		return errors.New("--output must be text or json")
	}
	commandArgs := flags.Args()
	if len(commandArgs) == 1 && commandArgs[0] == "help" {
		printHelp(stdout)
		return nil
	}
	if len(commandArgs) == 0 {
		if !isTerminal(stdin) {
			return usageError{message: "interactive mode requires a terminal; configure server.primary in cli.yml, set DICT_SERVER_PRIMARY, or pass --server URL; run dict-cli --help for usage"}
		}
		configPath, err := configPath()
		if err != nil {
			return err
		}
		config, err := readConfig(configPath)
		if err != nil {
			return err
		}
		serverURL := *serverFlag
		if serverURL == "" {
			serverURL = os.Getenv("DICT_SERVER_PRIMARY")
		}
		if serverURL == "" {
			serverURL = config.server
		}
		if serverURL != "" {
			parsed, err := validateServer(serverURL)
			if err != nil {
				return err
			}
			_, configErr := validateServer(config.server)
			if *serverFlag != "" && configErr != nil {
				config.server = parsed.String()
				if err := writeConfig(configPath, config); err != nil {
					return err
				}
			}
			return runInteractive(stdin, stdout, stderr, parsed.String(), locale, configPath, config)
		}
		return runInteractive(stdin, stdout, stderr, "", locale, configPath, config)
	}
	configPath, err := configPath()
	if err != nil {
		return err
	}
	config, err := readConfig(configPath)
	if err != nil {
		return err
	}
	serverURL := *serverFlag
	if serverURL == "" {
		serverURL = os.Getenv("DICT_SERVER_PRIMARY")
	}
	if serverURL == "" {
		serverURL = config.server
	}
	if serverURL == "" {
		return errors.New("no server configured; set DICT_SERVER_PRIMARY or pass --server URL")
	}
	parsed, err := validateServer(serverURL)
	if err != nil {
		return err
	}
	_, configErr := validateServer(config.server)
	if *serverFlag != "" && configErr != nil {
		config.server = parsed.String()
		if err := writeConfig(configPath, config); err != nil {
			return err
		}
	}
	return requestAndPrint(parsed, commandArgs, *database, *strategy, *language, locale, *output, stdout)
}

func requestAndPrint(parsed *url.URL, commandArgs []string, database, strategy, language, locale, output string, stdout io.Writer) error {
	requestPath, err := commandPath(commandArgs)
	if err != nil {
		return err
	}
	requestURL := *parsed
	requestURL.Path = strings.TrimRight(parsed.Path, "/") + requestPath
	requestURL.RawQuery = ""
	query := requestURL.Query()
	for key, values := range commandQuery(commandArgs, database, strategy, language) {
		for _, value := range values {
			query.Add(key, value)
		}
	}
	requestURL.RawQuery = query.Encode()
	request, err := http.NewRequest(http.MethodGet, requestURL.String(), nil)
	if err != nil {
		return fmt.Errorf("create API request: %w", err)
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Accept-Language", locale)
	request.Header.Set("User-Agent", projectName+"-cli/"+Version)
	response, err := (&http.Client{Timeout: 20 * time.Second}).Do(request)
	if err != nil {
		return fmt.Errorf("request dictionary server: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(response.Body, 16<<20))
	if err != nil {
		return fmt.Errorf("read API response: %w", err)
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return fmt.Errorf("server returned %s: %s", response.Status, strings.TrimSpace(string(body)))
	}
	if output == "json" {
		_, err = stdout.Write(append(body, '\n'))
		return err
	}
	return printResponse(stdout, body)
}

func normalizeLanguage(value string) (string, bool) {
	value = strings.ToLower(strings.TrimSpace(value))
	if code, _, found := strings.Cut(value, "-"); found {
		value = code
	}
	for _, locale := range i18n.Supported() {
		if locale.Language == value {
			return value, true
		}
	}
	return "en", true
}

func commandPath(args []string) (string, error) {
	if len(args) == 0 {
		return "", errors.New("a command is required")
	}
	switch args[0] {
	case "dictionaries", "list":
		return "/api/v1/dictionaries", nil
	case "define", "search":
		if len(args) < 2 {
			return "", errors.New("usage: dict-cli define TERM [--server URL]")
		}
		return "/api/v1/definitions", nil
	case "match":
		if len(args) < 2 {
			return "", errors.New("usage: dict-cli match TERM [--strategy STRATEGY]")
		}
		return "/api/v1/matches", nil
	case "entry":
		if len(args) < 3 {
			return "", errors.New("usage: dict-cli entry DATABASE HEADWORD")
		}
		return "/api/v1/entries", nil
	default:
		return "", fmt.Errorf("unknown command %q; run --help", args[0])
	}
}

func commandQuery(args []string, database, strategy, language string) url.Values {
	query := make(url.Values)
	switch args[0] {
	case "dictionaries", "list":
		if language != "" {
			query.Set("language", language)
		}
	case "define", "search":
		query.Set("term", strings.Join(args[1:], " "))
	case "match":
		query.Set("term", strings.Join(args[1:], " "))
		query.Set("strategy", strategy)
	case "entry":
		query.Set("database", args[1])
		query.Set("headword", strings.Join(args[2:], " "))
	}
	if database != "" && (args[0] == "define" || args[0] == "search" || args[0] == "match") {
		query.Set("database", database)
	}
	return query
}

func printResponse(w io.Writer, body []byte) error {
	var value any
	if err := json.Unmarshal(body, &value); err != nil {
		_, err = fmt.Fprintln(w, string(body))
		return err
	}
	pretty, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(w, string(pretty))
	return err
}

func validateServer(value string) (*url.URL, error) {
	parsed, err := url.Parse(value)
	if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Hostname() == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, errors.New("server URL must be an absolute http or https URL without userinfo, query, or fragment")
	}
	return parsed, nil
}

func configPath() (string, error) {
	root, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("resolve user config directory: %w", err)
	}
	return filepath.Join(root, "apimgr", projectName, "cli.yml"), nil
}

func readConfig(path string) (clientConfig, error) {
	file, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return clientConfig{}, nil
	}
	if err != nil {
		return clientConfig{}, fmt.Errorf("open CLI config: %w", err)
	}
	defer func() { _ = file.Close() }()
	contents, err := io.ReadAll(io.LimitReader(file, 64<<10))
	if err != nil {
		return clientConfig{}, fmt.Errorf("read CLI config: %w", err)
	}
	config := clientConfig{original: contents}
	inServer := false
	for _, line := range strings.Split(string(contents), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "server:" {
			inServer = true
			continue
		}
		if line != "" && line[0] != ' ' && line[0] != '\t' {
			inServer = false
		}
		if inServer && strings.HasPrefix(trimmed, "primary:") {
			config.server = strings.Trim(strings.TrimSpace(strings.TrimPrefix(trimmed, "primary:")), `"'`)
		}
	}
	return config, nil
}

func writeConfig(path string, config clientConfig) error {
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0700); err != nil {
		return fmt.Errorf("create CLI config directory: %w", err)
	}
	if err := os.Chmod(directory, 0700); err != nil {
		return fmt.Errorf("secure CLI config directory: %w", err)
	}
	contents := strings.Split(strings.TrimSuffix(string(config.original), "\n"), "\n")
	if len(contents) == 1 && contents[0] == "" {
		contents = nil
	}
	serverSection, serverFound, primarySet := false, false, false
	updated := make([]string, 0, len(contents)+2)
	for _, line := range contents {
		trimmed := strings.TrimSpace(line)
		if trimmed == "server:" {
			serverFound, serverSection = true, true
			updated = append(updated, line)
			continue
		}
		if serverSection && line != "" && line[0] != ' ' && line[0] != '\t' {
			updated = append(updated, "  primary: "+strconvQuote(config.server))
			primarySet, serverSection = true, false
		}
		if serverSection && strings.HasPrefix(trimmed, "primary:") {
			updated = append(updated, "  primary: "+strconvQuote(config.server))
			primarySet, serverSection = true, false
			continue
		}
		updated = append(updated, line)
	}
	contents = updated
	if !primarySet {
		if serverFound {
			contents = append(contents, "  primary: "+strconvQuote(config.server))
		} else {
			contents = append(contents, "server:", "  primary: "+strconvQuote(config.server))
		}
	}
	serialized := strings.Join(contents, "\n") + "\n"
	if err := os.WriteFile(path, []byte(serialized), 0600); err != nil {
		return fmt.Errorf("write CLI config: %w", err)
	}
	if err := os.Chmod(path, 0600); err != nil {
		return fmt.Errorf("secure CLI config: %w", err)
	}
	return nil
}

func strconvQuote(value string) string {
	return `"` + strings.ReplaceAll(strings.ReplaceAll(value, `\`, `\\`), `"`, `\"`) + `"`
}

func isTerminal(input io.Reader) bool {
	file, ok := input.(*os.File)
	if !ok {
		return false
	}
	info, err := file.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

func runInteractive(stdin io.Reader, stdout, stderr io.Writer, initialServer, locale, configFile string, config clientConfig) error {
	reader := bufio.NewReader(stdin)
	serverURL := initialServer
	if serverURL == "" {
		_, _ = fmt.Fprint(stdout, "Server URL: ")
		value, err := reader.ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		serverURL = strings.TrimSpace(value)
		parsed, err := validateServer(serverURL)
		if err != nil {
			return errors.New("configure a valid server with --server URL or DICT_SERVER_PRIMARY to use the interactive client")
		}
		if _, configErr := validateServer(config.server); configErr != nil {
			config.server = parsed.String()
			if err := writeConfig(configFile, config); err != nil {
				return err
			}
		}
		serverURL = parsed.String()
	}
	parsed, err := validateServer(serverURL)
	if err != nil {
		return errors.New("configure a server with --server URL or DICT_SERVER_PRIMARY to use the interactive client")
	}
	_, _ = fmt.Fprintln(stdout, "Commands: dictionaries, define TERM, match TERM, entry DATABASE HEADWORD, quit")
	for {
		_, _ = fmt.Fprint(stdout, "dict> ")
		line, err := reader.ReadString('\n')
		if err != nil && len(line) == 0 {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		parts := strings.Fields(strings.TrimSpace(line))
		if len(parts) > 0 && (parts[0] == "quit" || parts[0] == "exit") {
			return nil
		}
		if len(parts) == 0 {
			if errors.Is(err, io.EOF) {
				return nil
			}
			continue
		}
		if err := requestAndPrint(parsed, parts, "", "exact", "", locale, "text", stdout); err != nil {
			_, _ = fmt.Fprintln(stderr, err)
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
	}
}

func printHelp(w io.Writer) {
	name := filepath.Base(os.Args[0])
	_, _ = fmt.Fprintf(w, "%s %s - terminal client for the dict reference server\n\n", name, Version)
	_, _ = fmt.Fprintln(w, "Usage:")
	_, _ = fmt.Fprintf(w, "  %s [--server URL] [--output text|json] COMMAND [ARGS]\n\n", name)
	_, _ = fmt.Fprintln(w, "Commands:")
	_, _ = fmt.Fprintln(w, "  dictionaries, list                 List available dictionaries")
	_, _ = fmt.Fprintln(w, "  define TERM                        Find exact definitions")
	_, _ = fmt.Fprintln(w, "  search TERM                        Search definitions")
	_, _ = fmt.Fprintln(w, "  match TERM                         Find matching headwords")
	_, _ = fmt.Fprintln(w, "  entry DATABASE HEADWORD            Read an exact entry")
	_, _ = fmt.Fprintln(w, "  help                               Show this help")
	_, _ = fmt.Fprintln(w, "\nOptions:")
	_, _ = fmt.Fprintln(w, "  --server URL                       Server URL (or DICT_SERVER_PRIMARY)")
	_, _ = fmt.Fprintln(w, "  --output text|json                 Select output format")
	_, _ = fmt.Fprintln(w, "  --database NAME                    Restrict lookups to one database")
	_, _ = fmt.Fprintln(w, "  --strategy NAME                    Select match strategy")
	_, _ = fmt.Fprintln(w, "  --language CODE                    Filter dictionary list by language")
	_, _ = fmt.Fprintln(w, "  --lang CODE                        Set interface language")
	_, _ = fmt.Fprintln(w, "  --shell SHELL                      Generate bash, zsh, or fish completions")
	_, _ = fmt.Fprintln(w, "  --color auto|on|off                Control color output (or use any truthy/falsey value)")
	_, _ = fmt.Fprintln(w, "  --debug                            Enable debug output")
	_, _ = fmt.Fprintln(w, "  -h, --help                         Show help")
	_, _ = fmt.Fprintln(w, "  -v, --version                      Show version")
}
