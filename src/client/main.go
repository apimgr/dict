package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/apimgr/dict/src/common/i18n"
	"github.com/apimgr/dict/src/common/terminal"
	"github.com/apimgr/dict/src/common/theme"
	projectconfig "github.com/apimgr/dict/src/config"
	"golang.org/x/term"
	"gopkg.in/yaml.v3"
)

const projectName = "dict"

var cleanupClientUpdateBackup = cleanupCLIUpdateBackup

var errClientConfigSymlinkLoop = errors.New("configuration path contains a symlink loop")

type usageError struct {
	message string
}

func (e usageError) Error() string { return e.message }

type clientConfig struct {
	server        string
	specVersion   string
	apiVersion    string
	timeout       string
	retry         int
	retryDelay    string
	token         string
	tokenFile     string
	language      string
	outputFormat  string
	outputColor   string
	outputEmoji   string
	outputPager   string
	outputQuiet   bool
	outputVerbose bool
	cache         responseCacheConfig
	defaultFlags  map[string]string
	displayMode   string
	tuiEnabled    bool
	tuiMouse      bool
	tuiUnicode    bool
	tuiTheme      string
	debug         bool
	updateAuto    bool
	logFile       string
	logLevel      string
	logRotate     string
	logKeep       string
	saveToken     *string
	original      []byte
}

type tokenSelection struct {
	value     string
	flagValue string
}

type clientExitError struct {
	code int
	err  error
}

func (e clientExitError) Error() string { return e.err.Error() }
func (e clientExitError) Unwrap() error { return e.err }

func main() {
	err := run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
	var restart clientRestart
	if errors.As(err, &restart) {
		processArgs := append([]string{restart.path}, restart.args...)
		if restartErr := restartClientProcess(restart.path, processArgs); restartErr != nil {
			fmt.Fprintln(os.Stderr, restartErr)
			os.Exit(1)
		}
		return
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(exitCode(err))
	}
}

func exitCode(err error) int {
	var usage usageError
	if errors.As(err, &usage) {
		return 2
	}
	var coded clientExitError
	if errors.As(err, &coded) {
		return coded.code
	}
	return 1
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) (runErr error) {
	if len(args) == 4 && args[0] == "--__complete" {
		for _, suggestion := range clientCompletionForShell(args[1], args[2], parseCompletionCursor(args[3])) {
			_, _ = fmt.Fprintln(stdout, suggestion)
		}
		return nil
	}
	if terminal.HasCommandHelp(args, "shell") {
		help := strings.ReplaceAll(i18n.Text(clientHelpLocale(args), "cli.shell.help"), "{name}", filepath.Base(os.Args[0]))
		_, _ = io.WriteString(stdout, help)
		return nil
	}
	if terminal.HasCommandHelp(args, "update") {
		help := strings.ReplaceAll(i18n.Text(clientHelpLocale(args), "cli.update.help"), "{name}", filepath.Base(os.Args[0]))
		_, _ = io.WriteString(stdout, help)
		return nil
	}
	flags := flag.NewFlagSet(projectName+"-cli", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	clientFlags := registerClientFlags(flags)
	serverFlag := clientFlags.strings["--server"]
	tokenFlag := clientFlags.strings["--token"]
	tokenFileFlag := clientFlags.strings["--token-file"]
	configFlag := clientFlags.strings["--config"]
	updateFlag := clientFlags.booleans["--update"]
	shell := clientFlags.strings["--shell"]
	debug := clientFlags.booleans["--debug"]
	color := clientFlags.strings["--color"]
	lang := clientFlags.strings["--lang"]
	output := clientFlags.strings["--format"]
	database := clientFlags.strings["--database"]
	strategy := clientFlags.strings["--strategy"]
	language := clientFlags.strings["--language"]
	showVersion := clientFlags.booleans["--version"]
	showHelp := clientFlags.booleans["--help"]
	if err := flags.Parse(normalizeClientFlagArguments(args)); err != nil {
		return usageError{message: i18n.Text(clientHelpLocale(args), "cli.error.invalid_flags")}
	}
	if !terminal.ValidateColorMode(*color) {
		return usageError{message: i18n.Text(clientHelpLocale(args), "cli.error.color_mode")}
	}
	if *shell != "" {
		action, shellName, ok := resolveClientShell(*shell, flags.Args(), os.Getenv("SHELL"))
		if !ok {
			return usageError{message: i18n.Text(clientHelpLocale(args), "cli.error.shell_mode")}
		}
		var script string
		if action == "init" {
			script, ok = shellInitOutput(shellName, filepath.Base(os.Args[0]))
		} else {
			script, ok = shellCompletionOutput(action, shellName, filepath.Base(os.Args[0]))
		}
		if !ok {
			return usageError{message: i18n.Text(clientHelpLocale(args), "cli.error.shell_mode")}
		}
		_, err := io.WriteString(stdout, script)
		return err
	}
	if *showHelp {
		locale, _ := normalizeLanguage(*lang)
		printHelp(stdout, locale)
		return nil
	}
	if *showVersion {
		_, _ = io.WriteString(stdout, clientVersionOutput(filepath.Base(os.Args[0]), runtime.Version(), runtime.GOOS, runtime.GOARCH, localeForClientHelp(*lang)))
		return nil
	}
	commandArgs := flags.Args()
	updateAction, commandArgs, err := parseClientUpdateArgs(*updateFlag, commandArgs, clientHelpLocale(args))
	if err != nil {
		return err
	}
	if len(commandArgs) == 1 && commandArgs[0] == "help" {
		printHelp(stdout, localeForClientHelp(*lang))
		return nil
	}
	resetLocale := clientHelpLocale(args)
	defaultConfigPath, err := configPath(resetLocale)
	if err != nil {
		return err
	}
	clientLock, err := acquireClientInstanceLock(filepath.Dir(defaultConfigPath))
	if err != nil {
		return clientResetError(resetLocale, err)
	}
	defer func() {
		if err := clientLock.Unlock(); err != nil && runErr == nil {
			runErr = clientResetError(resetLocale, err)
		}
	}()
	if err := prepareClientStateWithLock(defaultConfigPath, resetLocale, clientLock); err != nil {
		return err
	}
	cleanupClientUpdateBackup()
	serverFlagSet := false
	flags.Visit(func(item *flag.Flag) {
		if item.Name == "server" {
			serverFlagSet = true
		}
	})
	interactive := len(commandArgs) == 0 && updateAction == ""
	configPath, configWritable, err := resolveConfigPath(*configFlag, clientHelpLocale(args))
	if err != nil {
		return err
	}
	if err := ensureClientConfig(configPath, configWritable, clientHelpLocale(args)); err != nil {
		return err
	}
	removeUnknownClientConfigKeys(configPath, configWritable)
	config, err := readConfig(configPath, clientHelpLocale(args))
	if err != nil {
		return err
	}
	if !flagsVisited(flags, "lang") {
		*lang = config.language
	}
	if !flagsVisited(flags, "database") && config.defaultFlags["database"] != "" {
		*database = config.defaultFlags["database"]
	}
	if !flagsVisited(flags, "strategy") && config.defaultFlags["strategy"] != "" {
		*strategy = config.defaultFlags["strategy"]
	}
	if !flagsVisited(flags, "language") && config.defaultFlags["language"] != "" {
		*language = config.defaultFlags["language"]
	}
	locale, _ := normalizeLanguage(*lang)
	if interactive {
		if !config.tuiEnabled {
			return usageError{message: i18n.Text(locale, "cli.error.interactive_disabled")}
		}
		mode := config.displayMode
		if mode == "auto" {
			mode = string(autoClientDisplayMode(
				clientDisplayAvailable(),
				remoteClientSession(),
				false,
				isTerminal(stdin) && terminal.IsTerminal(stdout),
				os.Getenv("TERM"),
			))
		}
		if mode == string(clientDisplayGUI) {
			return usageError{message: i18n.Text(locale, "cli.error.gui_unavailable")}
		}
		if mode == string(clientDisplayTUI) && (os.Getenv("TERM") == "dumb" || !isTerminal(stdin) || !terminal.IsTerminal(stdout)) {
			return usageError{message: i18n.Text(locale, "cli.error.tui_unavailable")}
		}
		if mode == string(clientDisplayHeadless) {
			message := strings.ReplaceAll(i18n.Text(locale, "cli.error.interactive_terminal"), "{binary}", filepath.Base(os.Args[0]))
			return usageError{message: message}
		}
		if !isTerminal(stdin) || !terminal.IsTerminal(stdout) {
			message := strings.ReplaceAll(i18n.Text(locale, "cli.error.interactive_terminal"), "{binary}", filepath.Base(os.Args[0]))
			return usageError{message: message}
		}
	}
	updateLogLevel := config.logLevel
	if config.outputQuiet {
		updateLogLevel = "error"
	}
	token, err := resolveClientToken(*tokenFlag, *tokenFileFlag, config, configPath, locale)
	if err != nil {
		return err
	}
	var configuredColor *bool
	if value := strings.TrimSpace(config.outputColor); value != "" && !strings.EqualFold(value, "auto") {
		if parsed, parseErr := projectconfig.ParseBool(value, false); parseErr == nil {
			configuredColor = &parsed
		}
	}
	colorEnabled := terminal.ColorEnabled(*color, stdout, os.Getenv("NO_COLOR"), os.Getenv("TERM"), configuredColor)
	themeName := resolveTUITheme(config.tuiTheme, os.Getenv("COLORFGBG"))
	defer func() {
		if runErr != nil && colorEnabled {
			runErr = styledClientError{err: runErr, theme: themeName}
		}
	}()
	var configuredEmoji *bool
	if value := strings.TrimSpace(config.outputEmoji); value != "" {
		if parsed, parseErr := projectconfig.ParseBool(value, false); parseErr == nil {
			configuredEmoji = &parsed
		}
	}
	emojiEnabled := terminal.EmojiEnabled(stdout, os.Getenv("NO_COLOR"), os.Getenv("TERM"), configuredEmoji)
	formatFlagSet := flagsVisited(flags, "format")
	if !formatFlagSet {
		*output = config.outputFormat
		if value := strings.TrimSpace(os.Getenv("DICT_OUTPUT_FORMAT")); value != "" {
			if validOutputFormat(value) {
				*output = value
			}
		}
	}
	if strings.TrimSpace(*output) == "" {
		*output = "table"
	}
	*output = strings.ToLower(strings.TrimSpace(*output))
	if !validOutputFormat(*output) {
		return usageError{message: i18n.Text(locale, "cli.error.format")}
	}
	debugEnabled := config.debug
	if value, ok := environmentBoolean("DICT_DEBUG"); ok {
		debugEnabled = value
	}
	if flagsVisited(flags, "debug") {
		debugEnabled = *debug
	}
	if debugEnabled && !config.outputQuiet {
		_, _ = fmt.Fprintln(stderr, i18n.Text(locale, "cli.debug.enabled"))
	}
	timeout := clientRequestTimeout(config.timeout)
	resolved, err := resolveServerWithCache(*serverFlag, serverFlagSet, config.server, OfficialSite, locale, config.cache)
	if err != nil {
		return err
	}
	if resolved.url == nil && updateAction != "" {
		return usageError{message: noServerMessage(resolved.attempts, locale)}
	}
	if resolved.url == nil {
		if interactive {
			retries, retryDelay := clientRetrySettings(config.retry, config.retryDelay)
			return runInteractive(stdin, stdout, stderr, "", locale, configPath, configWritable, config, token.value, config.apiVersion, *output, timeout, retries, retryDelay, colorEnabled, emojiEnabled, themeName)
		}
		if !isTerminal(stdin) || !terminal.IsTerminal(stdout) {
			return usageError{message: noServerMessage(resolved.attempts, locale)}
		}
		parsed, configuredToken, err := setupInlineWizard(bufio.NewReader(stdin), stdout, configPath, configWritable, config, locale, token.value, config.apiVersion, timeout, readInlineSecret)
		if err != nil {
			return err
		}
		resolved.url = parsed
		if configuredToken != "" {
			token.value = configuredToken
		}
	} else if resolved.source == "--server" {
		validExisting := config.server != ""
		if validExisting {
			current, currentErr := validateServer(config.server, locale)
			validExisting = currentErr == nil && checkAutodiscoverWithCache(current, 5*time.Second, config.cache, locale) == nil
		}
		if !validExisting {
			config.server = resolved.url.String()
			if configWritable {
				if err := writeConfig(configPath, config, locale); err != nil {
					return err
				}
			}
		}
	}
	if interactive {
		retries, retryDelay := clientRetrySettings(config.retry, config.retryDelay)
		stdin, handled, updateErr := checkAndUpdateCLI(resolved.url, config.apiVersion, token.value, config.updateAuto, updateAction, true, stdin, stdout, timeout, args, config.logFile, updateLogLevel, config.logRotate, config.logKeep, stderr, locale, config.cache)
		if updateErr != nil {
			return updateErr
		}
		if handled {
			return nil
		}
		tokenValue, tokenErr := prepareClientTokenWithCache(resolved.url, configPath, configWritable, &config, token, *tokenFlag, config.apiVersion, timeout, config.cache, locale)
		err = tokenErr
		if err != nil {
			return err
		}
		return runInteractive(stdin, stdout, stderr, resolved.url.String(), locale, configPath, configWritable, config, tokenValue, config.apiVersion, *output, timeout, retries, retryDelay, colorEnabled, emojiEnabled, themeName)
	}
	if _, handled, updateErr := checkAndUpdateCLI(resolved.url, config.apiVersion, token.value, config.updateAuto, updateAction, false, stdin, stdout, timeout, args, config.logFile, updateLogLevel, config.logRotate, config.logKeep, stderr, locale, config.cache); updateErr != nil {
		return updateErr
	} else if handled {
		return nil
	}
	tokenValue, tokenErr := prepareClientTokenWithCache(resolved.url, configPath, configWritable, &config, token, *tokenFlag, config.apiVersion, timeout, config.cache, locale)
	err = tokenErr
	if err != nil {
		return err
	}
	retries, retryDelay := clientRetrySettings(config.retry, config.retryDelay)
	var responseOutput bytes.Buffer
	if err := requestAndPrint(resolved.url, commandArgs, *database, *strategy, *language, locale, *output, tokenValue, config.apiVersion, timeout, retries, retryDelay, colorEnabled, &responseOutput, config.cache, config.outputVerbose && !config.outputQuiet, stderr, themeName); err != nil {
		return err
	}
	return presentCLIOutput(stdout, responseOutput.Bytes(), *output, config.outputPager)
}

type styledClientError struct {
	err   error
	theme string
}

func (e styledClientError) Error() string {
	return styleTerminalText(e.err.Error(), true, "error", e.theme)
}
func (e styledClientError) Unwrap() error { return e.err }

func styleTerminalText(value string, enabled bool, role, themeName string) string {
	if !enabled {
		return value
	}
	palette := theme.TerminalPaletteDark
	if themeName == "light" {
		palette = theme.TerminalPaletteLight
	}
	color := ""
	switch role {
	case "foreground":
		color = palette.Foreground
	case "muted":
		color = palette.Muted
	case "primary":
		color = palette.Primary
	case "success":
		color = palette.Success
	case "warning":
		color = palette.Warning
	case "error":
		color = palette.Error
	case "info":
		color = palette.Info
	case "border":
		color = palette.Border
	default:
		return value
	}
	return "\x1b[38;5;" + color + "m" + value + "\x1b[0m"
}

func statusColorRole(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "ok", "healthy", "success", "active", "current", "available":
		return "success"
	case "warning", "degraded", "pending":
		return "warning"
	case "error", "failed", "unhealthy", "unavailable":
		return "error"
	case "info":
		return "info"
	default:
		return ""
	}
}

func clientHelpLocale(args []string) string {
	for index, argument := range args {
		if argument == "--lang" && index+1 < len(args) {
			return localeForClientHelp(args[index+1])
		}
		if strings.HasPrefix(argument, "--lang=") {
			return localeForClientHelp(strings.TrimPrefix(argument, "--lang="))
		}
	}
	return localeForClientHelp("auto")
}

func requestAndPrint(parsed *url.URL, commandArgs []string, database, strategy, language, locale, output, token, apiVersion string, timeout time.Duration, retries int, retryDelay time.Duration, colorEnabled bool, stdout io.Writer, cache responseCacheConfig, verbose bool, details io.Writer, themes ...string) error {
	requestPath, err := commandPathForVersion(commandArgs, apiVersion, locale)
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
		return errors.New(clientDiagnostic(locale, "cli.error.api_detail", "{action}", "create request", "{detail}", err.Error()))
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Accept-Language", locale)
	request.Header.Set("User-Agent", projectName+"-cli/"+Version)
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	started := time.Now()
	response, err := cache.do(&http.Client{Timeout: timeout}, request, retries, retryDelay)
	if err != nil {
		return clientExitError{code: 69, err: errors.New(clientDiagnostic(locale, "cli.error.api_detail", "{action}", "connect to dictionary server", "{detail}", err.Error()))}
	}
	defer func() { _ = response.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(response.Body, 16<<20))
	if err != nil {
		return errors.New(clientDiagnostic(locale, "cli.error.api_detail", "{action}", "read API response", "{detail}", err.Error()))
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		message := strings.TrimSpace(string(body))
		if token != "" {
			message = strings.ReplaceAll(message, token, "[redacted]")
		}
		if response.StatusCode == http.StatusUnauthorized || response.StatusCode == http.StatusForbidden {
			return clientExitError{code: 77, err: errors.New(clientServerResponseError(locale, response.Status, message))}
		}
		return errors.New(clientServerResponseError(locale, response.Status, message))
	}
	if verbose && details != nil {
		_, _ = fmt.Fprintln(details, clientVerboseText(locale, "cli.verbose.server", "url", parsed.String()))
		if requestID := strings.TrimSpace(response.Header.Get("X-Request-ID")); requestID != "" {
			_, _ = fmt.Fprintln(details, clientVerboseText(locale, "cli.verbose.request_id", "id", requestID))
		}
		_, _ = fmt.Fprintln(details, clientVerboseText(locale, "cli.verbose.elapsed", "duration", time.Since(started).Round(time.Millisecond).String()))
	}
	return printResponse(stdout, body, output, colorEnabled, themes...)
}

func clientVerboseText(locale, key, name, value string) string {
	return strings.ReplaceAll(i18n.Text(locale, key), "{"+name+"}", value)
}

func presentCLIOutput(stdout io.Writer, content []byte, format, mode string) error {
	if len(content) == 0 {
		return nil
	}
	writeDirect := func() error {
		_, err := stdout.Write(content)
		return err
	}
	if mode != "auto" && mode != "always" {
		return writeDirect()
	}
	if !terminal.IsTerminal(stdout) || os.Getenv("TERM") == "dumb" || mode == "auto" && format == "json" {
		return writeDirect()
	}
	if mode == "auto" {
		file, ok := stdout.(*os.File)
		if !ok || !isTerminal(os.Stdin) {
			return writeDirect()
		}
		_, height, err := term.GetSize(int(file.Fd()))
		if err != nil || height <= 0 || bytes.Count(content, []byte("\n")) <= height {
			return writeDirect()
		}
	}
	command, err := pagerCommand()
	if err != nil {
		return writeDirect()
	}
	command.Stdin = bytes.NewReader(content)
	command.Stdout = stdout
	command.Stderr = os.Stderr
	_, lessConfigured := os.LookupEnv("LESS")
	if filepath.Base(command.Path) == "less" && !lessConfigured {
		command.Env = append(os.Environ(), "LESS=FRX")
	}
	if err := command.Start(); err != nil {
		return writeDirect()
	}
	_ = command.Wait()
	return nil
}

func pagerCommand() (*exec.Cmd, error) {
	configured := strings.TrimSpace(os.Getenv("PAGER"))
	name := ""
	var arguments []string
	if configured != "" {
		parts := strings.Fields(configured)
		name, arguments = parts[0], parts[1:]
	} else if path, err := exec.LookPath("less"); err == nil {
		name, arguments = path, []string{"-R"}
	} else if path, err := exec.LookPath("more"); err == nil {
		name = path
	} else {
		return nil, errors.New("no pager is available")
	}
	path, err := exec.LookPath(name)
	if err != nil {
		return nil, err
	}
	return exec.Command(path, arguments...), nil
}

func normalizeLanguage(value string) (string, bool) {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" || value == "auto" {
		value = os.Getenv("LC_ALL")
		if value == "" {
			value = os.Getenv("LANG")
		}
		if value == "" || value == "C" || value == "POSIX" {
			value = "en"
		}
	}
	value = strings.SplitN(value, ".", 2)[0]
	value = strings.ReplaceAll(value, "_", "-")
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
	return commandPathForVersion(args, "v1")
}

func commandPathForVersion(args []string, apiVersion string, options ...string) (string, error) {
	locale := "en"
	binaryName := filepath.Base(os.Args[0])
	if len(options) > 0 {
		locale = options[0]
	}
	if len(options) > 1 && strings.TrimSpace(options[1]) != "" {
		binaryName = options[1]
	}
	message := func(key string, replacements ...string) string {
		values := []string(nil)
		for index := 0; index+1 < len(replacements); index += 2 {
			values = append(values, "{"+replacements[index]+"}", replacements[index+1])
		}
		return strings.NewReplacer(values...).Replace(i18n.Text(locale, key))
	}
	if !validAPIVersion(apiVersion) {
		apiVersion = "v1"
	}
	if len(args) == 0 {
		return "", errors.New(message("cli.error.command_required"))
	}
	switch args[0] {
	case "dictionaries", "list":
		return "/api/" + apiVersion + "/dictionaries", nil
	case "define", "search":
		if len(args) < 2 {
			return "", errors.New(message("cli.error.usage_define", "binary", binaryName))
		}
		return "/api/" + apiVersion + "/definitions", nil
	case "match":
		if len(args) < 2 {
			return "", errors.New(message("cli.error.usage_match", "binary", binaryName))
		}
		return "/api/" + apiVersion + "/matches", nil
	case "entry":
		if len(args) < 3 {
			return "", errors.New(message("cli.error.usage_entry", "binary", binaryName))
		}
		return "/api/" + apiVersion + "/entries", nil
	default:
		return "", errors.New(message("cli.error.unknown_command", "command", args[0]))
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

func printResponse(w io.Writer, body []byte, format string, colorEnabled bool, themes ...string) error {
	var value any
	if err := json.Unmarshal(body, &value); err != nil {
		_, err = fmt.Fprintln(w, string(body))
		return err
	}
	if format == "json" {
		pretty, err := json.MarshalIndent(value, "", "  ")
		if err != nil {
			return err
		}
		_, err = w.Write(append(pretty, '\n'))
		return err
	}
	if envelope, ok := value.(map[string]any); ok {
		if data, found := envelope["data"]; found {
			value = data
		}
	}
	if format == "plain" {
		return writePlain(w, value)
	}
	if rows, ok := value.([]any); ok {
		return writeTable(w, rows, colorEnabled, themes...)
	}
	pretty, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	_, err = w.Write(append(pretty, '\n'))
	return err
}

func writePlain(w io.Writer, value any) error {
	if rows, ok := value.([]any); ok {
		for _, row := range rows {
			if text, ok := row.(string); ok {
				if _, err := fmt.Fprintln(w, text); err != nil {
					return err
				}
				continue
			}
			if err := writePlain(w, row); err != nil {
				return err
			}
		}
		return nil
	}
	if text, ok := value.(string); ok {
		_, err := fmt.Fprintln(w, text)
		return err
	}
	if object, ok := value.(map[string]any); ok {
		for _, key := range []string{"text", "definition", "content", "name", "key"} {
			if text, ok := object[key].(string); ok {
				_, err := fmt.Fprintln(w, text)
				return err
			}
		}
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(w, string(encoded))
	return err
}

func writeTable(w io.Writer, rows []any, colorEnabled bool, themes ...string) error {
	if len(rows) == 0 {
		return nil
	}
	first, ok := rows[0].(map[string]any)
	if !ok {
		return writePlain(w, rows)
	}
	keys := make([]string, 0, len(first))
	for key := range first {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	themeName := "dark"
	if len(themes) > 0 {
		themeName = themes[0]
	}
	palette := theme.TerminalPaletteDark
	if themeName == "light" {
		palette = theme.TerminalPaletteLight
	}
	writer := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	if colorEnabled {
		_, _ = io.WriteString(writer, "\x1b[1;38;5;"+palette.Primary+"m")
	}
	for index, key := range keys {
		if index > 0 {
			_, _ = io.WriteString(writer, "\t")
		}
		_, _ = io.WriteString(writer, strings.ToUpper(strings.ReplaceAll(key, "_", " ")))
	}
	if colorEnabled {
		_, _ = io.WriteString(writer, "\x1b[0m")
	}
	_, _ = io.WriteString(writer, "\n")
	for _, row := range rows {
		object, ok := row.(map[string]any)
		if !ok {
			continue
		}
		for index, key := range keys {
			if index > 0 {
				_, _ = io.WriteString(writer, "\t")
			}
			value := object[key]
			if text, ok := value.(string); ok {
				text = strings.ReplaceAll(strings.ReplaceAll(text, "\n", " "), "\t", " ")
				if colorEnabled && (key == "status" || key == "state") {
					text = styleTerminalText(text, true, statusColorRole(text), themeName)
				}
				_, _ = io.WriteString(writer, text)
			} else {
				encoded, err := json.Marshal(value)
				if err != nil {
					return err
				}
				_, _ = writer.Write(encoded)
			}
		}
		_, _ = io.WriteString(writer, "\n")
	}
	return writer.Flush()
}

func validOutputFormat(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "table", "json", "plain":
		return true
	default:
		return false
	}
}

func flagsVisited(flags *flag.FlagSet, name string) bool {
	visited := false
	flags.Visit(func(item *flag.Flag) {
		if item.Name == name {
			visited = true
		}
	})
	return visited
}

func environmentBoolean(name string) (bool, bool) {
	value, exists := os.LookupEnv(name)
	if !exists || strings.TrimSpace(value) == "" {
		return false, false
	}
	parsed, err := projectconfig.ParseBool(value, false)
	return parsed, err == nil
}

func clientToken() string {
	if value := strings.TrimSpace(os.Getenv("DICT_TOKEN")); value != "" {
		return value
	}
	return strings.TrimSpace(os.Getenv("TOKEN"))
}

func resolveClientToken(flagToken, flagTokenFile string, config clientConfig, configFile, locale string) (tokenSelection, error) {
	if flagToken != "" {
		return tokenSelection{value: flagToken, flagValue: flagToken}, nil
	}
	if flagTokenFile != "" {
		value, err := readTokenFile(flagTokenFile, configFile)
		if err != nil {
			return tokenSelection{}, clientExitError{code: 74, err: errors.New(i18n.Text(locale, "cli.token_file_unreadable"))}
		}
		return tokenSelection{value: value}, nil
	}
	if value := clientToken(); value != "" {
		return tokenSelection{value: value}, nil
	}
	if config.tokenFile != "" {
		value, err := readTokenFile(config.tokenFile, configFile)
		if err != nil {
			return tokenSelection{}, clientExitError{code: 74, err: errors.New(i18n.Text(locale, "cli.token_file_unreadable"))}
		}
		return tokenSelection{value: value}, nil
	}
	return tokenSelection{value: config.token}, nil
}

func readTokenFile(name, configFile string) (string, error) {
	if !filepath.IsAbs(name) {
		root, err := os.UserConfigDir()
		if err != nil {
			return "", err
		}
		name = filepath.Join(root, "apimgr", projectName, name)
	}
	value, err := os.ReadFile(name)
	if err != nil {
		return "", err
	}
	return string(value), nil
}

func validTokenSyntax(token string) bool {
	if len(token) != 36 || !strings.HasPrefix(token, "own_") && !strings.HasPrefix(token, "adm_") {
		return false
	}
	for _, char := range token[4:] {
		if char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' || char >= '0' && char <= '9' {
			continue
		}
		return false
	}
	return true
}

func validAPIVersion(value string) bool {
	if len(value) < 2 || value[0] != 'v' || value[1] < '1' || value[1] > '9' {
		return false
	}
	for _, char := range value[1:] {
		if char < '0' || char > '9' {
			return false
		}
	}
	return true
}

func prepareClientToken(server *url.URL, configFile string, writable bool, config *clientConfig, selected tokenSelection, flagToken, apiVersion string, timeout time.Duration, locales ...string) (string, error) {
	return prepareClientTokenWithCache(server, configFile, writable, config, selected, flagToken, apiVersion, timeout, responseCacheConfig{}, locales...)
}

func prepareClientTokenWithCache(server *url.URL, configFile string, writable bool, config *clientConfig, selected tokenSelection, flagToken, apiVersion string, timeout time.Duration, cache responseCacheConfig, locales ...string) (string, error) {
	if flagToken == "" {
		return selected.value, nil
	}
	if config.token != "" && validTokenSyntax(config.token) {
		status, err := checkClientTokenWithCache(server, config.token, apiVersion, timeout, cache, locales...)
		if err != nil || status != http.StatusUnauthorized {
			return flagToken, nil
		}
	}
	if !validTokenSyntax(flagToken) {
		return flagToken, nil
	}
	status, err := checkClientTokenWithCache(server, flagToken, apiVersion, timeout, cache, locales...)
	if err != nil || status != http.StatusOK || !writable {
		return flagToken, nil
	}
	config.saveToken = &flagToken
	config.token = flagToken
	if err := writeConfig(configFile, *config, clientRequestLocale(locales)); err != nil {
		return "", err
	}
	return flagToken, nil
}

func checkClientTokenWithCache(server *url.URL, token, apiVersion string, timeout time.Duration, cache responseCacheConfig, locales ...string) (int, error) {
	target := *server
	if !validAPIVersion(apiVersion) {
		apiVersion = "v1"
	}
	target.Path = strings.TrimRight(server.Path, "/") + "/api/" + apiVersion + "/server/auth/check"
	request, err := http.NewRequest(http.MethodGet, target.String(), nil)
	if err != nil {
		return 0, err
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Accept-Language", clientRequestLocale(locales))
	response, err := cache.do(&http.Client{Timeout: timeout}, request, 0, 0)
	if err != nil {
		return 0, err
	}
	defer func() { _ = response.Body.Close() }()
	return response.StatusCode, nil
}

func clientRequestLocale(locales []string) string {
	if len(locales) > 0 {
		if locale, ok := normalizeLanguage(locales[0]); ok {
			return locale
		}
	}
	return "en"
}

func clientDiagnostic(locale, key string, replacements ...string) string {
	message := i18n.Text(locale, key)
	for index := 0; index+1 < len(replacements); index += 2 {
		value := replacements[index+1]
		if replacements[index] == "{action}" {
			value = clientActionText(locale, value)
		}
		message = strings.ReplaceAll(message, replacements[index], value)
	}
	return message
}

func clientActionText(locale, action string) string {
	keys := map[string]string{
		"close configuration":                       "cli.action.close_configuration",
		"close replacement":                         "cli.action.close_replacement",
		"close update":                              "cli.action.close_update",
		"connect to dictionary server":              "cli.action.connect_server",
		"create configuration":                      "cli.action.create_configuration",
		"create configuration directory":            "cli.action.create_config_directory",
		"create download request":                   "cli.action.create_download_request",
		"create log directory":                      "cli.action.create_log_directory",
		"create request":                            "cli.action.create_request",
		"create update staging file":                "cli.action.create_staging_file",
		"create update temporary directory":         "cli.action.create_update_directory",
		"download update":                           "cli.action.download_update",
		"encode update audit event":                 "cli.action.encode_audit_event",
		"flush replacement":                         "cli.action.flush_replacement",
		"flush update":                              "cli.action.flush_update",
		"flush update audit event":                  "cli.action.flush_audit_event",
		"inspect":                                   "cli.action.inspect",
		"inspect selected config":                   "cli.action.inspect_config",
		"locate installed client":                   "cli.action.locate_client",
		"locate update temporary directory":         "cli.action.locate_update_directory",
		"open":                                      "cli.action.open",
		"open audit log":                            "cli.action.open_audit_log",
		"read":                                      "cli.action.read",
		"read API response":                         "cli.action.read_api_response",
		"read update confirmation":                  "cli.action.read_update_confirmation",
		"replace installed client {path}":           "cli.action.replace_client",
		"request":                                   "cli.action.send_request",
		"resolve config path":                       "cli.action.resolve_config_path",
		"resolve default config directory":          "cli.action.resolve_default_config_directory",
		"resolve home directory":                    "cli.action.resolve_home_directory",
		"resolve installed client path":             "cli.action.resolve_client_path",
		"resolve user config directory":             "cli.action.resolve_config_directory",
		"rotate audit log":                          "cli.action.rotate_audit_log",
		"secure audit log":                          "cli.action.secure_audit_log",
		"secure configuration":                      "cli.action.secure_configuration",
		"secure configuration directory":            "cli.action.secure_config_directory",
		"secure log directory":                      "cli.action.secure_log_directory",
		"set replacement permissions":               "cli.action.set_replacement_permissions",
		"stage replacement beside installed client": "cli.action.stage_replacement",
		"write configuration":                       "cli.action.write_configuration",
		"write update":                              "cli.action.write_update",
		"write update audit event":                  "cli.action.write_audit_event",
	}
	key, ok := keys[action]
	if !ok {
		return action
	}
	return i18n.Text(locale, key)
}

func clientRequestTimeout(configured string) time.Duration {
	for _, value := range []string{strings.TrimSpace(os.Getenv("DICT_SERVER_TIMEOUT")), strings.TrimSpace(configured)} {
		duration, err := projectconfig.ParseDuration(value, "s")
		if err == nil && duration > 0 {
			return duration
		}
	}
	return 30 * time.Second
}

func clientRetrySettings(retries int, configuredDelay string) (int, time.Duration) {
	if retries < 0 {
		retries = 3
	}
	delay, err := projectconfig.ParseDuration(strings.TrimSpace(configuredDelay), "s")
	if err != nil || delay <= 0 {
		delay = time.Second
	}
	return retries, delay
}

func doClientRequest(client *http.Client, request *http.Request, retries int, delay time.Duration) (*http.Response, error) {
	if retries < 0 {
		retries = 0
	}
	deadline := time.Time{}
	if client.Timeout > 0 {
		deadline = time.Now().Add(client.Timeout)
	}
	var lastErr error
	for attempt := 0; attempt <= retries; attempt++ {
		requestClient := client
		if !deadline.IsZero() {
			remaining := time.Until(deadline)
			if remaining <= 0 {
				return nil, lastErr
			}
			requestClient = &http.Client{
				Transport: client.Transport, CheckRedirect: client.CheckRedirect,
				Jar: client.Jar, Timeout: remaining,
			}
		}
		response, err := requestClient.Do(request.Clone(request.Context()))
		lastErr = err
		retryAfter := time.Duration(0)
		retryable := isRetryableClientError(err)
		if response != nil && err == nil {
			switch response.StatusCode {
			case http.StatusRequestTimeout, http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
				retryable = true
				retryAfter = parseClientRetryAfter(response.Header.Get("Retry-After"), time.Now())
				lastErr = &HTTPStatusError{Status: response.StatusCode, RetryAfter: retryAfter}
			}
			if !retryable || attempt == retries {
				return response, nil
			}
			_ = response.Body.Close()
		}
		if response != nil && err != nil {
			_ = response.Body.Close()
		}
		if !retryable || attempt == retries {
			if response != nil {
				return nil, err
			}
			if lastErr == nil {
				return nil, errors.New(clientDiagnostic(i18n.Resolve(request).Meta.Language, "cli.error.api_no_response"))
			}
			return nil, lastErr
		}
		wait := retryAfter
		if wait <= 0 {
			wait = delay
			for step := 0; step < attempt && wait < 30*time.Second; step++ {
				wait *= 2
			}
			if wait > 30*time.Second {
				wait = 30 * time.Second
			}
			half := wait / 2
			wait = half + time.Duration(rand.Int63n(int64(wait-half)+1))
		}
		if !deadline.IsZero() && wait >= time.Until(deadline) {
			return nil, lastErr
		}
		timer := time.NewTimer(wait)
		select {
		case <-request.Context().Done():
			timer.Stop()
			return nil, lastErr
		case <-timer.C:
		}
	}
	return nil, lastErr
}

type HTTPStatusError struct {
	Status     int
	RetryAfter time.Duration
}

func (e *HTTPStatusError) Error() string {
	return fmt.Sprintf("http status %d", e.Status)
}

func isRetryableClientError(err error) bool {
	if err == nil {
		return false
	}
	var networkError net.Error
	return errors.As(err, &networkError) || errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ECONNRESET)
}

func parseClientRetryAfter(value string, now time.Time) time.Duration {
	if seconds, err := strconv.Atoi(strings.TrimSpace(value)); err == nil && seconds >= 0 {
		return time.Duration(seconds) * time.Second
	}
	if at, err := http.ParseTime(value); err == nil {
		if wait := at.Sub(now); wait > 0 {
			return wait
		}
	}
	return 0
}

func validateServer(value string, locales ...string) (*url.URL, error) {
	parsed, err := url.Parse(value)
	if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Hostname() == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, errors.New(i18n.Text(clientRequestLocale(locales), "cli.error.server_url"))
	}
	return parsed, nil
}

func configPath(locales ...string) (string, error) {
	root, err := os.UserConfigDir()
	if err != nil {
		return "", errors.New(clientDiagnostic(clientRequestLocale(locales), "cli.error.config_path", "{action}", "resolve user config directory", "{detail}", err.Error()))
	}
	return filepath.Join(root, "apimgr", projectName, "cli.yml"), nil
}

func resolveConfigPath(configFlag string, locales ...string) (string, bool, error) {
	if configFlag == "" {
		path, err := configPath(locales...)
		return path, true, err
	}
	if strings.HasPrefix(configFlag, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", false, errors.New(clientDiagnostic(clientRequestLocale(locales), "cli.error.config_path", "{action}", "resolve home directory", "{detail}", err.Error()))
		}
		configFlag = filepath.Join(home, configFlag[2:])
	}
	root, err := os.UserConfigDir()
	if err != nil {
		return "", false, errors.New(clientDiagnostic(clientRequestLocale(locales), "cli.error.config_path", "{action}", "resolve user config directory", "{detail}", err.Error()))
	}
	configDir := filepath.Join(root, "apimgr", projectName)
	path := configFlag
	if !filepath.IsAbs(path) {
		path = filepath.Join(configDir, path)
	}
	path = resolveYAMLExtension(path)
	path, err = filepath.Abs(path)
	if err != nil {
		return "", false, errors.New(clientDiagnostic(clientRequestLocale(locales), "cli.error.config_path", "{action}", "resolve config path", "{detail}", err.Error()))
	}
	configDir, err = filepath.Abs(configDir)
	if err != nil {
		return "", false, errors.New(clientDiagnostic(clientRequestLocale(locales), "cli.error.config_path", "{action}", "resolve default config directory", "{detail}", err.Error()))
	}
	inside := pathWithin(configDir, path)
	if _, statErr := os.Stat(path); errors.Is(statErr, os.ErrNotExist) && !inside {
		return "", false, errors.New(clientDiagnostic(clientRequestLocale(locales), "cli.error.config_missing_external", "{path}", path, "{directory}", configDir))
	} else if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
		return "", false, errors.New(clientDiagnostic(clientRequestLocale(locales), "cli.error.config_path", "{action}", "inspect selected config", "{detail}", statErr.Error()))
	}
	if inside {
		if resolved, resolveErr := filepath.EvalSymlinks(path); resolveErr == nil && !pathWithin(configDir, resolved) {
			inside = false
		}
	}
	return path, inside, nil
}

func resolveYAMLExtension(path string) string {
	ext := filepath.Ext(path)
	if ext == ".yml" || ext == ".yaml" || ext != "" {
		return path
	}
	if _, err := os.Stat(path + ".yml"); err == nil {
		return path + ".yml"
	}
	if _, err := os.Stat(path + ".yaml"); err == nil {
		return path + ".yaml"
	}
	return path + ".yml"
}

func pathWithin(root, path string) bool {
	rel, err := filepath.Rel(root, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}

func readConfig(path string, locales ...string) (clientConfig, error) {
	locale := clientRequestLocale(locales)
	config := clientConfig{displayMode: "auto", outputPager: "auto", tuiEnabled: true, tuiMouse: true, tuiUnicode: true, tuiTheme: "dark", cache: responseCacheConfig{enabled: true, ttl: 5 * time.Minute, maxBytes: 100 << 20}, logLevel: "warn", logRotate: "weekly,50MB", logKeep: "none", retry: 3, retryDelay: "1s"}
	cacheDirectory, cacheDirectoryErr := clientCacheDirectory()
	if cacheDirectoryErr != nil {
		return clientConfig{}, clientExitError{code: 78, err: errors.New(clientDiagnostic(locale, "cli.error.cache_path", "{detail}", cacheDirectoryErr.Error()))}
	}
	config.cache.directory = cacheDirectory
	file, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return config, nil
	}
	if err != nil {
		return clientConfig{}, errors.New(clientDiagnostic(locale, "cli.error.config_io", "{action}", "open", "{detail}", err.Error()))
	}
	defer func() { _ = file.Close() }()
	contents, err := io.ReadAll(io.LimitReader(file, (64<<10)+1))
	if err != nil {
		return clientConfig{}, errors.New(clientDiagnostic(locale, "cli.error.config_io", "{action}", "read", "{detail}", err.Error()))
	}
	if len(contents) > 64<<10 {
		return clientConfig{}, clientExitError{code: 78, err: errors.New(i18n.Text(locale, "cli.error.config_too_large"))}
	}
	config.original = contents
	var document struct {
		App struct {
			SpecVersion string `yaml:"spec_version"`
		} `yaml:"app"`
		Server struct {
			URL        string `yaml:"url"`
			APIVersion string `yaml:"api_version"`
			Timeout    string `yaml:"timeout"`
		} `yaml:"server"`
		Output struct {
			Format  string `yaml:"format"`
			Quiet   *bool  `yaml:"quiet"`
			Verbose *bool  `yaml:"verbose"`
		} `yaml:"output"`
		Terminal struct {
			Color string `yaml:"color"`
			Emoji string `yaml:"emoji"`
			Pager string `yaml:"pager"`
		} `yaml:"terminal"`
		Cache struct {
			ResponseExpiry string `yaml:"response_expiry"`
			MaxSize        string `yaml:"max_size"`
		} `yaml:"cache"`
		TUI struct {
			Enabled *bool  `yaml:"enabled"`
			Mouse   *bool  `yaml:"mouse"`
			Unicode *bool  `yaml:"unicode"`
			Theme   string `yaml:"theme"`
		} `yaml:"tui"`
		Display struct {
			Mode string `yaml:"mode"`
		} `yaml:"display"`
		Auth struct {
			Token     string `yaml:"token"`
			TokenFile string `yaml:"token_file"`
		} `yaml:"auth"`
		Defaults struct {
			Language           string `yaml:"lang"`
			Database           string `yaml:"database"`
			Strategy           string `yaml:"strategy"`
			DictionaryLanguage string `yaml:"language"`
		} `yaml:"defaults"`
		Update struct {
			AutoInstall *bool `yaml:"auto_install"`
		} `yaml:"update"`
		Logging struct {
			File      string `yaml:"file"`
			Level     string `yaml:"level"`
			Rotate    string `yaml:"rotate"`
			Retention string `yaml:"retention"`
		} `yaml:"logging"`
		Debug *bool `yaml:"debug"`
	}
	if len(bytes.TrimSpace(contents)) > 0 {
		decoder := yaml.NewDecoder(bytes.NewReader(contents))
		decoder.KnownFields(false)
		if err := decoder.Decode(&document); err != nil {
			return clientConfig{}, clientExitError{code: 78, err: errors.New(i18n.Text(locale, "cli.error.config_syntax"))}
		}
		var trailing any
		if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
			if err == nil {
				return clientConfig{}, clientExitError{code: 78, err: errors.New(i18n.Text(locale, "cli.error.config_multiple_documents"))}
			}
			return clientConfig{}, clientExitError{code: 78, err: errors.New(i18n.Text(locale, "cli.error.config_syntax"))}
		}
	}
	config.server = strings.TrimSpace(document.Server.URL)
	config.specVersion = strings.TrimSpace(document.App.SpecVersion)
	config.apiVersion = strings.TrimSpace(document.Server.APIVersion)
	if config.apiVersion == "" {
		config.apiVersion = "v1"
	}
	if !validAPIVersion(config.apiVersion) {
		return clientConfig{}, clientExitError{code: 78, err: errors.New(clientDiagnostic(locale, "cli.error.config_invalid", "{field}", "server.api_version", "{expected}", "v followed by a positive integer"))}
	}
	config.timeout = strings.TrimSpace(document.Server.Timeout)
	for _, item := range []struct{ key, value string }{{"server.timeout", config.timeout}} {
		key, value := item.key, item.value
		if value == "" {
			continue
		}
		duration, err := projectconfig.ParseDuration(value, "s")
		if err != nil || duration <= 0 {
			return clientConfig{}, clientExitError{code: 78, err: errors.New(clientDiagnostic(locale, "cli.error.config_invalid", "{field}", key, "{expected}", "a positive duration"))}
		}
	}
	config.outputFormat = strings.TrimSpace(document.Output.Format)
	config.outputColor = strings.TrimSpace(document.Terminal.Color)
	config.outputEmoji = strings.TrimSpace(document.Terminal.Emoji)
	config.outputPager = strings.ToLower(strings.TrimSpace(document.Terminal.Pager))
	if config.outputFormat != "" && !validOutputFormat(strings.ToLower(config.outputFormat)) {
		return clientConfig{}, clientExitError{code: 78, err: errors.New(clientDiagnostic(locale, "cli.error.config_invalid", "{field}", "output.format", "{expected}", "table, json, or plain"))}
	}
	for _, item := range []struct{ key, value string }{{"terminal.color", config.outputColor}, {"terminal.emoji", config.outputEmoji}} {
		value := strings.TrimSpace(item.value)
		if value == "" || (item.key == "terminal.color" && strings.EqualFold(value, "auto")) {
			continue
		}
		if _, err := projectconfig.ParseBool(value, false); err != nil {
			return clientConfig{}, clientExitError{code: 78, err: errors.New(clientDiagnostic(locale, "cli.error.config_invalid", "{field}", item.key, "{expected}", "auto or a truthy/falsey value"))}
		}
	}
	if config.outputPager == "" {
		config.outputPager = "auto"
	}
	if !slices.Contains([]string{"auto", "always", "never"}, config.outputPager) {
		return clientConfig{}, clientExitError{code: 78, err: errors.New(clientDiagnostic(locale, "cli.error.config_invalid", "{field}", "output.pager", "{expected}", "auto, always, or never"))}
	}
	if document.Output.Quiet != nil {
		config.outputQuiet = *document.Output.Quiet
	}
	if document.Output.Verbose != nil {
		config.outputVerbose = *document.Output.Verbose
	}
	if value := strings.TrimSpace(document.Cache.ResponseExpiry); value != "" {
		duration, err := parseClientCacheDuration(value)
		if err != nil || duration < 0 {
			return clientConfig{}, clientExitError{code: 78, err: errors.New(clientDiagnostic(locale, "cli.error.config_invalid", "{field}", "cache.response_expiry", "{expected}", "zero or a positive duration"))}
		}
		if duration == 0 {
			config.cache.enabled = false
			config.cache.ttl = 0
		} else {
			config.cache.ttl = duration
		}
	}
	if value := strings.TrimSpace(document.Cache.MaxSize); value != "" {
		maxBytes, err := parseClientCacheSize(value)
		if err != nil || maxBytes <= 0 {
			return clientConfig{}, clientExitError{code: 78, err: errors.New(clientDiagnostic(locale, "cli.error.config_invalid", "{field}", "cache.max_size", "{expected}", "a positive size"))}
		}
		config.cache.maxBytes = maxBytes
	}
	config.displayMode = strings.ToLower(strings.TrimSpace(document.Display.Mode))
	if config.displayMode == "" {
		config.displayMode = "auto"
	}
	if !slices.Contains([]string{"auto", "gui", "tui"}, config.displayMode) {
		return clientConfig{}, clientExitError{code: 78, err: errors.New(clientDiagnostic(locale, "cli.error.config_invalid", "{field}", "display.mode", "{expected}", "auto, gui, or tui"))}
	}
	if document.TUI.Enabled != nil {
		config.tuiEnabled = *document.TUI.Enabled
	}
	if document.TUI.Mouse != nil {
		config.tuiMouse = *document.TUI.Mouse
	}
	if document.TUI.Unicode != nil {
		config.tuiUnicode = *document.TUI.Unicode
	}
	if theme := strings.ToLower(strings.TrimSpace(document.TUI.Theme)); theme == "dark" || theme == "light" || theme == "system" {
		config.tuiTheme = theme
	}
	config.token = strings.TrimSpace(document.Auth.Token)
	config.tokenFile = strings.TrimSpace(document.Auth.TokenFile)
	config.language = strings.TrimSpace(document.Defaults.Language)
	config.defaultFlags = map[string]string{
		"database": strings.TrimSpace(document.Defaults.Database),
		"strategy": strings.ToLower(strings.TrimSpace(document.Defaults.Strategy)),
		"language": strings.TrimSpace(document.Defaults.DictionaryLanguage),
	}
	if strategy := config.defaultFlags["strategy"]; strategy != "" && !slices.Contains([]string{"exact", "prefix", "substring", "suffix", "lev"}, strategy) {
		return clientConfig{}, clientExitError{code: 78, err: errors.New(clientDiagnostic(locale, "cli.error.config_invalid", "{field}", "defaults.strategy", "{expected}", "a supported matching strategy"))}
	}
	if config.language == "" {
		config.language = "auto"
	}
	if document.Debug != nil {
		config.debug = *document.Debug
	}
	if document.Update.AutoInstall != nil {
		config.updateAuto = *document.Update.AutoInstall
	}
	config.logFile = strings.TrimSpace(document.Logging.File)
	if value := strings.ToLower(strings.TrimSpace(document.Logging.Level)); value != "" {
		if !slices.Contains([]string{"debug", "info", "warn", "error"}, value) {
			return clientConfig{}, clientExitError{code: 78, err: errors.New(clientDiagnostic(locale, "cli.error.config_invalid", "{field}", "logging.level", "{expected}", "debug, info, warn, or error"))}
		}
		config.logLevel = value
	}
	if value := strings.TrimSpace(document.Logging.Rotate); value != "" {
		if !validCLIRotation(value) {
			return clientConfig{}, clientExitError{code: 78, err: errors.New(clientDiagnostic(locale, "cli.error.config_invalid", "{field}", "logging.rotate", "{expected}", "a supported rotation policy"))}
		}
		config.logRotate = value
	}
	if value := strings.ToLower(strings.TrimSpace(document.Logging.Retention)); value != "" {
		if !validCLIRetention(value) {
			return clientConfig{}, clientExitError{code: 78, err: errors.New(clientDiagnostic(locale, "cli.error.config_invalid", "{field}", "logging.retention", "{expected}", "a supported retention policy"))}
		}
		config.logKeep = value
	}
	return config, nil
}

func ensureClientConfig(path string, writable bool, locales ...string) error {
	locale := clientRequestLocale(locales)
	if !writable {
		return nil
	}
	if _, err := os.Stat(path); err == nil {
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return errors.New(clientDiagnostic(locale, "cli.error.config_io", "{action}", "inspect", "{detail}", err.Error()))
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return clientExitError{code: 74, err: errors.New(clientDiagnostic(locale, "cli.error.config_io", "{action}", "create configuration directory", "{detail}", err.Error()))}
	}
	if err := os.Chmod(filepath.Dir(path), 0700); err != nil {
		return clientExitError{code: 74, err: errors.New(clientDiagnostic(locale, "cli.error.config_io", "{action}", "secure configuration directory", "{detail}", err.Error()))}
	}
	contents := strings.Join([]string{
		"app:", "  spec_version: " + currentClientSpecVersion(),
		"server:", "  url: \"\"", "  api_version: v1", "  timeout: 30s",
		"auth:", "  token: \"\"", "  token_file: \"\"",
		"output:", "  format: table", "  quiet: false", "  verbose: false",
		"terminal:", "  color: auto", "  pager: auto",
		"tui:", "  enabled: true", "  mouse: true", "  unicode: true", "  theme: dark",
		"display:", "  mode: auto",
		"logging:", "  level: warn", "  file: \"\"", "  rotate: weekly,50MB", "  retention: none",
		"cache:", "  response_expiry: 5m", "  max_size: 100MB",
		"update:", "  auto_install: false", "debug: false", "defaults:", "  lang: auto", "",
	}, "\n")
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if errors.Is(err, os.ErrExist) {
		return nil
	}
	if err != nil {
		return clientExitError{code: 74, err: errors.New(clientDiagnostic(locale, "cli.error.config_io", "{action}", "create configuration", "{detail}", err.Error()))}
	}
	if _, err := io.WriteString(file, contents); err != nil {
		_ = file.Close()
		return clientExitError{code: 74, err: errors.New(clientDiagnostic(locale, "cli.error.config_io", "{action}", "write configuration", "{detail}", err.Error()))}
	}
	if err := file.Close(); err != nil {
		return clientExitError{code: 74, err: errors.New(clientDiagnostic(locale, "cli.error.config_io", "{action}", "close configuration", "{detail}", err.Error()))}
	}
	if err := os.Chmod(path, 0600); err != nil {
		return clientExitError{code: 74, err: errors.New(clientDiagnostic(locale, "cli.error.config_io", "{action}", "secure configuration", "{detail}", err.Error()))}
	}
	return nil
}

func writeConfig(path string, config clientConfig, locales ...string) error {
	locale := clientRequestLocale(locales)
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0700); err != nil {
		return errors.New(clientDiagnostic(locale, "cli.error.config_io", "{action}", "create configuration directory", "{detail}", err.Error()))
	}
	if err := os.Chmod(directory, 0700); err != nil {
		return errors.New(clientDiagnostic(locale, "cli.error.config_io", "{action}", "secure configuration directory", "{detail}", err.Error()))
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
			updated = append(updated, "  url: "+strconvQuote(config.server))
			primarySet, serverSection = true, false
		}
		if serverSection && strings.HasPrefix(trimmed, "url:") {
			updated = append(updated, "  url: "+strconvQuote(config.server))
			primarySet, serverSection = true, false
			continue
		}
		updated = append(updated, line)
	}
	contents = updated
	if !primarySet {
		if serverFound {
			contents = append(contents, "  url: "+strconvQuote(config.server))
		} else {
			contents = append(contents, "server:", "  url: "+strconvQuote(config.server))
		}
	}
	if config.saveToken != nil {
		authSection, tokenSet := false, false
		updated := make([]string, 0, len(contents)+2)
		for _, line := range contents {
			trimmed := strings.TrimSpace(line)
			if trimmed == "auth:" {
				authSection = true
				updated = append(updated, line)
				continue
			}
			if authSection && line != "" && line[0] != ' ' && line[0] != '\t' {
				if !tokenSet {
					updated = append(updated, "  token: "+strconvQuote(*config.saveToken))
					tokenSet = true
				}
				authSection = false
			}
			if authSection && strings.HasPrefix(trimmed, "token:") {
				updated = append(updated, "  token: "+strconvQuote(*config.saveToken))
				tokenSet, authSection = true, false
				continue
			}
			updated = append(updated, line)
		}
		if !tokenSet {
			updated = append(updated, "auth:", "  token: "+strconvQuote(*config.saveToken))
		}
		contents = updated
	}
	serialized := strings.Join(contents, "\n") + "\n"
	targetPath, err := resolveClientConfigWritePath(path)
	if err != nil {
		if errors.Is(err, errClientConfigSymlinkLoop) {
			return errors.New(i18n.Text(locale, "cli.error.config_symlink_loop"))
		}
		return errors.New(clientDiagnostic(locale, "cli.error.config_io", "{action}", "resolve configuration target", "{detail}", err.Error()))
	}
	if err := os.MkdirAll(filepath.Dir(targetPath), 0700); err != nil {
		return errors.New(clientDiagnostic(locale, "cli.error.config_io", "{action}", "create configuration directory", "{detail}", err.Error()))
	}
	if err := os.Chmod(filepath.Dir(targetPath), 0700); err != nil {
		return errors.New(clientDiagnostic(locale, "cli.error.config_io", "{action}", "secure configuration directory", "{detail}", err.Error()))
	}
	if err := writeClientConfigAtomic(targetPath, []byte(serialized)); err != nil {
		return errors.New(clientDiagnostic(locale, "cli.error.config_io", "{action}", "write configuration", "{detail}", err.Error()))
	}
	return nil
}

func resolveClientConfigWritePath(path string) (string, error) {
	parent := filepath.Dir(path)
	if err := os.MkdirAll(parent, 0700); err != nil {
		return "", err
	}
	resolvedParent, err := filepath.EvalSymlinks(parent)
	if err != nil {
		return "", err
	}
	target := filepath.Join(resolvedParent, filepath.Base(path))
	seen := make(map[string]struct{})
	for {
		if _, exists := seen[target]; exists {
			return "", errClientConfigSymlinkLoop
		}
		seen[target] = struct{}{}
		info, err := os.Lstat(target)
		if errors.Is(err, os.ErrNotExist) {
			return target, nil
		}
		if err != nil {
			return "", err
		}
		if info.Mode()&os.ModeSymlink == 0 {
			return target, nil
		}
		linkTarget, err := os.Readlink(target)
		if err != nil {
			return "", err
		}
		if !filepath.IsAbs(linkTarget) {
			linkTarget = filepath.Join(filepath.Dir(target), linkTarget)
		}
		linkParent := filepath.Dir(linkTarget)
		if err := os.MkdirAll(linkParent, 0700); err != nil {
			return "", err
		}
		resolvedLinkParent, err := filepath.EvalSymlinks(linkParent)
		if err != nil {
			return "", err
		}
		target = filepath.Join(resolvedLinkParent, filepath.Base(linkTarget))
	}
}

func writeClientConfigAtomic(path string, data []byte) error {
	return writeClientConfigAtomicWithRename(path, data, os.Rename)
}

func writeClientConfigAtomicWithRename(path string, data []byte, rename func(string, string) error) error {
	directory := filepath.Dir(path)
	file, err := os.CreateTemp(directory, ".cli-config-*")
	if err != nil {
		return err
	}
	temporaryPath := file.Name()
	defer func() { _ = os.Remove(temporaryPath) }()
	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		return err
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := rename(temporaryPath, path); err != nil {
		return err
	}
	if runtime.GOOS == "windows" {
		return nil
	}
	directoryHandle, err := os.Open(directory)
	if err != nil {
		return err
	}
	defer func() { _ = directoryHandle.Close() }()
	return directoryHandle.Sync()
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

type clientDisplayMode string

const (
	clientDisplayGUI      clientDisplayMode = "gui"
	clientDisplayTUI      clientDisplayMode = "tui"
	clientDisplayCLI      clientDisplayMode = "cli"
	clientDisplayHeadless clientDisplayMode = "headless"
)

func autoClientDisplayMode(hasDisplay, remote, guiSupported, terminalAvailable bool, terminalName string) clientDisplayMode {
	if !terminalAvailable {
		return clientDisplayHeadless
	}
	if strings.EqualFold(strings.TrimSpace(terminalName), "dumb") {
		return clientDisplayCLI
	}
	if hasDisplay && !remote && guiSupported {
		return clientDisplayGUI
	}
	return clientDisplayTUI
}

func clientDisplayAvailable() bool {
	switch runtime.GOOS {
	case "linux", "freebsd", "openbsd", "netbsd":
		return strings.TrimSpace(os.Getenv("WAYLAND_DISPLAY")) != "" || strings.TrimSpace(os.Getenv("DISPLAY")) != ""
	case "darwin", "windows":
		return true
	default:
		return false
	}
}

func remoteClientSession() bool {
	for _, name := range []string{"SSH_CLIENT", "SSH_TTY", "SSH_CONNECTION", "MOSH"} {
		if strings.TrimSpace(os.Getenv(name)) != "" {
			return true
		}
	}
	return false
}

func runInteractive(stdin io.Reader, stdout, stderr io.Writer, initialServer, locale, configFile string, configWritable bool, config clientConfig, token, apiVersion, output string, timeout time.Duration, retries int, retryDelay time.Duration, colorEnabled, emojiEnabled bool, themeName string) error {
	reader := bufio.NewReader(stdin)
	serverURL := initialServer
	if serverURL == "" {
		if setupTUIAvailable(stdin, stdout) {
			parsed, configuredToken, err := runTUISetup(configFile, configWritable, config, locale, token, apiVersion, timeout, colorEnabled)
			if err != nil {
				return err
			}
			serverURL = parsed.String()
			if configuredToken != "" {
				token = configuredToken
			}
		} else if isTerminal(stdin) && terminal.IsTerminal(stdout) {
			parsed, configuredToken, err := setupInlineWizard(reader, stdout, configFile, configWritable, config, locale, token, apiVersion, timeout, readInlineSecret)
			if err != nil {
				return err
			}
			serverURL = parsed.String()
			if configuredToken != "" {
				token = configuredToken
			}
		} else {
			parsed, err := setupServer(reader, stdout, configFile, configWritable, &config, locale)
			if err != nil {
				return err
			}
			serverURL = parsed.String()
		}
	}
	parsed, err := validateServer(serverURL, locale)
	if err != nil {
		return errors.New(i18n.Text(locale, "cli.error.interactive_server_required"))
	}
	if interactiveTUIAvailable(stdin, stdout) {
		return runTUI(parsed, locale, output, token, apiVersion, timeout, retries, retryDelay, colorEnabled, emojiEnabled, themeName, config.tuiMouse, config.tuiUnicode, config.outputVerbose && !config.outputQuiet, config.cache)
	}
	_, _ = fmt.Fprintln(stdout, standardCommandHelp(locale))
	for {
		_, _ = fmt.Fprint(stdout, i18n.Text(locale, "cli.standard.prompt"))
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
		var responseOutput bytes.Buffer
		requestErr := requestAndPrint(parsed, parts, "", "exact", "", locale, output, token, apiVersion, timeout, retries, retryDelay, colorEnabled, &responseOutput, config.cache, config.outputVerbose && !config.outputQuiet, stderr, themeName)
		if requestErr == nil {
			requestErr = presentCLIOutput(stdout, responseOutput.Bytes(), output, config.outputPager)
		}
		if requestErr != nil {
			_, _ = fmt.Fprintln(stderr, styleTerminalText(requestErr.Error(), colorEnabled, "error", themeName))
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
	}
}

func interactiveTUIAvailable(stdin io.Reader, stdout io.Writer) bool {
	return os.Getenv("TERM") != "dumb" && isTerminal(stdin) && terminal.IsTerminal(stdout)
}

func setupTUIAvailable(stdin io.Reader, stdout io.Writer) bool {
	if !interactiveTUIAvailable(stdin, stdout) {
		return false
	}
	file, ok := stdout.(*os.File)
	if !ok {
		return true
	}
	width, height, err := term.GetSize(int(file.Fd()))
	return err != nil || setupTUIFits(width, height)
}

func setupTUIFits(width, height int) bool {
	return width >= 40 && height >= 10
}

func setupServer(reader *bufio.Reader, stdout io.Writer, configFile string, configWritable bool, config *clientConfig, locales ...string) (*url.URL, error) {
	_, _ = fmt.Fprintf(stdout, "%s: ", setupText(clientRequestLocale(locales), "prompt_server"))
	value, err := readSetupLine(reader)
	if err != nil {
		return nil, err
	}
	parsed, err := validateServer(value, locales...)
	if err != nil {
		return nil, errors.New(setupText(clientRequestLocale(locales), "invalid_server"))
	}
	cache := responseCacheConfig{}
	if config != nil {
		cache = config.cache
	}
	if err := checkAutodiscoverWithCache(parsed, 5*time.Second, cache, locales...); err != nil {
		return nil, errors.New(clientDiagnostic(clientRequestLocale(locales), "cli.error.server_candidate", "{source}", i18n.Text(clientRequestLocale(locales), "cli.error.server_source_setup"), "{url}", parsed.String(), "{reason}", err.Error()))
	}
	validExisting := false
	if current, currentErr := validateServer(config.server, clientRequestLocale(locales)); currentErr == nil {
		validExisting = checkAutodiscoverWithCache(current, 5*time.Second, cache, locales...) == nil
	}
	if !validExisting && configWritable {
		config.server = parsed.String()
		if err := writeConfig(configFile, *config, clientRequestLocale(locales)); err != nil {
			return nil, err
		}
	}
	return parsed, nil
}

func setupInlineWizard(reader *bufio.Reader, stdout io.Writer, configFile string, configWritable bool, config clientConfig, locale, currentToken, apiVersion string, timeout time.Duration, readSecret func() (string, error)) (*url.URL, string, error) {
	_, _ = fmt.Fprintf(stdout, "%s: ", setupText(locale, "prompt_server"))
	value, err := readSetupLine(reader)
	if err != nil {
		return nil, "", err
	}
	parsed, err := validateServer(value, locale)
	if err != nil {
		return nil, "", errors.New(setupText(locale, "invalid_server"))
	}
	_, _ = fmt.Fprintf(stdout, "%s: ", setupText(locale, "prompt_token"))
	enteredToken, err := readSecret()
	if err != nil {
		return nil, "", err
	}
	_, _ = fmt.Fprintln(stdout)
	_, _ = fmt.Fprint(stdout, setupText(locale, "prompt_save"))
	saveAnswer, err := readSetupLine(reader)
	if err != nil {
		return nil, "", err
	}
	save, err := parseSetupChoice(saveAnswer, configWritable, locale)
	if err != nil {
		return nil, "", err
	}
	_, _ = fmt.Fprintf(stdout, "%s: ", setupText(locale, "prompt_default"))
	defaultAnswer, err := readSetupLine(reader)
	if err != nil {
		return nil, "", err
	}
	setDefault, err := parseSetupChoice(defaultAnswer, false, locale)
	if err != nil {
		return nil, "", err
	}
	if err := checkAutodiscoverWithCache(parsed, 5*time.Second, config.cache, locale); err != nil {
		return nil, "", fmt.Errorf("%s: %w", setupText(locale, "connection_failed"), err)
	}
	enteredToken = strings.TrimSpace(enteredToken)
	if enteredToken != "" {
		if !validTokenSyntax(enteredToken) {
			return nil, "", errors.New(setupText(locale, "invalid_token"))
		}
		status, checkErr := checkClientTokenWithCache(parsed, enteredToken, apiVersion, timeout, config.cache, locale)
		if checkErr != nil {
			return nil, "", fmt.Errorf("%s: %w", setupText(locale, "check_token"), checkErr)
		}
		if status != http.StatusOK {
			return nil, "", clientExitError{code: 77, err: errors.New(setupText(locale, "token_rejected"))}
		}
	}
	if err := persistSetupConfig(configFile, configWritable, config, parsed.String(), enteredToken, save, setDefault, locale); err != nil {
		return nil, "", err
	}
	if enteredToken == "" {
		enteredToken = currentToken
	}
	return parsed, enteredToken, nil
}

func readInlineSecret() (string, error) {
	value, err := term.ReadPassword(int(os.Stdin.Fd()))
	return string(value), err
}

func readSetupLine(reader *bufio.Reader) (string, error) {
	value, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	if errors.Is(err, io.EOF) && value == "" {
		return "", io.ErrUnexpectedEOF
	}
	return strings.TrimSpace(value), nil
}

func parseSetupChoice(value string, defaultValue bool, locale string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "":
		return defaultValue, nil
	case "y", "yes", "j", "ja", "s", "si", "sí", "o", "oui", "نعم":
		return true, nil
	case "n", "no", "nein", "non", "لا":
		return false, nil
	default:
		return false, errors.New(setupText(locale, "invalid_choice"))
	}
}

func resolveTUITheme(configured, colorForegroundBackground string) string {
	switch strings.ToLower(strings.TrimSpace(configured)) {
	case "light":
		return "light"
	case "system":
		parts := strings.Split(colorForegroundBackground, ";")
		background, err := strconv.Atoi(strings.TrimSpace(parts[len(parts)-1]))
		if err == nil && background >= 7 && background <= 15 {
			return "light"
		}
		return "dark"
	default:
		return "dark"
	}
}

func noServerMessage(attempts []string, locale string) string {
	tried := i18n.Text(locale, "cli.error.no_server.none")
	if len(attempts) > 0 {
		tried = strings.Join(attempts, ", ")
	}
	return strings.ReplaceAll(i18n.Text(locale, "cli.error.no_server"), "{tried}", tried)
}

func localeForClientHelp(language string) string {
	locale, _ := normalizeLanguage(language)
	return locale
}

func printHelp(w io.Writer, locale string) {
	name := filepath.Base(os.Args[0])
	help := i18n.Text(locale, "cli.help")
	serverDefault := i18n.Text(locale, "cli.help.server_default_config")
	if OfficialSite != "" {
		serverDefault = strings.ReplaceAll(i18n.Text(locale, "cli.help.server_default_site"), "{site}", strings.Join(strings.Fields(OfficialSite), " "))
	}
	help = strings.NewReplacer("{name}", name, "{version}", Version, "{server_default}", serverDefault).Replace(help)
	_, _ = io.WriteString(w, help)
}

func standardCommandHelp(locale string) string {
	return i18n.Text(locale, "cli.standard.commands")
}

func clientServerResponseError(locale, status, message string) string {
	return strings.NewReplacer("{status}", status, "{message}", message).Replace(i18n.Text(locale, "cli.error.server_response"))
}
