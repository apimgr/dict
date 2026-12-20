package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	_ "time/tzdata"

	commonbanner "github.com/apimgr/dict/src/common/banner"
	"github.com/apimgr/dict/src/common/i18n"
	"github.com/apimgr/dict/src/common/terminal"
	"github.com/apimgr/dict/src/config"
	"github.com/apimgr/dict/src/dictd"
	"github.com/apimgr/dict/src/dictionary"
	"github.com/apimgr/dict/src/mode"
	"github.com/apimgr/dict/src/pid"
	"github.com/apimgr/dict/src/server"
	"github.com/apimgr/dict/src/server/banner"
)

var (
	Version      = "devel"
	CommitID     = "unknown"
	BuildEpoch   = "0"
	OfficialSite = ""
	BuildDate    = "N/A"
)

func init() {
	if epoch, err := strconv.ParseInt(BuildEpoch, 10, 64); err == nil && epoch > 0 {
		BuildDate = time.Unix(epoch, 0).UTC().Format("2006-01-02")
	}
}

func main() {
	if err := run(); err != nil {
		log.Print(err)
		os.Exit(1)
	}
}

func run() error {
	if terminal.HasCommandHelp(os.Args[1:], "shell") {
		_, _ = fmt.Fprintf(os.Stdout, "Usage: %s --shell {bash|zsh|fish}\nGenerate shell completion scripts.\n", filepath.Base(os.Args[0]))
		return nil
	}
	shell := flag.String("shell", "", "Generate shell completions: bash, zsh, or fish")
	modeFlag := flag.String("mode", "", "Application mode: production, development, or debug")
	debug := flag.Bool("debug", false, "Enable debug logging")
	color := terminal.AddColorFlag(flag.CommandLine)
	language := flag.String("lang", "", "Set interface language")
	configDirectory := flag.String("config", "", "Configuration directory")
	dataDirectory := flag.String("data", "", "Data directory")
	cacheDirectory := flag.String("cache", "", "Cache directory")
	logDirectory := flag.String("log", "", "Log directory")
	backupDirectory := flag.String("backup", "", "Backup directory")
	pidFile := flag.String("pid", "", "PID file path")
	httpAddress := flag.String("address", "", "HTTP listen address")
	httpPort := flag.Int("port", 0, "HTTP listen port")
	dictAddress := flag.String("dict-address", "", "DICT TCP listen address")
	dictPort := flag.Int("dict-port", 0, "DICT TCP listen port")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.BoolVar(showVersion, "v", false, "print version and exit")
	showStatus := flag.Bool("status", false, "check local HTTP and DICT listeners")
	flag.Parse()
	if !terminal.ValidateColorMode(*color) {
		return errors.New("--color must be auto or a truthy/falsey value (for example on or off)")
	}
	_ = terminal.ColorEnabled(*color, os.Stdout, os.Getenv("NO_COLOR"), os.Getenv("TERM"))
	if *shell != "" {
		return writeCompletion(os.Stdout, *shell, filepath.Base(os.Args[0]))
	}
	if *showVersion {
		fmt.Printf("dict %s (%s)\n", Version, CommitID)
		return nil
	}
	paths, err := config.ResolvePaths(config.PathOptions{
		Config: *configDirectory, Data: *dataDirectory, Cache: *cacheDirectory,
		Log: *logDirectory, Backup: *backupDirectory, PID: *pidFile,
	})
	if err != nil {
		return err
	}
	visited := make(map[string]bool)
	flag.Visit(func(item *flag.Flag) { visited[item.Name] = true })
	defaults := config.Defaults()
	initialPort := defaults.Int("server.port", 80)
	if visited["port"] {
		if validPort(*httpPort) {
			initialPort = *httpPort
		} else {
			log.Printf("WARN: invalid --port value; using the lower-priority port source")
			visited["port"] = false
		}
	}
	if !visited["port"] {
		if port, err := strconv.Atoi(os.Getenv("PORT")); err == nil && validPort(port) {
			initialPort = port
		}
	}
	configManager, err := config.NewManager(paths.Config, defaults)
	if err != nil {
		return err
	}
	configManager.SetInitialPort(initialPort)
	settings, err := configManager.Load()
	if err != nil {
		return err
	}
	disclosedToken := ""
	if configManager.ServerTokenGenerated() {
		disclosedToken = settings.String("server.token", "")
	}
	pathOptions := configuredPathOptions(config.PathOptions{
		Config: *configDirectory, Data: *dataDirectory, Cache: *cacheDirectory,
		Log: *logDirectory, Backup: *backupDirectory, PID: *pidFile,
	}, settings)
	paths, err = config.ResolvePaths(pathOptions)
	if err != nil {
		return err
	}
	if err := paths.Ensure(); err != nil {
		return err
	}
	configuredColor, colorConfigured := settings.OptionalBool("output.color")
	var colorSetting *bool
	if colorConfigured {
		colorSetting = &configuredColor
	}
	_ = terminal.ColorEnabled(*color, os.Stdout, os.Getenv("NO_COLOR"), os.Getenv("TERM"), colorSetting)
	configuredEmoji, emojiConfigured := settings.OptionalBool("output.emoji")
	var emojiSetting *bool
	if emojiConfigured {
		emojiSetting = &configuredEmoji
	}
	_ = terminal.EmojiEnabled(os.Stdout, os.Getenv("NO_COLOR"), os.Getenv("TERM"), emojiSetting)
	configureTimezone()
	defaultLanguage := settings.String("server.i18n.default_language", "en")
	if !supportedLanguage(defaultLanguage) {
		log.Printf("WARN: unsupported server.i18n.default_language; using en")
		defaultLanguage = "en"
	}
	if *language != "" {
		if supportedLanguage(*language) {
			defaultLanguage = *language
		} else {
			log.Printf("WARN: unsupported --lang value; using the configured default language")
		}
	}
	languagePinned := *language != "" && supportedLanguage(*language)
	configuredMode := settings.String("server.mode", "production")
	if _, err := mode.Parse(configuredMode); err != nil {
		log.Printf("WARN: invalid server.mode; using production")
		configuredMode = "production"
	}
	environmentMode := os.Getenv("MODE")
	if environmentMode != "" {
		if _, err := mode.Parse(environmentMode); err != nil {
			log.Printf("WARN: invalid MODE environment value; using server.mode")
			environmentMode = ""
		}
	}
	var debugOverride *bool
	if visited["debug"] {
		debugOverride = debug
	}
	debugEnvironment, debugEnvironmentSet := os.LookupEnv("DEBUG")
	resolvedMode, err := mode.Resolve(*modeFlag, environmentMode, configuredMode, debugOverride, debugEnvironment, debugEnvironmentSet)
	if err != nil {
		return err
	}
	if resolvedMode.Debug || resolvedMode.Mode == mode.Development {
		log.SetFlags(log.Ldate | log.Ltime | log.Lshortfile)
	}
	if !visited["address"] {
		*httpAddress = listenAddressFromEnvironment(settings.String("server.address", "[::]"))
	}
	if !visited["port"] {
		*httpPort = httpPortFromEnvironment(settings.Int("server.port", initialPort))
	}
	*dictAddress, *dictPort = dictListenerDefaults(settings, *dictAddress, *dictPort, visited["dict-address"], visited["dict-port"])
	if *showStatus {
		return checkStatus(*httpPort, *dictPort)
	}
	if settings.Bool("server.pidfile", true) {
		removePID, err := pid.Acquire(paths.PID, paths.System)
		if err != nil {
			return err
		}
		defer func() {
			if err := removePID(); err != nil {
				log.Printf("ERROR: %v", err)
			}
		}()
	}
	if *httpPort < 1 || *httpPort > 65535 || *dictPort < 1 || *dictPort > 65535 {
		return errors.New("listener ports must be between 1 and 65535")
	}
	catalog, err := dictionary.New()
	if err != nil {
		return err
	}
	dictListener, err := net.Listen("tcp", listenerAddress(*dictAddress, *dictPort))
	if err != nil {
		return fmt.Errorf("listen for DICT on %s:%d: %w", *dictAddress, *dictPort, err)
	}
	defer func() { _ = dictListener.Close() }()
	httpListener, err := net.Listen("tcp", listenerAddress(*httpAddress, *httpPort))
	if err != nil {
		return fmt.Errorf("listen for HTTP on %s:%d: %w", *httpAddress, *httpPort, err)
	}
	defer func() { _ = httpListener.Close() }()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	dictServer := &dictd.Server{Catalog: catalog, CommandTimeout: 30 * time.Second, MaxResponse: 8 << 20}
	webApp := &server.Server{
		Catalog: catalog, DICT: catalog, Language: defaultLanguage,
		DebugEnabled: resolvedMode.Debug,
		AssetStamp:   Version + "-" + CommitID + "-" + BuildEpoch,
		Version:      Version, PublicDomains: publicDomainsFromEnvironment(),
		Pages: pageSettings(settings),
	}
	webApp.SetOperatorToken(settings.String("server.token", ""), configManager.ServerTokenValid())
	webApp.SetHealthDegradedReasons(configManager.HealthDegradedReasons())
	webServer := &http.Server{Handler: webApp.Handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 1 << 20}
	if err := printStartupBanner(settings, resolvedMode, defaultLanguage, *color, colorSetting, emojiSetting, httpListener.Addr(), disclosedToken); err != nil {
		return fmt.Errorf("write startup banner: %w", err)
	}
	configManager.Watch(ctx, time.Second, func(values config.Values) {
		webApp.SetOperatorToken(values.String("server.token", ""), configManager.ServerTokenValid())
		webApp.SetHealthDegradedReasons(configManager.HealthDegradedReasons())
		webApp.SetPageSettings(pageSettings(values))
		if !languagePinned {
			reloadedLanguage := values.String("server.i18n.default_language", "en")
			if supportedLanguage(reloadedLanguage) {
				webApp.SetDefaultLanguage(reloadedLanguage)
			} else {
				log.Printf("WARN: unsupported server.i18n.default_language after reload; using en")
				webApp.SetDefaultLanguage("en")
			}
		}
		if values.Int("server.port", initialPort) != settings.Int("server.port", initialPort) || values.String("server.address", "[::]") != settings.String("server.address", "[::]") || values.Int("dictd.port", 2628) != settings.Int("dictd.port", 2628) || values.String("dictd.address", "[::]") != settings.String("dictd.address", "[::]") {
			log.Printf("WARN: listener configuration changed; restart is required")
		}
		log.Printf("configuration reloaded")
	})
	connections := make(chan struct{}, 256)
	go func() {
		for {
			conn, err := dictListener.Accept()
			if err != nil {
				if ctx.Err() == nil {
					log.Printf("DICT accept failed: %v", err)
				}
				return
			}
			select {
			case connections <- struct{}{}:
				go func() {
					defer func() { <-connections }()
					if err := dictServer.ServeConn(ctx, conn); err != nil && ctx.Err() == nil {
						log.Printf("DICT connection failed: %v", err)
					}
				}()
			default:
				_ = conn.Close()
			}
		}
	}()
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = webServer.Shutdown(shutdownCtx)
		_ = dictListener.Close()
	}()
	log.Printf("dict %s listening: HTTP %s, DICT %s", Version, httpListener.Addr(), dictListener.Addr())
	err = webServer.Serve(httpListener)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func configuredPathOptions(options config.PathOptions, values config.Values) config.PathOptions {
	if options.Data == "" && os.Getenv("DATA_DIR") == "" {
		options.Data = values.String("data.dir", "")
	}
	if options.Cache == "" && os.Getenv("CACHE_DIR") == "" {
		options.Cache = values.String("cache.dir", "")
	}
	if options.Log == "" && os.Getenv("LOG_DIR") == "" {
		options.Log = values.String("log.dir", "")
	}
	if options.Backup == "" && os.Getenv("BACKUP_DIR") == "" {
		options.Backup = values.String("backup.dir", "")
	}
	return options
}

func publicDomainsFromEnvironment() []string {
	var domains []string
	for _, domain := range strings.Split(os.Getenv("DOMAIN"), ",") {
		if domain = strings.TrimSpace(domain); domain != "" {
			domains = append(domains, domain)
		}
	}
	return domains
}

func printStartupBanner(settings config.Values, resolvedMode mode.Settings, language, colorMode string, colorSetting, emojiSetting *bool, listener net.Addr, disclosedToken string) error {
	labels := banner.Labels{
		RunningInMode: i18n.Text(language, "cli.running_in_mode_label"),
		Onion:         i18n.Text(language, "cli.banner_onion_label"),
		I2P:           i18n.Text(language, "cli.banner_i2p_label"),
		SMTP:          i18n.Text(language, "cli.banner_smtp_label"),
		Listening:     i18n.Text(language, "cli.banner_listening_label"),
		Started:       i18n.Text(language, "cli.banner_started_label"),
	}
	host, invalidHostEnvironment := displayHostname()
	urls := []string(nil)
	if invalidHostEnvironment {
		if host == "" {
			log.Printf("WARN: invalid DOMAIN or HOSTNAME value ignored; unable to resolve startup hostname")
		} else {
			log.Printf("WARN: invalid DOMAIN or HOSTNAME value ignored during hostname resolution")
		}
	}
	if host != "" {
		if address, ok := startupDisplayURL(host, listener, settings.String("server.baseurl", "/")); ok {
			urls = append(urls, address)
		} else {
			log.Printf("WARN: unable to resolve startup display URL port")
		}
	} else if !invalidHostEnvironment {
		log.Printf("WARN: unable to resolve startup display hostname")
	}
	appMode := appModeLabel(resolvedMode)
	options := banner.RenderOptions{
		Width: terminal.Width(os.Stdout), StdoutIsTTY: terminal.IsTerminal(os.Stdout),
		ColorEnabled: terminal.ColorEnabled(colorMode, os.Stdout, os.Getenv("NO_COLOR"), os.Getenv("TERM"), colorSetting),
		NoColor:      os.Getenv("NO_COLOR") != "", TermDumb: os.Getenv("TERM") == "dumb",
		EmojiEnabled: terminal.EmojiEnabled(os.Stdout, os.Getenv("NO_COLOR"), os.Getenv("TERM"), emojiSetting),
	}
	info := banner.ServerBannerInfo{
		AppName: "dict", Version: Version, AppMode: appMode,
		StartupDatetime: time.Now().Format("January 02, 2006 at 15:04:05 MST"), URLs: urls,
		AdminToken: disclosedToken, Labels: labels,
	}
	return commonbanner.Print(os.Stdout, banner.ServerStartupBanner(info), options)
}

func startupDisplayURL(host string, listener net.Addr, baseURL string) (string, bool) {
	_, port, err := net.SplitHostPort(listener.String())
	if err != nil || host == "" {
		return "", false
	}
	address := "http://" + net.JoinHostPort(host, port)
	if port == "80" {
		address = "http://" + host
		if strings.Contains(host, ":") {
			address = "http://[" + host + "]"
		}
	}
	if baseURL != "" && baseURL != "/" {
		address += "/" + strings.Trim(baseURL, "/")
	}
	return address, true
}

func appModeLabel(settings mode.Settings) string {
	label := string(settings.Mode)
	if label == "" {
		label = string(mode.Production)
	}
	if settings.Debug {
		label += " [debugging]"
	}
	return label
}

func displayHostname() (string, bool) {
	invalidEnvironmentValue := false
	for _, candidate := range strings.Split(os.Getenv("DOMAIN"), ",") {
		candidate = strings.TrimSpace(strings.Trim(candidate, "[]"))
		if candidate == "" {
			continue
		}
		if validDisplayHost(candidate) {
			return candidate, invalidEnvironmentValue
		}
		invalidEnvironmentValue = true
	}
	if candidate := systemHostname(); validDisplayHost(candidate) {
		return candidate, invalidEnvironmentValue
	}
	if candidate := strings.TrimSpace(os.Getenv("HOSTNAME")); candidate != "" {
		if validDisplayHost(candidate) {
			return candidate, invalidEnvironmentValue
		}
		invalidEnvironmentValue = true
	}
	return "", invalidEnvironmentValue
}

func validDisplayHost(candidate string) bool {
	if strings.EqualFold(candidate, "localhost") || strings.HasSuffix(strings.ToLower(candidate), ".localhost") {
		return false
	}
	if ip := net.ParseIP(candidate); ip != nil {
		return ip.IsGlobalUnicast() && !ip.IsPrivate() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast()
	}
	if strings.Contains(candidate, ":") || len(candidate) > 253 || strings.HasPrefix(candidate, ".") || strings.HasSuffix(candidate, ".") {
		return false
	}
	for _, label := range strings.Split(strings.ToLower(candidate), ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, char := range label {
			if char < '0' && char != '-' || char > '9' && char < 'a' || char > 'z' {
				return false
			}
		}
	}
	return true
}

func systemHostname() string {
	hostname, err := os.Hostname()
	if err != nil {
		return ""
	}
	return hostname
}

func configureTimezone() {
	name := os.Getenv("TZ")
	if name == "" {
		name = "America/New_York"
	}
	location, err := time.LoadLocation(name)
	if err != nil {
		log.Printf("WARN: invalid TZ value; using America/New_York")
		location, _ = time.LoadLocation("America/New_York")
	}
	if location != nil {
		time.Local = location
	}
}

func pageSettings(values config.Values) server.PageSettings {
	return server.PageSettings{
		Theme:            values.String("web.ui.theme", "dark"),
		Accent:           values.String("web.ui.accent", ""),
		ToastDuration:    values.Int("server.notifications.webui.duration", 3),
		ToastWarning:     values.Int("server.notifications.webui.warning_duration", 5),
		SubmitCacheLimit: values.Int("server.forms.submit_cache_limit", 10000),
		PrivacyContent:   values.String("server.branding.content.privacy", ""),
		TermsContent:     values.String("server.branding.content.terms", ""),
		ContactName:      values.String("server.contact.general.name", ""),
		ContactEmail:     values.String("server.contact.general.email", ""),
		DataSold:         values.Bool("server.privacy.data.sold", false),
		StoredOnServer:   values.Bool("server.privacy.data.stored_on_server", false),
		Retention:        values.String("server.privacy.retention.period", ""),
		Sharing:          privacyEntries(values, "server.privacy.data.sharing", []string{"data", "when", "condition"}),
		Cookies:          privacyCookieSettings(values),
		ThirdParty:       privacyEntries(values, "server.privacy.third_party.services", []string{"name", "purpose", "data_sent", "policy_url"}),
	}
}

func privacyCookieSettings(values config.Values) []string {
	settings := make([]string, 0, 3)
	for _, category := range []string{"essential", "preferences", "analytics"} {
		value := values.String("server.privacy.cookies."+category, "")
		if value != "" {
			settings = append(settings, strings.ToUpper(category[:1])+category[1:]+": "+value)
		}
	}
	return settings
}

func privacyEntries(values config.Values, path string, fields []string) []string {
	var current any = map[string]any(values)
	for _, part := range strings.Split(path, ".") {
		mapping, ok := current.(map[string]any)
		if !ok {
			return nil
		}
		current = mapping[part]
	}
	entries, ok := current.([]any)
	if !ok {
		return nil
	}
	result := make([]string, 0, len(entries))
	for _, entry := range entries {
		mapping, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		parts := make([]string, 0, len(fields))
		for _, field := range fields {
			if value, ok := mapping[field].(string); ok && strings.TrimSpace(value) != "" {
				parts = append(parts, field+": "+value)
			}
		}
		if len(parts) > 0 {
			result = append(result, strings.Join(parts, "; "))
		}
	}
	return result
}

func supportedLanguage(language string) bool {
	for _, locale := range i18n.Supported() {
		if locale.Language == language {
			return true
		}
	}
	return false
}

func writeCompletion(w io.Writer, shell, command string) error {
	var script string
	switch shell {
	case "bash":
		script = "complete -W '--help --version --mode --config --data --cache --log --backup --pid --address --port --dict-address --dict-port --status --color --lang' " + command + "\n"
	case "zsh":
		script = "#compdef " + command + "\n_arguments '*: :(--help --version --mode --config --data --cache --log --backup --pid --address --port --dict-address --dict-port --status --color --lang)'\n"
	case "fish":
		script = "complete -c " + command + " -l help -l version -l mode -l config -l data -l cache -l log -l backup -l pid -l address -l port -l dict-address -l dict-port -l status -l color -l lang\n"
	default:
		return errors.New("--shell must be bash, zsh, or fish")
	}
	_, err := io.WriteString(w, script)
	return err
}

func listenerAddress(host string, port int) string {
	host = strings.TrimPrefix(host, "[")
	host = strings.TrimSuffix(host, "]")
	return net.JoinHostPort(host, strconv.Itoa(port))
}

func listenAddressFromEnvironment(fallback string) string {
	if value := os.Getenv("LISTEN"); value != "" {
		return value
	}
	return fallback
}

func httpPortFromEnvironment(fallback int) int {
	value := os.Getenv("PORT")
	if value == "" {
		return fallback
	}
	parsed, err := strconv.Atoi(value)
	if err != nil || !validPort(parsed) {
		log.Printf("WARN: invalid PORT value; using the configured port")
		return fallback
	}
	return parsed
}

func validPort(port int) bool { return port >= 1 && port <= 65535 }

func dictListenerDefaults(settings config.Values, address string, port int, addressSet, portSet bool) (string, int) {
	if !addressSet {
		address = settings.String("dictd.address", "[::]")
	}
	if !portSet {
		port = settings.Int("dictd.port", 2628)
	}
	return address, port
}

func checkStatus(httpPort, dictPort int) error {
	client := http.Client{Timeout: 3 * time.Second}
	response, err := client.Get((&url.URL{Scheme: "http", Host: net.JoinHostPort("127.0.0.1", strconv.Itoa(httpPort)), Path: "/server/healthz"}).String())
	if err != nil {
		return fmt.Errorf("HTTP health check failed: %w", err)
	}
	if err := response.Body.Close(); err != nil {
		return fmt.Errorf("close HTTP health response: %w", err)
	}
	if response.StatusCode != http.StatusNoContent {
		return fmt.Errorf("HTTP health check returned %s", response.Status)
	}
	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(dictPort)), 3*time.Second)
	if err != nil {
		return fmt.Errorf("DICT health check failed: %w", err)
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		return err
	}
	line := make([]byte, 256)
	n, err := bufio.NewReader(conn).Read(line)
	if err != nil {
		return fmt.Errorf("read DICT greeting: %w", err)
	}
	if n < 4 || string(line[:3]) != "220" {
		return errors.New("DICT listener returned an invalid greeting")
	}
	return nil
}
