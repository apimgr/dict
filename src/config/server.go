package config

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
)

// BuildMetadata identifies the server binary that app.Run starts.
type BuildMetadata struct {
	Version      string
	CommitID     string
	BuildEpoch   string
	OfficialSite string
	InternalName string
	InternalOrg  string
}

// UsageError identifies invalid process arguments that should exit with status 2.
type UsageError struct {
	Err error
}

func (e UsageError) Error() string { return e.Err.Error() }
func (e UsageError) Unwrap() error { return e.Err }

// ServerSections holds every canonical top-level section in the merged configuration.
type ServerSections map[string]Values

// SectionsFromValues copies every defined top-level configuration section.
func SectionsFromValues(values Values) (ServerSections, error) {
	sections := make(ServerSections, len(values))
	for name, raw := range values {
		mapping, ok := raw.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("configuration section %s is missing or is not a mapping", name)
		}
		sections[name] = Values(cloneMap(mapping))
	}
	return sections, nil
}

// AsMap returns the configuration sections keyed by their canonical names.
func (s ServerSections) AsMap() map[string]Values {
	return map[string]Values(s)
}

// ServerConfig contains parsed process options and resolved runtime paths.
// File-backed configuration is loaded by app.Run after startup path setup.
type ServerConfig struct {
	Args          []string
	Positionals   []string
	Visited       map[string]bool
	Paths         Paths
	PathOptions   PathOptions
	Settings      Values
	Sections      ServerSections
	ServiceAction string
	UpdateCommand string
	Shell         string
	Mode          string
	Debug         bool
	Color         string
	Language      string
	BaseURL       string
	HTTPAddress   string
	HTTPPort      string
	DICTAddress   string
	DICTPort      int
	ShowVersion   bool
	ShowHelp      bool
	Daemon        bool
	ShellHelp     bool
	ShowStatus    bool
	Maintenance   string
	OperatorToken string
	Metadata      BuildMetadata
}

// Load parses process flags and environment path overrides without reading YAML.
func Load(args []string) (ServerConfig, error) {
	serviceAction, filtered, err := extractServiceCommand(args)
	if err != nil {
		return ServerConfig{}, UsageError{Err: err}
	}
	filtered, updateCommand, err := extractServerUpdateCommand(filtered)
	if err != nil {
		return ServerConfig{}, UsageError{Err: err}
	}
	flags := flag.NewFlagSet("dict", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	shell := flags.String("shell", "", "Generate shell completions: bash, zsh, or fish")
	mode := flags.String("mode", "", "Application mode: production, development, or debug")
	debug := flags.Bool("debug", false, "Enable debug logging")
	color := flags.String("color", "auto", "Color output: auto, on, or off")
	language := flags.String("lang", "", "Set interface language")
	configDirectory := flags.String("config", "", "Configuration directory")
	dataDirectory := flags.String("data", "", "Data directory")
	cacheDirectory := flags.String("cache", "", "Cache directory")
	logDirectory := flags.String("log", "", "Log directory")
	backupDirectory := flags.String("backup", "", "Backup directory")
	pidFile := flags.String("pid", "", "PID file path")
	baseURL := flags.String("baseurl", "", "Serve routes below this path")
	httpAddress := flags.String("address", "", "HTTP listen address")
	httpPort := flags.String("port", "", "HTTP listen port or HTTP,HTTPS listener pair")
	dictAddress := flags.String("dict-address", "", "DICT TCP listen address")
	dictPort := flags.Int("dict-port", 0, "DICT TCP listen port")
	showVersion := flags.Bool("version", false, "print version and exit")
	flags.BoolVar(showVersion, "v", false, "print version and exit")
	showHelp := flags.Bool("help", false, "show server help")
	flags.BoolVar(showHelp, "h", false, "show server help")
	daemon := flags.Bool("daemon", false, "detach from the terminal")
	showStatus := flags.Bool("status", false, "check local HTTP listener health")
	maintenance := flags.String("maintenance", "", "Run a maintenance command")
	operatorToken := flags.String("token", "", "Operator token for internal maintenance commands")
	if err := flags.Parse(filtered); err != nil {
		return ServerConfig{}, UsageError{Err: fmt.Errorf("invalid command line: %w", err)}
	}
	visited := make(map[string]bool)
	flags.Visit(func(item *flag.Flag) { visited[item.Name] = true })
	pathOptions := PathOptions{Config: *configDirectory, Data: *dataDirectory, Cache: *cacheDirectory, Log: *logDirectory, Backup: *backupDirectory, PID: *pidFile}
	paths, err := ResolvePathOptions(pathOptions)
	if err != nil {
		return ServerConfig{}, err
	}
	defaults := Defaults()
	sections, err := SectionsFromValues(defaults)
	if err != nil {
		return ServerConfig{}, err
	}
	return ServerConfig{
		Args: append([]string(nil), args...), Positionals: flags.Args(), Visited: visited,
		Paths: paths, PathOptions: pathOptions, Settings: defaults, Sections: sections, ServiceAction: serviceAction,
		UpdateCommand: updateCommand, Shell: *shell, Mode: *mode, Debug: *debug,
		Color: *color, Language: *language, BaseURL: *baseURL, HTTPAddress: *httpAddress,
		HTTPPort: *httpPort, DICTAddress: *dictAddress, DICTPort: *dictPort,
		ShowVersion: *showVersion, ShowHelp: *showHelp, ShellHelp: hasCommandHelp(args, "shell"),
		Daemon:     *daemon,
		ShowStatus: *showStatus, Maintenance: *maintenance,
		OperatorToken: *operatorToken,
	}, nil
}

func hasCommandHelp(args []string, command string) bool {
	for index := 0; index+1 < len(args); index++ {
		if args[index] == "--"+command && (args[index+1] == "--help" || args[index+1] == "-h" || args[index+1] == "help") {
			return true
		}
	}
	return false
}

func extractServiceCommand(args []string) (string, []string, error) {
	filtered := make([]string, 0, len(args))
	service := ""
	for index := 0; index < len(args); index++ {
		if args[index] != "--service" {
			filtered = append(filtered, args[index])
			continue
		}
		if service != "" {
			return "", nil, errors.New("--service may be specified only once")
		}
		if index+1 >= len(args) {
			return "", nil, errors.New("--service requires an action")
		}
		index++
		service = args[index]
		switch service {
		case "start", "restart", "stop", "reload", "--install", "--uninstall", "--disable", "--help":
		default:
			return "", nil, fmt.Errorf("invalid --service action: %s", service)
		}
	}
	return service, filtered, nil
}

func extractServerUpdateCommand(args []string) ([]string, string, error) {
	filtered := make([]string, 0, len(args))
	command := ""
	for index := 0; index < len(args); index++ {
		argument := args[index]
		if argument != "--update" && !strings.HasPrefix(argument, "--update=") {
			filtered = append(filtered, argument)
			continue
		}
		if command != "" {
			return nil, "", errors.New("--update may be specified only once")
		}
		command = "yes"
		value := ""
		if strings.HasPrefix(argument, "--update=") {
			value = strings.TrimPrefix(argument, "--update=")
		} else if index+1 < len(args) && !strings.HasPrefix(args[index+1], "-") {
			value = args[index+1]
			index++
		}
		if value == "" {
			continue
		}
		switch value {
		case "check", "yes":
			command = value
		case "branch":
			if index+1 >= len(args) || strings.HasPrefix(args[index+1], "-") {
				return nil, "", errors.New("usage: --update [check|yes|branch {stable|beta|devel}]")
			}
			branch := strings.ToLower(strings.TrimSpace(args[index+1]))
			switch branch {
			case "daily", "rolling", "dev", "development":
				branch = "devel"
			}
			if branch != "stable" && branch != "beta" && branch != "devel" {
				return nil, "", errors.New("usage: --update [check|yes|branch {stable|beta|devel}]")
			}
			index++
			command = "branch " + branch
		default:
			return nil, "", errors.New("usage: --update [check|yes|branch {stable|beta|devel}]")
		}
	}
	return filtered, command, nil
}
