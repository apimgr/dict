package main

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	tea "charm.land/bubbletea/v2"
	"github.com/apimgr/dict/src/common/i18n"
	"github.com/apimgr/dict/src/common/terminal"
)

type setupWizardModel struct {
	locale           string
	theme            string
	color            bool
	mouse            bool
	unicode          bool
	windowWidth      int
	windowHeight     int
	configPath       string
	configWritable   bool
	config           clientConfig
	apiVersion       string
	timeout          time.Duration
	server           string
	token            string
	existingToken    string
	save             bool
	setDefault       bool
	defaultAvailable bool
	focus            int
	working          bool
	complete         bool
	cancelled        bool
	errorText        string
	resultServer     *url.URL
	resultToken      string
	serverName       string
	serverVersion    string
}

type setupWizardResult struct {
	server  *url.URL
	token   string
	name    string
	version string
	err     error
}

func runTUISetup(configPath string, configWritable bool, config clientConfig, locale, currentToken, apiVersion string, timeout time.Duration, colorEnabled bool) (*url.URL, string, error) {
	defaultPath, _, err := resolveConfigPath("")
	if err != nil {
		return nil, "", err
	}
	size := terminal.GetTerminalSize()
	model := setupWizardModel{
		locale: locale, theme: resolveTUITheme(config.tuiTheme, os.Getenv("COLORFGBG")),
		color: colorEnabled, mouse: config.tuiMouse, unicode: config.tuiUnicode,
		windowWidth: size.Cols, windowHeight: size.Rows,
		configPath: configPath, configWritable: configWritable, config: config,
		apiVersion: apiVersion, timeout: timeout,
		existingToken: currentToken, save: configWritable,
		defaultAvailable: filepath.Clean(defaultPath) != filepath.Clean(configPath),
	}
	finalModel, err := tea.NewProgram(model).Run()
	if err != nil {
		return nil, "", err
	}
	result, ok := finalModel.(setupWizardModel)
	if !ok {
		return nil, "", errors.New(setupText(locale, "invalid_state"))
	}
	if result.cancelled {
		return nil, "", errors.New(setupText(locale, "cancelled"))
	}
	if !result.complete || result.resultServer == nil {
		return nil, "", errors.New(setupText(locale, "incomplete"))
	}
	return result.resultServer, result.resultToken, nil
}

func (m setupWizardModel) Init() tea.Cmd {
	return nil
}

func (m setupWizardModel) Update(message tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := message.(type) {
	case tea.WindowSizeMsg:
		m.windowWidth, m.windowHeight = msg.Width, msg.Height
	case tea.MouseClickMsg:
		if !m.mouse || m.working || m.complete || tea.Mouse(msg).Button != tea.MouseLeft {
			break
		}
		focus := tea.Mouse(msg).Y - m.firstControlRow()
		if focus < 0 || focus > 4 {
			break
		}
		m.focus = focus
		if focus == 2 && m.configWritable {
			m.save = !m.save
		} else if focus == 3 && m.defaultAvailable {
			m.setDefault = !m.setDefault
		} else if focus == 4 {
			m.working = true
			return m, m.submit()
		}
	case setupWizardResult:
		m.working = false
		if msg.err != nil {
			m.errorText = msg.err.Error()
			m.focus = 0
			return m, nil
		}
		m.complete, m.resultServer, m.resultToken = true, msg.server, msg.token
		m.serverName, m.serverVersion = msg.name, msg.version
		return m, nil
	case tea.KeyPressMsg:
		key := msg.String()
		if m.complete {
			if key == "enter" || key == "esc" || key == "ctrl+c" {
				return m, tea.Quit
			}
			return m, nil
		}
		if key == "ctrl+c" || key == "esc" {
			m.cancelled = true
			return m, tea.Quit
		}
		if m.working {
			return m, nil
		}
		if m.errorText != "" {
			m.errorText = ""
		}
		switch key {
		case "tab", "down":
			m.focus = (m.focus + 1) % 5
		case "shift+tab", "up":
			m.focus = (m.focus + 4) % 5
		case "enter":
			switch m.focus {
			case 2:
				if m.configWritable {
					m.save = !m.save
				}
			case 3:
				if m.defaultAvailable {
					m.setDefault = !m.setDefault
				}
			case 4:
				m.working = true
				return m, m.submit()
			default:
				m.focus++
			}
		case "space":
			switch m.focus {
			case 2:
				if m.configWritable {
					m.save = !m.save
				}
			case 3:
				if m.defaultAvailable {
					m.setDefault = !m.setDefault
				}
			}
		case "backspace":
			switch m.focus {
			case 0:
				m.server = trimLastRune(m.server)
			case 1:
				m.token = trimLastRune(m.token)
			}
		default:
			switch m.focus {
			case 0:
				if utf8.RuneCountInString(m.server) < 2048 {
					m.server += msg.Key().Text
				}
			case 1:
				if utf8.RuneCountInString(m.token) < 4096 {
					m.token += msg.Key().Text
				}
			}
		}
	}
	return m, nil
}

func (m setupWizardModel) View() tea.View {
	var out strings.Builder
	styles := currentClientTUIStyles(m.theme, m.color)
	unicodeMode := terminal.SupportsUnicode(m.unicode, m.windowWidth > 0 && os.Getenv("TERM") != "dumb")
	if m.complete {
		connected := i18n.Format(m.locale, "cli.setup.connected", map[string]any{
			"server":  m.serverName,
			"version": m.serverVersion,
		})
		fmt.Fprintf(&out, "%s\n\n%s\n", styles.title.Render(setupText(m.locale, "title")), connected)
		view := tea.NewView(fitTUIContent(out.String(), m.windowWidth, m.windowHeight))
		view.AltScreen = true
		return view
	}
	if m.windowWidth > 0 && m.windowWidth < 20 {
		view := tea.NewView("dict\n\n" + tuiLabel(m.locale, "too_narrow") + "\n")
		view.AltScreen = true
		return view
	}
	compact := m.compact()
	if compact {
		fmt.Fprintf(&out, "%s\n", styles.title.Render(setupText(m.locale, "title")))
	} else {
		fmt.Fprintf(&out, "%s\n\n%s\n\n", styles.title.Render(setupText(m.locale, "title")), setupText(m.locale, "intro"))
	}
	maxValueRunes := 48
	if compact {
		maxValueRunes = 30
	}
	writeSetupField(&out, styles, unicodeMode, m.focus == 0, setupText(m.locale, "server_url"), truncateSetupValue(m.server, maxValueRunes, unicodeMode))
	mask := "*"
	if unicodeMode {
		mask = "•"
	}
	tokenDisplay := truncateSetupValue(strings.Repeat(mask, utf8.RuneCountInString(m.token)), maxValueRunes, unicodeMode)
	writeSetupField(&out, styles, unicodeMode, m.focus == 1, setupText(m.locale, "token_optional"), tokenDisplay)
	writeSetupCheckbox(&out, styles, unicodeMode, m.focus == 2, setupText(m.locale, "save"), m.save, m.configWritable, setupText(m.locale, "unavailable"))
	writeSetupCheckbox(&out, styles, unicodeMode, m.focus == 3, setupText(m.locale, "set_default"), m.setDefault, m.defaultAvailable, setupText(m.locale, "unavailable"))
	marker := "  "
	if m.focus == 4 {
		marker = tuiText(unicodeMode, "› ", "> ")
	}
	testConnection := setupText(m.locale, "test_connection")
	if m.focus == 4 {
		testConnection = styles.selected.Render(testConnection)
	}
	fmt.Fprintf(&out, "%s%s\n", marker, testConnection)
	if m.working {
		fmt.Fprintf(&out, "\n%s\n", styles.muted.Render(setupText(m.locale, "checking")))
	}
	if m.errorText != "" {
		fmt.Fprintf(&out, "\n%s %s\n", styles.error.Render(setupText(m.locale, "error")), m.errorText)
	}
	if compact {
		fmt.Fprintf(&out, "%s\n", setupText(m.locale, "instructions"))
	} else {
		fmt.Fprintf(&out, "\n%s\n", setupText(m.locale, "instructions"))
	}
	view := tea.NewView(fitTUIContent(out.String(), m.windowWidth, m.windowHeight))
	view.AltScreen = true
	if m.mouse {
		view.MouseMode = tea.MouseModeCellMotion
	}
	return view
}

func (m setupWizardModel) compact() bool {
	return m.windowWidth > 0 && m.windowWidth < 60 || m.windowHeight > 0 && m.windowHeight < 16
}

func (m setupWizardModel) firstControlRow() int {
	if m.compact() {
		return 1
	}
	return 4
}

func truncateSetupValue(value string, maximum int, unicodeMode bool) string {
	runes := []rune(value)
	if maximum < 1 || len(runes) <= maximum {
		return value
	}
	ellipsis := "..."
	if unicodeMode {
		ellipsis = "…"
	}
	keep := maximum - utf8.RuneCountInString(ellipsis)
	if keep < 1 {
		return ellipsis
	}
	return string(runes[:keep]) + ellipsis
}

func writeSetupField(out *strings.Builder, styles clientTUIStyles, unicodeMode, focused bool, label, value string) {
	marker := "  "
	if focused {
		marker = tuiText(unicodeMode, "› ", "> ")
		label = styles.selected.Render(label)
	}
	fmt.Fprintf(out, "%s%s: [%s]\n", marker, label, value)
}

func writeSetupCheckbox(out *strings.Builder, styles clientTUIStyles, unicodeMode, focused bool, label string, checked, enabled bool, unavailable string) {
	marker := "  "
	if focused {
		marker = tuiText(unicodeMode, "› ", "> ")
		label = styles.selected.Render(label)
	}
	state := " "
	if checked {
		state = "x"
		if unicodeMode {
			state = "✓"
		}
	}
	if !enabled {
		label += " (" + unavailable + ")"
	}
	fmt.Fprintf(out, "%s[%s] %s\n", marker, state, label)
}

func setupText(locale, key string) string {
	return i18n.Text(locale, "cli.setup."+key)
}

func (m setupWizardModel) submit() tea.Cmd {
	return func() tea.Msg {
		server, err := validateServer(m.server, m.locale)
		if err != nil {
			return setupWizardResult{err: errors.New(setupText(m.locale, "invalid_server"))}
		}
		discovery, err := fetchCLIDiscoveryWithCache(server, 5*time.Second, m.config.cache, m.locale)
		if err != nil {
			return setupWizardResult{err: fmt.Errorf("%s: %w", setupText(m.locale, "connection_failed"), err)}
		}
		enteredToken := strings.TrimSpace(m.token)
		if enteredToken != "" {
			if !validTokenSyntax(enteredToken) {
				return setupWizardResult{err: errors.New(setupText(m.locale, "invalid_token"))}
			}
			status, err := checkClientTokenWithCache(server, enteredToken, m.apiVersion, m.timeout, m.config.cache, m.locale)
			if err != nil {
				return setupWizardResult{err: fmt.Errorf("%s: %w", setupText(m.locale, "check_token"), err)}
			}
			if status != 200 {
				return setupWizardResult{err: clientExitError{code: 77, err: errors.New(setupText(m.locale, "token_rejected"))}}
			}
		}
		if err := persistSetupConfig(m.configPath, m.configWritable, m.config, server.String(), enteredToken, m.save, m.setDefault, m.locale); err != nil {
			return setupWizardResult{err: err}
		}
		if enteredToken == "" {
			enteredToken = m.existingToken
		}
		return setupWizardResult{server: server, token: enteredToken, name: discovery.Name, version: discovery.Version}
	}
}

func persistSetupConfig(configPath string, configWritable bool, config clientConfig, server, token string, save, setDefault bool, locales ...string) error {
	if save {
		if !configWritable {
			locale := "en"
			if len(locales) > 0 {
				locale = locales[0]
			}
			return errors.New(setupText(locale, "read_only"))
		}
		config.server = server
		if token != "" {
			config.saveToken = &token
		}
		if err := writeConfig(configPath, config); err != nil {
			return err
		}
	}
	if !save || !setDefault {
		return nil
	}
	defaultPath, _, err := resolveConfigPath("")
	if err != nil {
		return err
	}
	if filepath.Clean(defaultPath) == filepath.Clean(configPath) {
		return nil
	}
	if err := ensureClientConfig(defaultPath, true); err != nil {
		return err
	}
	defaultConfig, err := readConfig(defaultPath)
	if err != nil {
		return err
	}
	defaultConfig.server = server
	if token != "" {
		defaultConfig.saveToken = &token
	}
	return writeConfig(defaultPath, defaultConfig)
}
