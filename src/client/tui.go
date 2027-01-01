package main

import (
	"bytes"
	"errors"
	"fmt"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/apimgr/dict/src/common/i18n"
	"github.com/apimgr/dict/src/common/terminal"
	"github.com/apimgr/dict/src/common/theme"
)

var clientTUIActions = []string{"dictionaries", "define", "search", "match", "entry"}

type clientTUIModel struct {
	server       *url.URL
	locale       string
	output       string
	token        string
	apiVersion   string
	timeout      time.Duration
	retries      int
	retryDelay   time.Duration
	color        bool
	emoji        bool
	theme        string
	mouse        bool
	unicode      bool
	cache        responseCacheConfig
	verbose      bool
	selected     int
	action       string
	fields       []string
	values       []string
	field        int
	result       string
	error        string
	busy         bool
	help         bool
	scrollOffset int
	windowWidth  int
	windowHeight int
	sizeMode     terminal.SizeMode
}

type clientTUIStyles struct {
	base     lipgloss.Style
	title    lipgloss.Style
	selected lipgloss.Style
	error    lipgloss.Style
	success  lipgloss.Style
	warning  lipgloss.Style
	muted    lipgloss.Style
	border   lipgloss.Style
}

type clientTUIResult struct {
	text string
	err  error
}

func runTUI(server *url.URL, locale, output, token, apiVersion string, timeout time.Duration, retries int, retryDelay time.Duration, colorEnabled, emojiEnabled bool, themeName string, mouseEnabled, unicodeEnabled, verbose bool, cache responseCacheConfig) error {
	size := terminal.GetTerminalSize()
	model := clientTUIModel{
		server: server, locale: locale, output: output, token: token,
		apiVersion: apiVersion, timeout: timeout, retries: retries,
		retryDelay: retryDelay, color: colorEnabled, emoji: emojiEnabled, theme: themeName,
		mouse: mouseEnabled, unicode: unicodeEnabled, verbose: verbose, cache: cache,
		windowWidth: size.Cols, windowHeight: size.Rows, sizeMode: size.Mode,
	}
	_, err := tea.NewProgram(model).Run()
	return err
}

func (m clientTUIModel) Init() tea.Cmd {
	return nil
}

func (m clientTUIModel) Update(message tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := message.(type) {
	case tea.WindowSizeMsg:
		m.windowWidth, m.windowHeight = msg.Width, msg.Height
		m.sizeMode = terminal.ModeForSize(msg.Width, msg.Height)
		m.scrollResult(0)
	case tea.MouseClickMsg:
		if !m.mouse || m.busy || m.help || m.result != "" || tea.Mouse(msg).Button != tea.MouseLeft {
			break
		}
		mouse := tea.Mouse(msg)
		if m.action == "" {
			index := mouse.Y - tuiMenuFirstRow
			if index >= 0 && index < len(clientTUIActions) {
				m.selected = index
				m.startAction()
			}
		} else {
			index := mouse.Y - tuiFormFirstRow
			if m.error != "" {
				index -= 2
			}
			if index >= 0 && index < len(m.fields) {
				m.field = index
			}
		}
	case tea.MouseWheelMsg:
		if m.mouse && !m.busy && !m.help && m.result != "" {
			switch tea.Mouse(msg).Button {
			case tea.MouseWheelUp:
				m.scrollResult(-1)
			case tea.MouseWheelDown:
				m.scrollResult(1)
			}
		} else if m.mouse && !m.busy && !m.help && m.result == "" && m.action == "" {
			switch tea.Mouse(msg).Button {
			case tea.MouseWheelUp:
				if m.selected > 0 {
					m.selected--
				}
			case tea.MouseWheelDown:
				if m.selected < len(clientTUIActions)-1 {
					m.selected++
				}
			}
		}
	case clientTUIResult:
		m.busy = false
		m.result = msg.text
		m.scrollOffset = 0
		if msg.err != nil {
			m.error = msg.err.Error()
		}
	case tea.KeyPressMsg:
		key := msg.String()
		if key == "ctrl+c" {
			return m, tea.Quit
		}
		if key == "?" {
			m.help = !m.help
			return m, nil
		}
		if m.help {
			if key == "esc" || key == "q" {
				m.help = false
			}
			return m, nil
		}
		if m.busy {
			return m, nil
		}
		if m.result != "" {
			switch key {
			case "g":
				m.scrollOffset = 0
			case "G":
				m.scrollResult(len(m.result))
			case "up", "k":
				m.scrollResult(-1)
			case "down", "j":
				m.scrollResult(1)
			case "enter", "esc", "backspace", "q":
				m.result, m.error, m.action = "", "", ""
				m.fields, m.values, m.field = nil, nil, 0
				m.scrollOffset = 0
			}
			return m, nil
		}
		if m.error != "" {
			if key == "esc" {
				m.error, m.action = "", ""
				m.fields, m.values, m.field = nil, nil, 0
				return m, nil
			}
			m.error = ""
		}
		if m.action == "" {
			switch key {
			case "g":
				m.selected = 0
			case "G":
				m.selected = len(clientTUIActions) - 1
			case "/":
				for index, action := range clientTUIActions {
					if action == "search" {
						m.selected = index
						m.startAction()
						break
					}
				}
			case "q", "esc":
				return m, tea.Quit
			case "tab":
				m.selected = (m.selected + 1) % len(clientTUIActions)
			case "shift+tab":
				m.selected = (m.selected + len(clientTUIActions) - 1) % len(clientTUIActions)
			case "up", "k":
				if m.selected > 0 {
					m.selected--
				}
			case "down", "j":
				if m.selected < len(clientTUIActions)-1 {
					m.selected++
				}
			case "enter", "space":
				m.startAction()
			}
			return m, nil
		}
		switch key {
		case "esc":
			m.action, m.fields, m.values, m.field = "", nil, nil, 0
		case "tab", "enter":
			if err := validateTUIField(m.action, m.values, m.field, m.locale); err != nil {
				m.error = err.Error()
				return m, nil
			}
			if m.field < len(m.fields)-1 {
				m.field++
			} else {
				if err := validateTUIInput(m.action, m.values, m.locale); err != nil {
					m.error = err.Error()
					return m, nil
				}
				m.busy = true
				return m, m.request()
			}
		case "shift+tab":
			if m.field > 0 {
				m.field--
			}
		case "backspace":
			if m.field < len(m.values) {
				m.values[m.field] = trimLastRune(m.values[m.field])
			}
		default:
			if m.field < len(m.values) {
				m.values[m.field] += msg.Key().Text
			}
		}
		if err := validateTUIField(m.action, m.values, m.field, m.locale); err != nil {
			m.error = err.Error()
		} else {
			m.error = ""
		}
	}
	return m, nil
}

func (m clientTUIModel) View() tea.View {
	var out strings.Builder
	view := tea.NewView("")
	view.AltScreen = true
	sizeMode := m.sizeMode
	if m.windowWidth > 0 && m.windowHeight > 0 {
		sizeMode = terminal.ModeForSize(m.windowWidth, m.windowHeight)
	}
	unicodeMode := terminal.SupportsUnicode(m.unicode, m.windowWidth > 0 && os.Getenv("TERM") != "dumb")
	if m.windowWidth > 0 && m.windowWidth < 20 {
		view.Content = "dict\n\n" + tuiLabel(m.locale, "too_narrow") + "\n"
		return view
	}
	if sizeMode == terminal.SizeModeMicro {
		view.Content = m.microView()
		if m.mouse {
			view.MouseMode = tea.MouseModeCellMotion
		}
		return view
	}
	compact := sizeMode == terminal.SizeModeMinimal
	styles := currentClientTUIStyles(m.theme, m.color)
	if m.help {
		help := tuiLabel(m.locale, "help")
		if sizeMode <= terminal.SizeModeCompact {
			help = tuiLabel(m.locale, "help_micro")
		}
		view.Content = fitTUIContent(help, m.windowWidth, m.windowHeight)
		if m.mouse {
			view.MouseMode = tea.MouseModeCellMotion
		}
		return view
	}
	title := tuiTitle(m.locale, unicodeMode)
	if compact {
		title = "dict"
	}
	fmt.Fprintf(&out, "%s\n\n", styles.title.Render(title))
	if m.result != "" {
		if m.emoji {
			fmt.Fprintf(&out, "✅ %s\n\n", resultScrollViewport(styles.success.Render(m.result), m.windowWidth, m.windowHeight, m.scrollOffset))
		} else {
			fmt.Fprintf(&out, "%s\n\n", resultScrollViewport(styles.success.Render(m.result), m.windowWidth, m.windowHeight, m.scrollOffset))
		}
		fmt.Fprintf(&out, "%s\n", tuiLabel(m.locale, "result_return"))
	} else if m.busy {
		fmt.Fprintf(&out, "%s\n", tuiLabel(m.locale, "searching"))
	} else {
		if m.error != "" {
			icon := ""
			if m.emoji {
				icon = "❌ "
			}
			fmt.Fprintf(&out, "%s\n\n", styles.error.Render(icon+tuiLabel(m.locale, "error")+" "+m.error))
		}
		if m.action == "" {
			instructions := tuiLabel(m.locale, "choose_action")
			if compact {
				instructions = tuiLabel(m.locale, "choose_action_compact")
			}
			if !unicodeMode {
				instructions = strings.ReplaceAll(instructions, "·", "-")
			}
			fmt.Fprintf(&out, "%s\n\n", styles.muted.Render(instructions))
			for index, action := range clientTUIActions {
				action = tuiLabel(m.locale, "action."+action)
				cursor := "  "
				if index == m.selected {
					cursor = tuiText(unicodeMode, "› ", "> ")
					action = styles.selected.Render(action)
				}
				fmt.Fprintf(&out, "%s%s\n", cursor, action)
			}
		} else {
			fmt.Fprintf(&out, "%s %s\n\n", styles.title.Render(tuiLabel(m.locale, "action."+m.action)), tuiLabel(m.locale, "form_instruction"))
			for index, name := range m.fields {
				value := m.values[index]
				marker := "  "
				if index == m.field {
					marker = tuiText(unicodeMode, "› ", "> ")
				}
				fmt.Fprintf(&out, "%s%s: %s\n", marker, name, value)
			}
		}
	}
	view.Content = fitTUIContent(out.String(), m.windowWidth, m.windowHeight)
	if m.mouse {
		view.MouseMode = tea.MouseModeCellMotion
	}
	return view
}

const (
	tuiMenuFirstRow = 4
	tuiFormFirstRow = 4
)

func (m *clientTUIModel) startAction() {
	m.action = clientTUIActions[m.selected]
	m.fields = clientTUIFields(m.action, m.locale)
	m.values = make([]string, len(m.fields))
	if m.action == "match" {
		m.values[1] = "exact"
	}
}

func (m *clientTUIModel) scrollResult(delta int) {
	if m.result == "" {
		return
	}
	width := m.windowWidth - 1
	if width < 1 {
		width = 79
	}
	lines := strings.Split(lipgloss.NewStyle().Width(width).Render(m.result), "\n")
	visible := m.windowHeight - 5
	if visible < 1 {
		visible = 1
	}
	maximum := len(lines) - visible
	if maximum < 0 {
		maximum = 0
	}
	m.scrollOffset += delta
	if m.scrollOffset < 0 {
		m.scrollOffset = 0
	}
	if m.scrollOffset > maximum {
		m.scrollOffset = maximum
	}
}

func (m clientTUIModel) microView() string {
	var out strings.Builder
	switch {
	case m.help:
		out.WriteString(tuiLabel(m.locale, "help_micro"))
	case m.result != "":
		if m.emoji {
			out.WriteString("✅ ")
		}
		out.WriteString(resultScrollViewport(m.result, m.windowWidth, m.windowHeight, m.scrollOffset))
		fmt.Fprintf(&out, "\n%s\n", tuiLabel(m.locale, "scroll_result"))
	case m.busy:
		fmt.Fprintf(&out, "%s\n", tuiLabel(m.locale, "searching"))
	case m.error != "":
		if m.emoji {
			out.WriteString("❌ ")
		}
		fmt.Fprintf(&out, "%s %s\n%s\n", tuiLabel(m.locale, "error"), m.error, tuiLabel(m.locale, "micro_error_back"))
	case m.action != "":
		fmt.Fprintf(&out, "%s\n", tuiLabel(m.locale, "action."+m.action))
		for index, name := range m.fields {
			if index == m.field {
				fmt.Fprintf(&out, "> %s: %s\n", name, m.values[index])
			} else {
				fmt.Fprintf(&out, "  %s: %s\n", name, m.values[index])
			}
		}
		fmt.Fprintf(&out, "%s\n", tuiLabel(m.locale, "micro_form"))
	default:
		fmt.Fprintf(&out, "> %s\n", tuiLabel(m.locale, "action."+clientTUIActions[m.selected]))
		fmt.Fprintf(&out, "%s\n", tuiLabel(m.locale, "micro_menu"))
	}
	return fitTUIContent(out.String(), m.windowWidth, m.windowHeight)
}

func resultScrollViewport(content string, width, height, offset int) string {
	width--
	if width < 1 {
		width = 1
	}
	lines := strings.Split(lipgloss.NewStyle().Width(width).Render(content), "\n")
	visible := height - 5
	if visible < 1 {
		visible = 1
	}
	maximum := len(lines) - visible
	if maximum < 0 {
		maximum = 0
	}
	if offset < 0 {
		offset = 0
	}
	if offset > maximum {
		offset = maximum
	}
	end := offset + visible
	if end > len(lines) {
		end = len(lines)
	}
	return strings.Join(lines[offset:end], "\n")
}

func currentClientTUIStyles(themeName string, colorEnabled bool) clientTUIStyles {
	plain := lipgloss.NewStyle()
	if !colorEnabled {
		return clientTUIStyles{base: plain, title: plain, selected: plain, error: plain, success: plain, warning: plain, muted: plain, border: plain}
	}
	palette := clientTUITerminalPalette(themeName)
	color := func(value string) lipgloss.Style {
		return lipgloss.NewStyle().Foreground(lipgloss.Color(value))
	}
	return clientTUIStyles{
		base:     color(palette.Foreground),
		title:    color(palette.Primary).Bold(true),
		selected: color(palette.Primary).Bold(true),
		error:    color(palette.Error),
		success:  color(palette.Success),
		warning:  color(palette.Warning),
		muted:    color(palette.Muted),
		border:   color(palette.Border),
	}
}

func clientTUITerminalPalette(themeName string) theme.TerminalPalette {
	if themeName == "light" {
		return theme.TerminalPaletteLight
	}
	return theme.TerminalPaletteDark
}

func tuiText(unicodeMode bool, unicodeText, asciiText string) string {
	if unicodeMode {
		return unicodeText
	}
	return asciiText
}

func fitTUIContent(content string, width, height int) string {
	if width > 0 {
		width--
	}
	if width < 1 || height < 1 {
		return content
	}
	return lipgloss.NewStyle().Width(width).MaxHeight(height).Render(content)
}

func (m clientTUIModel) request() tea.Cmd {
	args := tuiCommandArgs(m.action, m.values)
	return func() tea.Msg {
		var output bytes.Buffer
		var details bytes.Buffer
		language, strategy := "", "exact"
		if m.action == "dictionaries" {
			language = m.values[0]
		}
		if m.action == "match" {
			strategy = m.values[1]
		}
		if err := requestAndPrint(m.server, args, "", strategy, language, m.locale, m.output, m.token, m.apiVersion, m.timeout, m.retries, m.retryDelay, m.color, &output, m.cache, m.verbose, &details, m.theme); err != nil {
			return clientTUIResult{err: err}
		}
		return clientTUIResult{text: details.String() + output.String()}
	}
}

func clientTUIFields(action, locale string) []string {
	switch action {
	case "dictionaries":
		return []string{tuiLabel(locale, "field_language")}
	case "define", "search":
		return []string{tuiLabel(locale, "field_term")}
	case "match":
		return []string{tuiLabel(locale, "field_term"), tuiLabel(locale, "field_strategy")}
	case "entry":
		return []string{tuiLabel(locale, "field_database"), tuiLabel(locale, "field_headword")}
	default:
		return nil
	}
}

func validateTUIInput(action string, values []string, locale string) error {
	switch action {
	case "dictionaries":
		if len(values) != 1 || utf8.RuneCountInString(values[0]) > 8 {
			return errors.New(tuiLabel(locale, "error_language"))
		}
	case "define", "search", "match":
		if len(values) == 0 || strings.TrimSpace(values[0]) == "" || utf8.RuneCountInString(values[0]) > 256 {
			return errors.New(tuiLabel(locale, "error_term"))
		}
		if action == "match" && (len(values) < 2 || !slices.Contains([]string{"exact", "prefix", "substring", "suffix", "lev"}, values[1])) {
			return errors.New(tuiLabel(locale, "error_strategy"))
		}
	case "entry":
		if len(values) < 2 || strings.TrimSpace(values[0]) == "" || strings.TrimSpace(values[1]) == "" || utf8.RuneCountInString(values[1]) > 256 {
			return errors.New(tuiLabel(locale, "error_entry"))
		}
	}
	return nil
}

func validateTUIField(action string, values []string, field int, locale string) error {
	if field < 0 || field >= len(values) {
		return nil
	}
	switch action {
	case "dictionaries":
		if utf8.RuneCountInString(values[0]) > 8 {
			return errors.New(tuiLabel(locale, "error_language"))
		}
	case "define", "search", "match":
		if field == 0 && (strings.TrimSpace(values[0]) == "" || utf8.RuneCountInString(values[0]) > 256) {
			return errors.New(tuiLabel(locale, "error_term"))
		}
		if action == "match" && field == 1 && !slices.Contains([]string{"exact", "prefix", "substring", "suffix", "lev"}, values[1]) {
			return errors.New(tuiLabel(locale, "error_strategy"))
		}
	case "entry":
		if strings.TrimSpace(values[field]) == "" || field == 1 && utf8.RuneCountInString(values[1]) > 256 {
			return errors.New(tuiLabel(locale, "error_entry"))
		}
	}
	return nil
}

func tuiLabel(locale, key string) string {
	return i18n.Text(locale, "cli.tui."+key)
}

func tuiTitle(locale string, unicodeMode bool) string {
	title := tuiLabel(locale, "title")
	if !unicodeMode {
		title = strings.ReplaceAll(title, "·", "-")
	}
	return title
}

func tuiCommandArgs(action string, values []string) []string {
	switch action {
	case "dictionaries":
		return []string{"dictionaries"}
	case "define", "search", "match":
		if len(values) > 0 {
			return []string{action, values[0]}
		}
	case "entry":
		if len(values) > 1 {
			return []string{"entry", values[0], values[1]}
		}
	}
	return []string{action}
}

func trimLastRune(value string) string {
	_, size := utf8.DecodeLastRuneInString(value)
	if size == 0 {
		return value
	}
	return value[:len(value)-size]
}
