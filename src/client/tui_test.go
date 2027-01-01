package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/apimgr/dict/src/common/i18n"
	"github.com/apimgr/dict/src/common/terminal"
	"github.com/apimgr/dict/src/common/theme"
)

func TestClientTUIViewsMatchServerCommandTree(t *testing.T) {
	want := []string{"dictionaries", "define", "search", "match", "entry"}
	if !slices.Equal(clientTUIActions, want) {
		t.Fatalf("TUI actions = %v, want %v", clientTUIActions, want)
	}
	for _, action := range want {
		if len(clientTUIFields(action, "en")) == 0 {
			t.Errorf("TUI action %q has no input view", action)
		}
	}
}

func TestClientTUILabelsExistForEveryLocale(t *testing.T) {
	keys := []string{
		"title", "too_narrow", "help", "result_return", "searching", "error",
		"choose_action", "choose_action_compact", "form_instruction", "help_micro",
		"scroll_result", "micro_error_back", "micro_form", "micro_menu",
		"action.dictionaries", "action.define", "action.search", "action.match", "action.entry",
		"field_language", "field_term", "field_strategy", "field_database", "field_headword",
		"error_language", "error_term", "error_strategy", "error_entry",
	}
	for _, locale := range i18n.Supported() {
		for _, key := range keys {
			if got := tuiLabel(locale.Language, key); got == "cli.tui."+key {
				t.Errorf("locale %q is missing TUI key %q", locale.Language, key)
			}
		}
		if !strings.Contains(tuiLabel(locale.Language, "help"), "g/G") || !strings.Contains(tuiLabel(locale.Language, "help_micro"), "g/G") {
			t.Errorf("locale %q help does not document top and bottom shortcuts", locale.Language)
		}
	}
	if fields := clientTUIFields("entry", "fr"); len(fields) != 2 || fields[0] != "Dictionnaire" || fields[1] != "Mot vedette" {
		t.Fatalf("French entry fields = %v", fields)
	}
}

func TestClientTUIASCIIHeadingKeepsSelectedLocale(t *testing.T) {
	if got := tuiTitle("fr", false); got != "dict - Dictionnaire hors ligne" {
		t.Fatalf("French ASCII TUI title = %q", got)
	}
}

func TestClientSetupFailureMessagesExistForEveryLocale(t *testing.T) {
	for _, locale := range i18n.Supported() {
		for _, key := range []string{"invalid_state", "incomplete"} {
			if got := setupText(locale.Language, key); got == "cli.setup."+key {
				t.Errorf("locale %q is missing setup failure message %q", locale.Language, key)
			}
		}
	}
}

func TestClientDisplaySettingsUseDefaultsAndValidateModes(t *testing.T) {
	config, err := readConfig(filepath.Join(t.TempDir(), "missing.yml"))
	if err != nil || config.displayMode != "auto" || !config.tuiEnabled || !config.tuiMouse || !config.tuiUnicode || config.tuiTheme != "dark" {
		t.Fatalf("missing config defaults = mode:%q enabled:%t mouse:%t unicode:%t theme:%q err=%v", config.displayMode, config.tuiEnabled, config.tuiMouse, config.tuiUnicode, config.tuiTheme, err)
	}
	path := filepath.Join(t.TempDir(), "cli.yml")
	if err := os.WriteFile(path, []byte("display:\n  mode: tui\ntui:\n  enabled: false\n  mouse: false\n  unicode: false\n  theme: light\n"), 0600); err != nil {
		t.Fatal(err)
	}
	config, err = readConfig(path)
	if err != nil || config.displayMode != "tui" || config.tuiEnabled || config.tuiMouse || config.tuiUnicode || config.tuiTheme != "light" {
		t.Fatalf("configured display settings = mode:%q enabled:%t mouse:%t unicode:%t theme:%q err=%v", config.displayMode, config.tuiEnabled, config.tuiMouse, config.tuiUnicode, config.tuiTheme, err)
	}
	if err := os.WriteFile(path, []byte("display:\n  mode: auto\ntui:\n  theme: system\n"), 0600); err != nil {
		t.Fatal(err)
	}
	config, err = readConfig(path)
	if err != nil || config.tuiTheme != "system" {
		t.Fatalf("system theme config = %q, err=%v", config.tuiTheme, err)
	}
	if got := resolveTUITheme(config.tuiTheme, "15;0"); got != "dark" {
		t.Fatalf("system theme with dark background = %q", got)
	}
	if got := resolveTUITheme(config.tuiTheme, "15;7"); got != "light" {
		t.Fatalf("system theme with light background = %q", got)
	}
	if got := resolveTUITheme("invalid", "0;15"); got != "dark" {
		t.Fatalf("invalid theme fallback = %q", got)
	}
	if got := resolveTUITheme("system", "broken"); got != "dark" {
		t.Fatalf("malformed system theme fallback = %q", got)
	}
}

func TestPersistSetupConfigWritesProfileAndOptionalDefault(t *testing.T) {
	root := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", root)
	defaultPath := filepath.Join(root, "apimgr", "dict", "cli.yml")
	profilePath := filepath.Join(root, "apimgr", "dict", "work.yml")
	if err := ensureClientConfig(defaultPath, true); err != nil {
		t.Fatal(err)
	}
	if err := ensureClientConfig(profilePath, true); err != nil {
		t.Fatal(err)
	}
	profile, err := readConfig(profilePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := persistSetupConfig(profilePath, true, profile, "https://dict.example", "setup-token", true, true); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{profilePath, defaultPath} {
		config, err := readConfig(path)
		if err != nil {
			t.Fatal(err)
		}
		if config.server != "https://dict.example" || config.token != "setup-token" {
			t.Errorf("persisted config %q = server %q, token saved=%t", path, config.server, config.token == "setup-token")
		}
	}
}

func TestPersistSetupConfigDoesNothingWhenSavingIsDisabled(t *testing.T) {
	root := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", root)
	defaultPath := filepath.Join(root, "apimgr", "dict", "cli.yml")
	profilePath := filepath.Join(root, "apimgr", "dict", "work.yml")
	for _, path := range []string{defaultPath, profilePath} {
		if err := ensureClientConfig(path, true); err != nil {
			t.Fatal(err)
		}
	}
	profile, err := readConfig(profilePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := persistSetupConfig(profilePath, true, profile, "https://dict.example", "setup-token", false, true); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{profilePath, defaultPath} {
		config, err := readConfig(path)
		if err != nil {
			t.Fatal(err)
		}
		if config.server != "" || config.token != "" {
			t.Errorf("Save disabled but %q was changed: server=%q token_saved=%t", path, config.server, config.token != "")
		}
	}
}

func TestSetupWizardUsesFullScreenAndMasksToken(t *testing.T) {
	model := setupWizardModel{token: "private-token", save: true, configWritable: true, defaultAvailable: false}
	view := model.View()
	if !view.AltScreen {
		t.Fatal("setup wizard did not request the alternate screen")
	}
	for _, expected := range []string{"Server URL", "API token (optional)", "Save to configuration", "Set as default server", "Test connection", "unavailable for the selected config"} {
		if !strings.Contains(view.Content, expected) {
			t.Errorf("setup wizard view is missing %q", expected)
		}
	}
	if strings.Contains(view.Content, "private-token") {
		t.Fatal("setup wizard exposed the token in its view")
	}
}

func TestSetupWizardDoesNotEnableRedundantDefaultForDefaultConfig(t *testing.T) {
	model := setupWizardModel{focus: 3, defaultAvailable: false}
	updated, _ := model.Update(tea.KeyPressMsg(tea.Key{Text: " "}))
	if got := updated.(setupWizardModel).setDefault; got {
		t.Fatal("setup wizard allowed the redundant default-server option")
	}
}

func TestSetupWizardUsesMouseSettingAndPreservesStateOnResize(t *testing.T) {
	model := setupWizardModel{focus: 2, save: true, configWritable: true, windowWidth: 80, windowHeight: 24, mouse: true, theme: "light", color: true}
	view := model.View()
	if view.MouseMode != tea.MouseModeCellMotion || !strings.Contains(view.Content, setupText("en", "save")) {
		t.Fatalf("setup view did not apply mouse or theme preferences: mode=%v view=%q", view.MouseMode, view.Content)
	}
	updated, _ := model.Update(tea.MouseClickMsg(tea.Mouse{Y: 6, Button: tea.MouseLeft}))
	model = updated.(setupWizardModel)
	if model.save {
		t.Fatal("mouse click did not toggle Save to configuration")
	}
	updated, _ = model.Update(tea.WindowSizeMsg{Width: 70, Height: 20})
	model = updated.(setupWizardModel)
	if model.focus != 2 || model.windowWidth != 70 || model.windowHeight != 20 {
		t.Fatalf("setup state did not survive resize: focus=%d size=%dx%d", model.focus, model.windowWidth, model.windowHeight)
	}
	model.mouse = false
	if view := model.View(); view.MouseMode != tea.MouseModeNone {
		t.Fatalf("mouse mode = %v, want disabled", view.MouseMode)
	}
}

func TestSetupWizardUsesCompactViewportAndBoundsInputDisplay(t *testing.T) {
	model := setupWizardModel{
		locale: "en", focus: 0, server: "https://dictionary.example.test/a/very/long/path/to/a/server",
		token: strings.Repeat("private-token", 20), save: true, configWritable: true,
		defaultAvailable: true, windowWidth: 40, windowHeight: 10, mouse: true,
	}
	view := model.View()
	if !view.AltScreen || view.MouseMode != tea.MouseModeCellMotion {
		t.Fatalf("compact setup view did not preserve terminal modes: %#v", view)
	}
	for _, expected := range []string{
		setupText("en", "server_url"), setupText("en", "token_optional"),
		setupText("en", "save"), setupText("en", "set_default"),
		setupText("en", "test_connection"),
	} {
		if !strings.Contains(view.Content, expected) {
			t.Errorf("compact setup view omitted %q: %q", expected, view.Content)
		}
	}
	if strings.Contains(view.Content, "private-token") || strings.Contains(view.Content, "very/long/path/to/a/server") {
		t.Fatalf("compact setup view exposed an unbounded field value: %q", view.Content)
	}
	if lines := strings.Count(view.Content, "\n"); lines > model.windowHeight {
		t.Fatalf("compact setup view has %d rows for a %d-row terminal", lines, model.windowHeight)
	}
}

func TestSetupTUIRequiresUsableViewport(t *testing.T) {
	for _, test := range []struct {
		width, height int
		want          bool
	}{
		{40, 10, true},
		{120, 10, true},
		{40, 9, false},
		{39, 24, false},
		{19, 8, false},
	} {
		if got := setupTUIFits(test.width, test.height); got != test.want {
			t.Errorf("setupTUIFits(%d, %d) = %t, want %t", test.width, test.height, got, test.want)
		}
	}
}

func TestSetupWizardCompactMouseCoordinatesToggleSave(t *testing.T) {
	model := setupWizardModel{locale: "en", focus: 0, save: true, configWritable: true, windowWidth: 40, windowHeight: 10, mouse: true}
	updated, _ := model.Update(tea.MouseClickMsg(tea.Mouse{Y: 3, Button: tea.MouseLeft}))
	model = updated.(setupWizardModel)
	if model.focus != 2 || model.save {
		t.Fatalf("compact save row click = focus %d, save %t", model.focus, model.save)
	}
}

func TestClientTUIBuildsAllCommandArguments(t *testing.T) {
	for _, test := range []struct {
		action string
		values []string
		want   []string
	}{
		{"dictionaries", []string{"fr"}, []string{"dictionaries"}},
		{"define", []string{"hello world"}, []string{"define", "hello world"}},
		{"search", []string{"hello world"}, []string{"search", "hello world"}},
		{"match", []string{"hello", "prefix"}, []string{"match", "hello"}},
		{"entry", []string{"eng-fra", "bonjour"}, []string{"entry", "eng-fra", "bonjour"}},
	} {
		if got := tuiCommandArgs(test.action, test.values); !slices.Equal(got, test.want) {
			t.Errorf("tuiCommandArgs(%q, %v) = %v, want %v", test.action, test.values, got, test.want)
		}
	}
}

func TestClientTUIValidatesInputsBeforeRequest(t *testing.T) {
	for _, test := range []struct {
		action string
		values []string
		valid  bool
	}{
		{"dictionaries", []string{""}, true},
		{"dictionaries", []string{"english-too-long"}, false},
		{"define", []string{"hello"}, true},
		{"define", []string{""}, false},
		{"define", []string{strings.Repeat("a", 257)}, false},
		{"define", []string{strings.Repeat("界", 256)}, true},
		{"define", []string{strings.Repeat("界", 257)}, false},
		{"match", []string{"hello", "prefix"}, true},
		{"match", []string{"hello", "invalid"}, false},
		{"entry", []string{"eng-fra", "bonjour"}, true},
		{"entry", []string{"", "bonjour"}, false},
	} {
		err := validateTUIInput(test.action, test.values, "en")
		if got := err == nil; got != test.valid {
			t.Errorf("validateTUIInput(%q, %v) valid = %t, want %t; err=%v", test.action, test.values, got, test.valid, err)
		}
	}
}

func TestClientTUILiveValidationTracksFieldInput(t *testing.T) {
	model := clientTUIModel{
		locale: "en", action: "define", fields: clientTUIFields("define", "en"),
		values: []string{strings.Repeat("a", 256)},
	}
	updated, _ := model.Update(tea.KeyPressMsg(tea.Key{Text: "a"}))
	model = updated.(clientTUIModel)
	if model.error != tuiLabel("en", "error_term") {
		t.Fatalf("live validation error = %q, want %q", model.error, tuiLabel("en", "error_term"))
	}
	updated, _ = model.Update(tea.KeyPressMsg(tea.Key{Text: "backspace"}))
	model = updated.(clientTUIModel)
	if model.error != "" {
		t.Fatalf("live validation error after correction = %q, want empty", model.error)
	}
}

func TestClientTUIAppliesMouseSettingAndPreservesKeyboardNavigation(t *testing.T) {
	model := clientTUIModel{windowWidth: 80, windowHeight: 24, mouse: true, unicode: false, selected: 0}
	view := model.View()
	if view.MouseMode != tea.MouseModeCellMotion {
		t.Fatalf("mouse mode = %v, want cell motion when enabled", view.MouseMode)
	}
	updated, _ := model.Update(tea.MouseClickMsg(tea.Mouse{X: 2, Y: tuiMenuFirstRow + 1, Button: tea.MouseLeft}))
	model = updated.(clientTUIModel)
	if model.selected != 1 || model.action != "define" {
		t.Fatalf("menu click = selected %d, action %q; want define", model.selected, model.action)
	}
	updated, _ = model.Update(tea.KeyPressMsg(tea.Key{Text: "esc"}))
	model = updated.(clientTUIModel)
	if model.action != "" {
		t.Fatal("keyboard Escape did not remain available after mouse activation")
	}
	model.mouse = false
	if view := model.View(); view.MouseMode != tea.MouseModeNone {
		t.Fatalf("mouse mode = %v, want disabled", view.MouseMode)
	}
}

func TestClientTUIEmojiOutputFollowsSharedSetting(t *testing.T) {
	model := clientTUIModel{windowWidth: 80, windowHeight: 24, result: "dictionary result", emoji: true}
	if view := model.View().Content; !strings.Contains(view, "✅") {
		t.Fatalf("enabled emoji missing from successful result: %q", view)
	}
	model.emoji = false
	if view := model.View().Content; strings.Contains(view, "✅") {
		t.Fatalf("disabled emoji remained in successful result: %q", view)
	}

	model.result = ""
	model.error = "request failed"
	model.emoji = true
	if view := model.View().Content; !strings.Contains(view, "❌") {
		t.Fatalf("enabled emoji missing from error result: %q", view)
	}
	model.emoji = false
	if view := model.View().Content; strings.Contains(view, "❌") {
		t.Fatalf("disabled emoji remained in error result: %q", view)
	}
}

func TestClientTUIHelpIsAvailableAndDismissibleByKeyboard(t *testing.T) {
	model := clientTUIModel{windowWidth: 80, windowHeight: 24}
	updated, _ := model.Update(tea.KeyPressMsg(tea.Key{Text: "?"}))
	model = updated.(clientTUIModel)
	if !model.help || !strings.Contains(model.View().Content, "Tab / Shift+Tab") {
		t.Fatalf("help view missing keyboard guidance: %q", model.View().Content)
	}
	updated, _ = model.Update(tea.KeyPressMsg(tea.Key{Text: "esc"}))
	model = updated.(clientTUIModel)
	if model.help {
		t.Fatal("Escape did not dismiss the help view")
	}
}

func TestClientTUIHelpFitsSmallTerminalLayouts(t *testing.T) {
	for _, size := range []struct {
		name   string
		width  int
		height int
	}{
		{name: "compact", width: 60, height: 16},
		{name: "micro", width: 39, height: 9},
	} {
		t.Run(size.name, func(t *testing.T) {
			model := clientTUIModel{windowWidth: size.width, windowHeight: size.height}
			updated, _ := model.Update(tea.KeyPressMsg(tea.Key{Text: "?"}))
			view := updated.(clientTUIModel).View().Content
			if !strings.Contains(view, "/: search") || !strings.Contains(view, "q: quit") {
				t.Fatalf("small-screen help omitted core shortcuts: %q", view)
			}
			if rows := strings.Count(view, "\n"); rows > size.height {
				t.Fatalf("help exceeds %d rows: %d rows in %q", size.height, rows, view)
			}
		})
	}
}

func TestClientTUISlashOpensSearchAction(t *testing.T) {
	model := clientTUIModel{windowWidth: 80, windowHeight: 24}
	updated, _ := model.Update(tea.KeyPressMsg(tea.Key{Text: "/"}))
	model = updated.(clientTUIModel)
	if model.action != "search" || model.selected != 2 || len(model.fields) != 1 {
		t.Fatalf("slash shortcut opened action %q at %d with fields %v, want search", model.action, model.selected, model.fields)
	}
}

func TestClientTUIMenuSupportsTabAndShiftTabNavigation(t *testing.T) {
	model := clientTUIModel{selected: 0}
	updated, _ := model.Update(tea.KeyPressMsg(tea.Key{Code: tea.KeyTab}))
	model = updated.(clientTUIModel)
	if model.selected != 1 {
		t.Fatalf("Tab selected menu item %d, want second item", model.selected)
	}
	updated, _ = model.Update(tea.KeyPressMsg(tea.Key{Code: tea.KeyTab, Mod: tea.ModShift}))
	model = updated.(clientTUIModel)
	if model.selected != 0 {
		t.Fatalf("Shift+Tab selected menu item %d, want first item", model.selected)
	}
	model.selected = len(clientTUIActions) - 1
	updated, _ = model.Update(tea.KeyPressMsg(tea.Key{Code: tea.KeyTab}))
	model = updated.(clientTUIModel)
	if model.selected != 0 {
		t.Fatalf("Tab from the last menu item selected %d, want first item", model.selected)
	}
}

func TestClientTUITopAndBottomShortcuts(t *testing.T) {
	model := clientTUIModel{windowWidth: 80, windowHeight: 24, selected: 2}
	updated, _ := model.Update(tea.KeyPressMsg(tea.Key{Text: "g"}))
	model = updated.(clientTUIModel)
	if model.selected != 0 {
		t.Fatalf("g selected menu item %d, want first item", model.selected)
	}
	updated, _ = model.Update(tea.KeyPressMsg(tea.Key{Text: "G"}))
	model = updated.(clientTUIModel)
	if model.selected != len(clientTUIActions)-1 {
		t.Fatalf("G selected menu item %d, want last item", model.selected)
	}

	model.windowWidth, model.windowHeight = 20, 8
	model.sizeMode = terminal.SizeModeMicro
	model.result = "one\ntwo\nthree\nfour\nfive"
	updated, _ = model.Update(tea.KeyPressMsg(tea.Key{Text: "G"}))
	model = updated.(clientTUIModel)
	if !strings.Contains(model.View().Content, "five") || strings.Contains(model.View().Content, "one") {
		t.Fatalf("G did not move result viewport to bottom: %q", model.View().Content)
	}
	updated, _ = model.Update(tea.KeyPressMsg(tea.Key{Text: "g"}))
	model = updated.(clientTUIModel)
	if !strings.Contains(model.View().Content, "one") || model.scrollOffset != 0 {
		t.Fatalf("g did not return result viewport to top: offset=%d view=%q", model.scrollOffset, model.View().Content)
	}
}

func TestClientTUIResizesAndRejectsUnusableTerminalSize(t *testing.T) {
	model := clientTUIModel{selected: 2, windowWidth: 80, windowHeight: 24}
	updated, _ := model.Update(tea.WindowSizeMsg{Width: 39, Height: 24})
	model = updated.(clientTUIModel)
	if model.selected != 2 || !strings.Contains(model.View().Content, "> "+tuiLabel("en", "action.search")) || strings.Contains(model.View().Content, "too narrow") {
		t.Fatalf("micro layout lost state or rejected a usable terminal: selected=%d view=%q", model.selected, model.View().Content)
	}
	updated, _ = model.Update(tea.WindowSizeMsg{Width: 60, Height: 9})
	model = updated.(clientTUIModel)
	if model.selected != 2 || !strings.Contains(model.View().Content, "> "+tuiLabel("en", "action.search")) {
		t.Fatalf("short micro layout lost state: selected=%d view=%q", model.selected, model.View().Content)
	}
	updated, _ = model.Update(tea.WindowSizeMsg{Width: 19, Height: 24})
	model = updated.(clientTUIModel)
	if !strings.Contains(model.View().Content, "at least 20 columns") {
		t.Fatalf("unusable width did not show resize guidance: %q", model.View().Content)
	}
	updated, _ = model.Update(tea.WindowSizeMsg{Width: 80, Height: 24})
	model = updated.(clientTUIModel)
	if model.selected != 2 || !strings.Contains(model.View().Content, tuiLabel("en", "action.search")) {
		t.Fatalf("resized TUI did not restore prior selection: %q", model.View().Content)
	}
}

func TestClientTUIResultScrollsAndSurvivesResize(t *testing.T) {
	model := clientTUIModel{result: "one\ntwo\nthree\nfour\nfive", windowWidth: 20, windowHeight: 8, sizeMode: terminal.SizeModeMicro}
	if view := model.View().Content; !strings.Contains(view, "one") || !strings.Contains(view, "three") {
		t.Fatalf("initial result viewport = %q", view)
	}
	updated, _ := model.Update(tea.KeyPressMsg(tea.Key{Text: "down"}))
	model = updated.(clientTUIModel)
	if view := model.View().Content; !strings.Contains(view, "four") || strings.Contains(view, "one") {
		t.Fatalf("scrolled result viewport = %q", view)
	}
	updated, _ = model.Update(tea.WindowSizeMsg{Width: 40, Height: 10})
	model = updated.(clientTUIModel)
	if model.scrollOffset != 0 || !strings.Contains(model.View().Content, "one") {
		t.Fatalf("resized result viewport did not preserve accessible content: offset=%d view=%q", model.scrollOffset, model.View().Content)
	}
}

func TestClientTUIThemeUsesSharedTerminalPalettes(t *testing.T) {
	dark := clientTUITerminalPalette("dark")
	light := clientTUITerminalPalette("light")
	if dark == light || dark != theme.TerminalPaletteDark || light != theme.TerminalPaletteLight {
		t.Fatalf("TUI themes did not select shared palettes: dark=%+v light=%+v", dark, light)
	}
	plain := currentClientTUIStyles("dark", false)
	if strings.Contains(plain.title.Render("title"), "\x1b[") || plain.title.GetBold() {
		t.Fatalf("plain theme retained color styling: %q", plain.title.Render("title"))
	}
}
