package server

import (
	"fmt"
	"html/template"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"text/template/parse"

	"github.com/apimgr/dict/src/common/theme"
	tdeparse "github.com/tdewolff/parse/v2"
	parsecss "github.com/tdewolff/parse/v2/css"
)

var (
	cssClassPattern                  = regexp.MustCompile(`\.([_a-zA-Z][-_a-zA-Z0-9]*)`)
	cssIDPattern                     = regexp.MustCompile(`#([_a-zA-Z][-_a-zA-Z0-9]*)`)
	customPropertyDeclarationPattern = regexp.MustCompile(`(?m)(--[a-z][a-z0-9-]*)\s*:\s*([^;}{]+)`)
	htmlClassPattern                 = regexp.MustCompile(`(?is)\bclass\s*=\s*["']([^"']*)["']`)
	cssColorPattern                  = regexp.MustCompile(`(?i)(#[0-9a-f]{3,8}\b|(?:rgb|hsl|hwb|lab|lch|oklab|oklch|color)\s*\()`)
	inlineStylePattern               = regexp.MustCompile(`(?i)\bstyle\s*=`)
	inlineHandlerPattern             = regexp.MustCompile(`(?i)\bon[a-z][a-z0-9_-]*\s*=`)
	styleElementPattern              = regexp.MustCompile(`(?is)<style\b`)
	scriptElementPattern             = regexp.MustCompile(`(?is)<script\b([^>]*)>(.*?)</script\s*>`)
	scriptSourcePattern              = regexp.MustCompile(`(?i)\bsrc\s*=`)
	scriptTypePattern                = regexp.MustCompile(`(?i)\btype\s*=\s*["']([^"']+)["']`)
	forbiddenJavaScriptPattern       = regexp.MustCompile(`(?i)\b(?:innerHTML|insertAdjacentHTML|document\s*\.\s*write|eval\s*\(|new\s+Function\s*\()`)
)

type cssRuleRecord struct {
	file      string
	line      int
	selector  string
	layer     string
	classes   []string
	component bool
}

type cssAtRuleFrame struct {
	name      string
	layer     string
	condition string
}

func TestProjectCSSArchitectureAndTemplateClasses(t *testing.T) {
	styles, err := projectStylesheets()
	if err != nil {
		t.Fatal(err)
	}
	if len(styles) == 0 {
		t.Fatal("no embedded project stylesheets were found")
	}
	allowedFiles := map[string]bool{"common.css": true, "components.css": true, "public.css": true, "admin.css": true}
	for name := range styles {
		if !allowedFiles[name] {
			t.Errorf("project stylesheet %q is outside the allowed stylesheet set", name)
		}
	}
	layerOrder := "@layer reset, tokens, base, components, pages, utilities;"
	if !strings.HasPrefix(strings.TrimSpace(styles["common.css"]), layerOrder) {
		t.Error("common.css must start with the shared cascade layer order")
	}
	orderCount := 0
	for _, source := range styles {
		orderCount += strings.Count(source, layerOrder)
	}
	if orderCount != 1 {
		t.Errorf("shared cascade layer order occurs %d times, want once", orderCount)
	}

	styledClasses := make(map[string]bool)
	for name, source := range styles {
		fileRules, failures := lintProjectStylesheet(name, source)
		for _, failure := range failures {
			t.Error(failure)
		}
		for _, rule := range fileRules {
			for _, className := range rule.classes {
				styledClasses[className] = true
			}
		}
		for _, failure := range cssLiteralDimensionFailures(name, source) {
			t.Error(failure)
		}
	}

	for _, group := range templateClassGroups() {
		styledBesideHook := false
		for _, name := range group {
			styledBesideHook = styledBesideHook || styledClasses[name]
		}
		for _, name := range group {
			if styledClasses[name] {
				continue
			}
			if cssVendorHookClasses[name] {
				continue
			}
			if cssHookOnlyClasses[name] && styledBesideHook {
				continue
			}
			t.Errorf("HTML template class %q has no project stylesheet rule or valid hook pairing", name)
		}
	}
}

func TestProjectStylesheetsImplementTheAIComponentCatalog(t *testing.T) {
	styles, err := projectStylesheets()
	if err != nil {
		t.Fatal(err)
	}
	specBytes, err := os.ReadFile(aiSpecPathForTest(t))
	if err != nil {
		t.Fatal(err)
	}
	expected := aiComponentCatalogClasses(string(specBytes))
	styled := make(map[string]bool)
	for name, source := range styles {
		rules, _ := lintProjectStylesheet(name, source)
		for _, rule := range rules {
			for _, className := range rule.classes {
				styled[className] = true
			}
		}
	}
	for className := range expected {
		if !styled[className] {
			t.Errorf("AI.md component catalog class .%s has no stylesheet rule", className)
		}
	}
}

func aiComponentCatalogClasses(spec string) map[string]bool {
	classes := make(map[string]bool)
	start := strings.Index(spec, "### Component catalog")
	if start < 0 {
		return classes
	}
	end := strings.Index(spec[start+len("### Component catalog"):], "### Shared Patterns")
	if end < 0 {
		return classes
	}
	section := spec[start+len("### Component catalog") : start+len("### Component catalog")+end]
	variantPattern := regexp.MustCompile("`((?:--|-)[a-z][a-z0-9-]*)`")
	sizePattern := regexp.MustCompile("`(sm|lg|xl)`")
	for _, line := range strings.Split(section, "\n") {
		if !strings.HasPrefix(line, "|") || strings.Contains(line, "|-----------") {
			continue
		}
		columns := strings.Split(line, "|")
		if len(columns) < 5 || strings.TrimSpace(columns[1]) == "Component" {
			continue
		}
		baseClasses := cssClassPattern.FindAllStringSubmatch(columns[2], -1)
		for _, match := range baseClasses {
			classes[match[1]] = true
		}
		component := strings.ToLower(strings.TrimSpace(strings.Split(columns[1], ",")[0]))
		base := map[string]string{
			"button": "btn", "input": "input", "form group": "form-group",
			"toggle": "toggle", "check and radio": "check", "tile (picker)": "tile",
			"badge": "badge", "alert": "alert", "toast": "toast",
			"modal": "modal", "table": "data-table", "navigation": "nav-links",
			"header": "site-header", "hub list": "hub-list", "search form": "search-form",
			"filter bar": "filter-bar", "result list": "result-list", "pagination": "pagination",
			"stats": "stats-grid", "tag": "tag", "progress": "progress", "info list": "info-list",
			"panel": "panel", "empty state": "empty-state", "site banner": "site-banner", "icon": "icon",
		}[component]
		if base == "" {
			continue
		}
		for _, match := range variantPattern.FindAllStringSubmatch(columns[3], -1) {
			classes[base+match[1]] = true
		}
		for _, match := range sizePattern.FindAllStringSubmatch(columns[4], -1) {
			classes[base+"-"+match[1]] = true
		}
	}
	return classes
}

func TestProjectCSSBreakpointsAreMobileFirstAndNamed(t *testing.T) {
	styles, err := projectStylesheets()
	if err != nil {
		t.Fatal(err)
	}
	breakpoints := map[string]string{
		"640":  "sm",
		"768":  "md",
		"1024": "lg",
		"1280": "xl",
	}
	pattern := regexp.MustCompile(`@media\s*\(\s*(min|max)-width:\s*([0-9]+)px\s*\)`)
	for file, source := range styles {
		lines := strings.Split(source, "\n")
		for index, line := range lines {
			match := pattern.FindStringSubmatch(line)
			if len(match) != 3 {
				continue
			}
			lineNumber := index + 1
			if match[1] != "min" {
				t.Errorf("%s:%d: responsive breakpoint must be mobile-first min-width", file, lineNumber)
				continue
			}
			name, found := breakpoints[match[2]]
			if !found {
				t.Errorf("%s:%d: breakpoint width %s px is not a named AI.md breakpoint", file, lineNumber, match[2])
				continue
			}
			if index == 0 || strings.TrimSpace(lines[index-1]) != "/* "+name+" */" {
				t.Errorf("%s:%d: %s breakpoint must be preceded by /* %s */", file, lineNumber, name, name)
			}
		}
	}
}

func TestCSSLintRejectsLiteralDimensionsOutsideTokensLayer(t *testing.T) {
	for _, fixture := range []struct {
		name        string
		source      string
		wantFailure bool
	}{
		{"component literal", "@layer components { .sample { width: 44px; } }", true},
		{"page literal", "@layer pages { .sample { padding: 8px; } }", true},
		{"token literal", "@layer tokens { :root { --sample-width: 44px; } }", false},
		{"dynamic viewport height", "@layer components { .sample { max-height: calc(100dvh - var(--space-8)); } }", false},
		{"viewport width remains literal", "@layer components { .sample { width: min(var(--drawer-width), 85vw); } }", true},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			_, failures := lintProjectStylesheet("fixture.css", fixture.source)
			failures = append(failures, cssLiteralDimensionFailures("fixture.css", fixture.source)...)
			found := false
			for _, failure := range failures {
				if strings.Contains(failure, "literal dimension") {
					found = true
				}
			}
			if found != fixture.wantFailure {
				t.Fatalf("literal-dimension lint failure = %t, want %t; failures: %v", found, fixture.wantFailure, failures)
			}
		})
	}
}

func TestProjectCSSVariablesResolveToDeclaredOrRuntimeValues(t *testing.T) {
	styles, err := projectStylesheets()
	if err != nil {
		t.Fatal(err)
	}
	declarationPattern := regexp.MustCompile(`(?:^|[;{])\s*(--[a-z][a-z0-9-]*)\s*:`)
	referencePattern := regexp.MustCompile(`var\(\s*(--[a-z][a-z0-9-]*)`)
	declarations := make(map[string]bool)
	references := make(map[string]bool)
	aliases := make(map[string][]string)
	for _, source := range styles {
		for _, match := range customPropertyDeclarationPattern.FindAllStringSubmatch(source, -1) {
			for _, reference := range referencePattern.FindAllStringSubmatch(match[2], -1) {
				aliases[match[1]] = append(aliases[match[1]], reference[1])
			}
		}
		for _, match := range declarationPattern.FindAllStringSubmatch(source, -1) {
			declarations[match[1]] = true
		}
		for _, match := range referencePattern.FindAllStringSubmatch(source, -1) {
			references[match[1]] = true
		}
	}
	app, err := fs.ReadFile(staticContent, "app.js")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(app), "setProperty('--btn-hold-width'") {
		t.Fatal("app.js must set the documented submit-button hold-width property")
	}
	for name := range references {
		if declarations[name] || name == "--btn-hold-width" {
			continue
		}
		t.Errorf("CSS variable %s is referenced but has no stylesheet definition or documented runtime setter", name)
	}
	state := make(map[string]uint8)
	var visit func(string) bool
	visit = func(name string) bool {
		if state[name] == 1 {
			return true
		}
		if state[name] == 2 {
			return false
		}
		state[name] = 1
		cycle := false
		for _, dependency := range aliases[name] {
			cycle = visit(dependency) || cycle
		}
		state[name] = 2
		return cycle
	}
	for name := range declarations {
		if visit(name) {
			t.Errorf("CSS custom property alias graph contains a cycle reachable from %s", name)
		}
	}
}

func TestProjectCSSCustomPropertiesMatchAIContract(t *testing.T) {
	styles, err := projectStylesheets()
	if err != nil {
		t.Fatal(err)
	}
	specPath := aiSpecPathForTest(t)
	specBytes, err := os.ReadFile(specPath)
	if err != nil {
		t.Fatal(err)
	}
	spec := string(specBytes)
	fontStart := strings.Index(spec, "## CSS — Font Family Variables")
	referenceStart := strings.Index(spec, "## CSS Variable Reference")
	architectureStart := strings.Index(spec, "## CSS Architecture (Cascade Layers)")
	systemStart := strings.Index(spec, "## CSS System (the one definition)")
	if fontStart < 0 || referenceStart <= fontStart || architectureStart <= referenceStart || systemStart < 0 {
		t.Fatal("AI.md CSS token sections are missing or out of order")
	}
	additionalStart := strings.Index(spec[systemStart:], "### Additional tokens") + systemStart
	additionalEnd := strings.Index(spec[additionalStart:], "### Naming") + additionalStart
	fontSection := spec[fontStart:referenceStart]
	referenceSection := spec[referenceStart:architectureStart]
	if additionalStart < systemStart || additionalEnd <= additionalStart {
		t.Fatal("AI.md additional CSS token section is missing or incomplete")
	}
	additionalSection := spec[additionalStart:additionalEnd]
	namePattern := regexp.MustCompile(`(--[a-z][a-z0-9-]*)\s*:`)
	canonical := make(map[string]bool)
	for _, section := range []string{fontSection, referenceSection, additionalSection} {
		for _, match := range namePattern.FindAllStringSubmatch(section, -1) {
			canonical[match[1]] = true
		}
	}

	declarationPattern := regexp.MustCompile(`(?:^|[;{])\s*(--[a-z][a-z0-9-]*)\s*:`)
	referencePattern := regexp.MustCompile(`var\(\s*(--[a-z][a-z0-9-]*)`)
	declarations := make(map[string]bool)
	references := make(map[string]bool)
	componentRoots := make(map[string]bool)
	for _, source := range styles {
		for _, match := range cssClassPattern.FindAllStringSubmatch(source, -1) {
			className := match[1]
			if root, _, found := strings.Cut(className, "-"); found {
				componentRoots[root] = true
			} else {
				componentRoots[className] = true
			}
		}
		for _, match := range declarationPattern.FindAllStringSubmatch(source, -1) {
			declarations[match[1]] = true
		}
		for _, match := range referencePattern.FindAllStringSubmatch(source, -1) {
			references[match[1]] = true
		}
	}
	for name := range canonical {
		if !declarations[name] {
			t.Errorf("AI.md CSS token %s is not defined by a project stylesheet", name)
		}
	}
	for name := range declarations {
		if canonical[name] {
			continue
		}
		component := strings.TrimPrefix(name, "--")
		root, _, _ := strings.Cut(component, "-")
		projectProperty := strings.HasPrefix(name, "--dict-")
		if !projectProperty && name != "--control-height" && !componentRoots[root] {
			t.Errorf("CSS custom property %s is neither an AI.md token nor a component/project property", name)
		}
		if !projectProperty && name != "--control-height" && !references[name] {
			t.Errorf("CSS component/project property %s is defined but never consumed", name)
		}
	}
	for _, name := range cssUnconsumedProjectProperties(styles) {
		t.Errorf("CSS project property %s is defined but never consumed", name)
	}
}

func TestProjectCSSProjectPropertiesMustBeConsumed(t *testing.T) {
	unused := cssUnconsumedProjectProperties(map[string]string{
		"fixture.css": `@layer tokens { :root { --dict-unused: 1rem; } }`,
	})
	if len(unused) != 1 || unused[0] != "--dict-unused" {
		t.Fatalf("unused project properties = %#v, want --dict-unused", unused)
	}

	used := cssUnconsumedProjectProperties(map[string]string{
		"fixture.css": `@layer tokens { :root { --dict-used: 1rem; } } @layer pages { .sample { width: var(--dict-used); } }`,
	})
	if len(used) != 0 {
		t.Fatalf("consumed project properties reported as unused: %#v", used)
	}
}

func cssUnconsumedProjectProperties(styles map[string]string) []string {
	declarationPattern := regexp.MustCompile(`(?:^|[;{])\s*(--dict-[a-z0-9-]+)\s*:`)
	referencePattern := regexp.MustCompile(`var\(\s*(--dict-[a-z0-9-]+)`)
	declarations := make(map[string]bool)
	references := make(map[string]bool)
	for _, source := range styles {
		for _, match := range declarationPattern.FindAllStringSubmatch(source, -1) {
			declarations[match[1]] = true
		}
		for _, match := range referencePattern.FindAllStringSubmatch(source, -1) {
			references[match[1]] = true
		}
	}
	var unused []string
	for name := range declarations {
		if !references[name] {
			unused = append(unused, name)
		}
	}
	return unused
}

func aiSpecPathForTest(t *testing.T) string {
	t.Helper()
	_, sourcePath, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("could not locate css_lint_test.go")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(sourcePath), "..", "..", "AI.md"))
}

func TestSharedCSSPaletteMatchesGoThemePalette(t *testing.T) {
	styles, err := projectStylesheets()
	if err != nil {
		t.Fatal(err)
	}
	source, found := styles["common.css"]
	if !found {
		t.Fatal("common.css was not embedded")
	}
	roles := []struct {
		property string
		palette  func(theme.ThemePalette) string
	}{
		{"--color-bg", func(p theme.ThemePalette) string { return p.Background }},
		{"--color-text", func(p theme.ThemePalette) string { return p.Foreground }},
		{"--color-primary", func(p theme.ThemePalette) string { return p.Primary }},
		{"--color-secondary", func(p theme.ThemePalette) string { return p.Secondary }},
		{"--color-accent", func(p theme.ThemePalette) string { return p.Accent }},
		{"--color-success", func(p theme.ThemePalette) string { return p.Success }},
		{"--color-warning", func(p theme.ThemePalette) string { return p.Warning }},
		{"--color-error", func(p theme.ThemePalette) string { return p.Error }},
		{"--color-info", func(p theme.ThemePalette) string { return p.Info }},
		{"--color-bg-card", func(p theme.ThemePalette) string { return p.Surface }},
		{"--color-bg-secondary", func(p theme.ThemePalette) string { return p.SurfaceAlt }},
		{"--color-border", func(p theme.ThemePalette) string { return p.Border }},
		{"--color-muted", func(p theme.ThemePalette) string { return p.Muted }},
	}
	for _, themeCase := range []struct {
		name     string
		selector string
		palette  theme.ThemePalette
	}{
		{"dark", `:root`, theme.ThemePaletteDark},
		{"light", `html.theme-light`, theme.ThemePaletteLight},
	} {
		block := cssDeclarationBlock(t, source, themeCase.selector)
		for _, role := range roles {
			got := cssDeclarationValue(block, role.property)
			if got != role.palette(themeCase.palette) {
				t.Errorf("%s %s = %q, want Go palette value %q", themeCase.name, role.property, got, role.palette(themeCase.palette))
			}
		}
	}
}

func TestSharedControlsKeepReadableTypeAndDisclosureFocus(t *testing.T) {
	styles, err := projectStylesheets()
	if err != nil {
		t.Fatal(err)
	}
	components, found := styles["components.css"]
	if !found {
		t.Fatal("components.css was not embedded")
	}
	if strings.Contains(components, "No rows to display.") {
		t.Error("shared CSS must not inject untranslated empty-state copy")
	}
	inputSize := cssDeclarationValue(cssDeclarationBlock(t, components, ".input-sm"), "font-size")
	if inputSize != "var(--font-size-base)" {
		t.Errorf(".input-sm font size = %q, want the 16px base text token", inputSize)
	}
	common, found := styles["common.css"]
	if !found {
		t.Fatal("common.css was not embedded")
	}
	if !strings.Contains(common, "summary:focus-visible") || !strings.Contains(common, "summary:focus-visible { box-shadow: var(--focus-ring-offset); outline: none; }") {
		t.Error("native disclosure summaries need the shared visible focus ring")
	}
}

func TestInteractiveSmallControlsKeepMinimumTouchTargetAtEveryViewport(t *testing.T) {
	styles, err := projectStylesheets()
	if err != nil {
		t.Fatal(err)
	}
	components, found := styles["components.css"]
	if !found {
		t.Fatal("components.css was not embedded")
	}
	for _, selector := range []string{".btn-sm", ".input-sm", ".tile-sm"} {
		if block := cssDeclarationBlock(t, components, selector); !strings.Contains(block, "var(--size-md)") {
			t.Errorf("%s does not keep the md touch target by default", selector)
		}
	}
	tooSmallOverride := regexp.MustCompile(`\.(btn-sm|input-sm|tile-sm)\s*\{[^}]*var\(--size-sm\)`)
	for _, match := range tooSmallOverride.FindAllStringSubmatchIndex(components, -1) {
		selector := components[match[2]:match[3]]
		queryStart := strings.LastIndex(components[:match[0]], "@media (min-width: 768px)")
		if queryStart < 0 {
			t.Errorf(".%s shrinks an interactive target below the 44px minimum", selector)
			continue
		}
		depth := 0
		for _, character := range components[queryStart:match[0]] {
			switch character {
			case '{':
				depth++
			case '}':
				depth--
			}
		}
		if depth == 0 {
			t.Errorf(".%s uses the compact size outside the md breakpoint", selector)
		}
	}
}

func TestDropdownMinimumWidthFitsNarrowViewports(t *testing.T) {
	styles, err := projectStylesheets()
	if err != nil {
		t.Fatal(err)
	}
	components, found := styles["components.css"]
	if !found {
		t.Fatal("components.css was not embedded")
	}
	block := cssDeclarationBlock(t, components, ".dropdown-content")
	want := "min(var(--container-aside), calc(100vi - 2 * var(--space-4)))"
	if got := cssDeclarationValue(block, "min-width"); got != want {
		t.Errorf("dropdown minimum width = %q, want viewport-bounded %q", got, want)
	}
}

func TestPreferencesResetActionIsSeparatedFromSaveAndCancel(t *testing.T) {
	styles, err := projectStylesheets()
	if err != nil {
		t.Fatal(err)
	}
	components, found := styles["components.css"]
	if !found {
		t.Fatal("components.css was not embedded")
	}
	margin := cssDeclarationValue(cssDeclarationBlock(t, components, ".form-actions > :last-child"), "margin-inline-start")
	if margin != "auto" {
		t.Errorf("preferences reset action margin-inline-start = %q, want auto", margin)
	}
}

func TestClusterAlignmentUsesSharedLayoutProperties(t *testing.T) {
	styles, err := projectStylesheets()
	if err != nil {
		t.Fatal(err)
	}
	components, found := styles["components.css"]
	if !found {
		t.Fatal("components.css was not embedded")
	}
	cluster := cssDeclarationBlock(t, components, ".cluster")
	for _, required := range []string{
		"align-items: center",
		"justify-content: var(--cluster-justify, flex-start)",
	} {
		if !strings.Contains(cluster, required) {
			t.Errorf("cluster declaration block is missing %q", required)
		}
	}
}

func TestSharedCSSColorPairsMeetDocumentedContrast(t *testing.T) {
	styles, err := projectStylesheets()
	if err != nil {
		t.Fatal(err)
	}
	source, found := styles["common.css"]
	if !found {
		t.Fatal("common.css was not embedded")
	}
	for _, themeCase := range []struct {
		name     string
		selector string
	}{
		{"dark", `:root`},
		{"light", `html.theme-light`},
	} {
		block := cssDeclarationBlock(t, source, themeCase.selector)
		colors := make(map[string]rgbColor)
		for _, property := range []string{
			"--color-primary", "--color-on-primary", "--color-error", "--color-on-error",
			"--color-text", "--color-muted", "--color-border-strong", "--color-bg", "--color-bg-card",
		} {
			value := cssDeclarationValue(block, property)
			color, valid := parseHexColor(value)
			if !valid {
				t.Errorf("%s %s = %q, want a six-digit hex color", themeCase.name, property, value)
				continue
			}
			colors[property] = color
		}
		pairs := []struct {
			foreground string
			background string
			minimum    float64
		}{
			{"--color-primary", "--color-on-primary", 4.5},
			{"--color-error", "--color-on-error", 4.5},
			{"--color-text", "--color-bg", 4.5},
			{"--color-text", "--color-bg-card", 4.5},
			{"--color-muted", "--color-bg", 4.5},
			{"--color-muted", "--color-bg-card", 4.5},
			{"--color-border-strong", "--color-bg", 3},
			{"--color-border-strong", "--color-bg-card", 3},
		}
		for _, pair := range pairs {
			foreground, foregroundOK := colors[pair.foreground]
			background, backgroundOK := colors[pair.background]
			if !foregroundOK || !backgroundOK {
				continue
			}
			if ratio := contrastRatio(foreground, background); ratio < pair.minimum {
				t.Errorf("%s contrast %s on %s = %.2f:1, want at least %.1f:1", themeCase.name, pair.foreground, pair.background, ratio, pair.minimum)
			}
		}
	}
}

func cssDeclarationBlock(t *testing.T, source, selector string) string {
	t.Helper()
	pattern := regexp.MustCompile(`(?s)(?:^|[}\s])` + regexp.QuoteMeta(selector) + `\s*\{([^}]*)\}`)
	match := pattern.FindStringSubmatch(source)
	if len(match) != 2 {
		t.Fatalf("CSS selector %q was not found", selector)
	}
	return match[1]
}

func cssDeclarationValue(block, property string) string {
	pattern := regexp.MustCompile(`(?m)(?:^|;)\s*` + regexp.QuoteMeta(property) + `\s*:\s*([^;]+)\s*;?`)
	match := pattern.FindStringSubmatch(block)
	if len(match) != 2 {
		return ""
	}
	return strings.TrimSpace(match[1])
}

func TestFrontendTemplatesAndJavaScriptFollowAIContract(t *testing.T) {
	for _, root := range []*template.Template{pageTemplate, healthPageTemplate, ownerTokensContentTemplate} {
		if root == nil {
			continue
		}
		for _, tmpl := range root.Templates() {
			if tmpl.Tree == nil || tmpl.Tree.Root == nil {
				continue
			}
			for _, source := range templateTextNodes(tmpl.Tree.Root) {
				if inlineStylePattern.MatchString(source) {
					t.Errorf("template %q contains an inline style attribute", tmpl.Name())
				}
				if inlineHandlerPattern.MatchString(source) {
					t.Errorf("template %q contains an inline event handler", tmpl.Name())
				}
				if styleElementPattern.MatchString(source) {
					t.Errorf("template %q contains a style element", tmpl.Name())
				}
				for _, match := range scriptElementPattern.FindAllStringSubmatch(source, -1) {
					attributes := match[1]
					if scriptSourcePattern.MatchString(attributes) {
						continue
					}
					typeMatch := scriptTypePattern.FindStringSubmatch(attributes)
					if len(typeMatch) == 2 && (strings.EqualFold(typeMatch[1], "application/ld+json") || strings.EqualFold(typeMatch[1], "application/json")) {
						continue
					}
					if strings.TrimSpace(match[2]) != "" {
						t.Errorf("template %q contains an inline executable script", tmpl.Name())
					}
				}
			}
		}
	}

	allowedFirstParty := map[string]int{
		"app.js":              1500,
		"sw.js":               0,
		"js/pages/contact.js": 300,
		"graphiql/init.js":    0,
		"swagger-ui/init.js":  0,
	}
	seenFirstParty := make(map[string]bool)
	err := fs.WalkDir(staticContent, ".", func(name string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() || !strings.HasSuffix(strings.ToLower(name), ".js") {
			return nil
		}
		allowedBudget, firstParty := allowedFirstParty[name]
		if !firstParty {
			if strings.HasPrefix(name, "swagger-ui/") || strings.HasPrefix(name, "graphiql/") {
				return nil
			}
			t.Errorf("JavaScript file %q is not in AI.md's allowed frontend file set", name)
			return nil
		}
		seenFirstParty[name] = true
		sourceBytes, readErr := fs.ReadFile(staticContent, name)
		if readErr != nil {
			return readErr
		}
		source := string(sourceBytes)
		if forbiddenJavaScriptPattern.MatchString(source) {
			t.Errorf("%s contains a forbidden dynamic HTML or code API", name)
		}
		if allowedBudget > 0 && nonCommentJavaScriptLines(source) > allowedBudget {
			t.Errorf("%s exceeds the %d non-comment line budget", name, allowedBudget)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for name := range allowedFirstParty {
		if !seenFirstParty[name] {
			t.Errorf("required frontend JavaScript file %q is missing", name)
		}
	}
	ideaPath := filepath.Join(filepath.Dir(aiSpecPathForTest(t)), "IDEA.md")
	ideaBytes, err := os.ReadFile(ideaPath)
	if err != nil {
		t.Fatal(err)
	}
	serverTemplatePath := filepath.Join(filepath.Dir(ideaPath), "src", "server", "template", "layout", "public.tmpl")
	serverTemplate, err := os.ReadFile(serverTemplatePath)
	if err != nil {
		t.Fatal(err)
	}
	for name := range allowedFirstParty {
		if !strings.HasPrefix(name, "js/pages/") && !strings.HasPrefix(name, "js/components/") {
			continue
		}
		projectPath := "static/" + name
		if !strings.Contains(string(ideaBytes), "`"+projectPath+"`") {
			t.Errorf("scoped JavaScript file %q is not declared in IDEA.md", projectPath)
		}
		assetPath := "/static/" + name
		if !strings.Contains(string(serverTemplate), assetPath) {
			t.Errorf("scoped JavaScript file %q is not requested by a page template", projectPath)
		}
	}
	appScriptIndex := strings.Index(string(serverTemplate), `"/static/app.js"`)
	contactScriptIndex := strings.Index(string(serverTemplate), `"/static/js/pages/contact.js"`)
	if appScriptIndex < 0 || contactScriptIndex <= appScriptIndex || !strings.Contains(string(serverTemplate), `{{if eq .Page "contact"}}`) {
		t.Error("contact.js must load after app.js and only on the contact page")
	}
}

func nonCommentJavaScriptLines(source string) int {
	count := 0
	inBlockComment := false
	for _, line := range strings.Split(source, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if inBlockComment {
			if end := strings.Index(trimmed, "*/"); end >= 0 {
				trimmed = strings.TrimSpace(trimmed[end+2:])
				inBlockComment = false
			} else {
				continue
			}
		}
		for strings.HasPrefix(trimmed, "/*") {
			if end := strings.Index(trimmed[2:], "*/"); end >= 0 {
				trimmed = strings.TrimSpace(trimmed[end+4:])
			} else {
				inBlockComment = true
				trimmed = ""
				break
			}
		}
		if trimmed == "" || strings.HasPrefix(trimmed, "//") {
			continue
		}
		count++
	}
	return count
}

func readProjectStylesheetsForTest(t *testing.T) ([]byte, error) {
	t.Helper()
	styles, err := projectStylesheets()
	if err != nil {
		return nil, err
	}
	var combined strings.Builder
	for _, name := range []string{"common.css", "components.css", "public.css", "admin.css"} {
		if source, found := styles[name]; found {
			combined.WriteString(source)
			combined.WriteByte('\n')
		}
	}
	return []byte(combined.String()), nil
}

func projectStylesheets() (map[string]string, error) {
	styles := make(map[string]string)
	err := fs.WalkDir(staticContent, ".", func(name string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() || !strings.HasSuffix(strings.ToLower(name), ".css") || strings.HasPrefix(name, "vendor/") || name == "swagger-ui/swagger-ui.css" || name == "graphiql/graphiql.min.css" {
			return nil
		}
		content, err := fs.ReadFile(staticContent, name)
		if err != nil {
			return err
		}
		styles[name] = string(content)
		return nil
	})
	return styles, err
}

func lintProjectStylesheet(file, source string) ([]cssRuleRecord, []string) {
	parser := parsecss.NewParser(tdeparse.NewInputString(source), false)
	var failures []string
	var rules []cssRuleRecord
	var atRules []cssAtRuleFrame
	currentLayer := ""

	for {
		previousOffset := parser.Offset()
		grammar, tokenType, data := parser.Next()
		line := cssLine(source, previousOffset)
		switch grammar {
		case parsecss.ErrorGrammar:
			if err := parser.Err(); err != nil && err.Error() != "EOF" {
				failures = append(failures, fmt.Sprintf("%s:%d: CSS parse error: %v", file, line, err))
			}
			return rules, failures
		case parsecss.BeginAtRuleGrammar:
			name := strings.ToLower(strings.TrimPrefix(string(data), "@"))
			frame := cssAtRuleFrame{name: name, layer: currentLayer, condition: cssTokens(parser.Values())}
			if name == "layer" {
				params := strings.TrimSpace(cssTokens(parser.Values()))
				if params != "" {
					frame.layer = strings.FieldsFunc(params, func(r rune) bool { return r == ',' || r == ' ' })[0]
					currentLayer = frame.layer
				}
			}
			atRules = append(atRules, frame)
		case parsecss.EndAtRuleGrammar:
			if len(atRules) > 0 {
				atRules = atRules[:len(atRules)-1]
				currentLayer = ""
				for index := len(atRules) - 1; index >= 0; index-- {
					if atRules[index].layer != "" {
						currentLayer = atRules[index].layer
						break
					}
				}
			}
		case parsecss.BeginRulesetGrammar, parsecss.QualifiedRuleGrammar:
			selector := cssTokens(parser.Values())
			if selector == "" {
				break
			}
			classMatches := cssClassPattern.FindAllStringSubmatch(selector, -1)
			classes := make([]string, 0, len(classMatches))
			for _, match := range classMatches {
				classes = append(classes, match[1])
			}
			rule := cssRuleRecord{file: file, line: line, selector: selector, layer: currentLayer, classes: classes}
			if currentLayer == "" {
				failures = append(failures, fmt.Sprintf("%s:%d: selector %q is outside a cascade layer", file, line, selector))
			}
			if cssIDPattern.MatchString(selector) {
				failures = append(failures, fmt.Sprintf("%s:%d: selector %q contains an ID selector", file, line, selector))
			}
			if currentLayer == "components" && cssSpecificityTooHigh(selector) {
				failures = append(failures, fmt.Sprintf("%s:%d: component selector %q exceeds specificity (0,4,1)", file, line, selector))
			}
			if currentLayer == "components" && cssForeignDescendantSelector(selector) {
				failures = append(failures, fmt.Sprintf("%s:%d: component selector %q styles a foreign component descendant", file, line, selector))
			}
			if currentLayer == "components" && cssForeignBareElement(selector) {
				failures = append(failures, fmt.Sprintf("%s:%d: component selector %q styles a bare element under a generic or foreign component", file, line, selector))
			}
			if grammar == parsecss.BeginRulesetGrammar {
				rule.component = currentLayer == "components"
				rules = append(rules, rule)
			} else {
				rules = append(rules, rule)
			}
		case parsecss.DeclarationGrammar, parsecss.CustomPropertyGrammar:
			declaration := cssTokens(parser.Values())
			property, value, found := strings.Cut(declaration, ":")
			if !found {
				break
			}
			property = strings.ToLower(strings.TrimSpace(property))
			value = strings.TrimSpace(value)
			if strings.Contains(strings.ToLower(value), "!important") && !cssImportantAllowed(currentLayer, atRules) {
				failures = append(failures, fmt.Sprintf("%s:%d: !important is not allowed for %s", file, line, property))
			}
			if currentLayer != "tokens" && (cssColorPattern.MatchString(value) || cssForbiddenLiteral(property, value) || hasLiteralDimensionForProperty(property, value)) {
				failures = append(failures, fmt.Sprintf("%s:%d: literal value for %s is outside the tokens layer", file, line, property))
			}
			if cssForbiddenPhysicalProperty(property, value) {
				failures = append(failures, fmt.Sprintf("%s:%d: use a logical property instead of %s", file, line, property))
			}
		case parsecss.AtRuleGrammar:
			if tokenType == parsecss.ErrorToken {
				failures = append(failures, fmt.Sprintf("%s:%d: invalid CSS at-rule", file, line))
			}
		}
	}
}

func cssLiteralDimensionFailures(file, source string) []string {
	clean := regexp.MustCompile(`(?s)/\*.*?\*/`).ReplaceAllStringFunc(source, func(comment string) string {
		return strings.Map(func(char rune) rune {
			if char == '\n' {
				return '\n'
			}
			return ' '
		}, comment)
	})
	tokenStart, tokenEnd, hasTokensLayer := cssLayerContentRange(clean, "tokens")
	declarationPattern := regexp.MustCompile(`(?:^|[;{}])\s*([a-zA-Z-]+|--[a-zA-Z0-9-]+)\s*:\s*([^;{}]+)`)
	var failures []string
	for _, location := range declarationPattern.FindAllStringSubmatchIndex(clean, -1) {
		if hasTokensLayer && location[0] >= tokenStart && location[1] <= tokenEnd {
			continue
		}
		property := clean[location[2]:location[3]]
		value := strings.TrimSpace(clean[location[4]:location[5]])
		if hasLiteralDimensionForProperty(property, value) {
			failures = append(failures, fmt.Sprintf("%s:%d: literal dimension %q for %s is outside the tokens layer", file, cssLine(clean, location[2]), value, property))
		}
	}
	return failures
}

func cssLayerContentRange(source, layer string) (int, int, bool) {
	start := strings.Index(source, "@layer "+layer)
	if start < 0 {
		return 0, 0, false
	}
	open := strings.IndexByte(source[start:], '{')
	if open < 0 {
		return 0, 0, false
	}
	open += start
	depth := 1
	for index := open + 1; index < len(source); index++ {
		switch source[index] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return open + 1, index, true
			}
		}
	}
	return 0, 0, false
}

func cssTokens(tokens []parsecss.Token) string {
	var result strings.Builder
	for _, token := range tokens {
		result.Write(token.Data)
	}
	return result.String()
}

func cssLine(source string, offset int) int {
	if offset < 0 {
		offset = 0
	}
	if offset > len(source) {
		offset = len(source)
	}
	return 1 + strings.Count(source[:offset], "\n")
}

func cssSpecificityTooHigh(selector string) bool {
	pseudoPattern := regexp.MustCompile(`::[-_a-zA-Z][-_a-zA-Z0-9]*|:[-_a-zA-Z][-_a-zA-Z0-9]*`)
	elementPattern := regexp.MustCompile(`(?:^|[\s>+~,(])(?:[a-zA-Z][-_a-zA-Z0-9]*|::[-_a-zA-Z][-_a-zA-Z0-9]*)`)
	for _, single := range strings.Split(selector, ",") {
		specificityInput := regexp.MustCompile(`:(?:not|is|has|where)\(`).ReplaceAllString(single, "(")
		classes := len(cssClassPattern.FindAllString(specificityInput, -1)) + strings.Count(specificityInput, "[")
		for _, match := range pseudoPattern.FindAllString(specificityInput, -1) {
			if !strings.HasPrefix(match, "::") && !strings.HasPrefix(match, ":where") {
				classes++
			}
		}
		elements := len(elementPattern.FindAllString(specificityInput, -1))
		if classes > 4 || elements > 1 {
			return true
		}
	}
	return false
}

func cssForeignDescendantSelector(selector string) bool {
	for _, part := range strings.Split(selector, ",") {
		if strings.Contains(part, "~") {
			continue
		}
		part = cssWithoutFunctionalPseudos(strings.TrimSpace(part))
		parts := regexp.MustCompile(`\s+|\s*>\s*`).Split(part, -1)
		if len(parts) < 2 {
			continue
		}
		parentClasses := cssClassPattern.FindAllStringSubmatch(parts[0], -1)
		if len(parentClasses) == 0 {
			continue
		}
		parent := parentClasses[len(parentClasses)-1][1]
		if parent == "nav-collapsed" || strings.HasPrefix(parent, "page-") {
			continue
		}
		for _, childClass := range cssClassPattern.FindAllStringSubmatch(strings.Join(parts[1:], " "), -1) {
			child := childClass[1]
			if child != parent && !strings.HasPrefix(child, parent+"-") && !strings.HasPrefix(child, parent+"--") {
				return true
			}
		}
	}
	return false
}

func cssForeignBareElement(selector string) bool {
	allowedOwnedElements := map[string]bool{"dt": true, "dd": true, "th": true, "td": true, "pre": true, "code": true, "input": true, "label": true}
	allowedFooterElements := map[string]bool{"p": true, "a": true}
	elementPattern := regexp.MustCompile(`(?:^|[\s>+~])([a-zA-Z][-_a-zA-Z0-9]*)(?:\b|[:.])`)
	for _, single := range strings.Split(selector, ",") {
		single = cssWithoutFunctionalPseudos(single)
		matches := elementPattern.FindAllStringSubmatch(single, -1)
		if len(matches) == 0 {
			continue
		}
		subject := matches[len(matches)-1][1]
		if allowedOwnedElements[subject] || (strings.Contains(single, ".site-footer") && allowedFooterElements[subject]) {
			continue
		}
		if len(cssClassPattern.FindAllStringSubmatch(single, -1)) > 0 {
			return true
		}
	}
	return false
}

func cssWithoutFunctionalPseudos(selector string) string {
	var result strings.Builder
	for index := 0; index < len(selector); index++ {
		if selector[index] != ':' {
			result.WriteByte(selector[index])
			continue
		}
		nameEnd := index + 1
		for nameEnd < len(selector) && (selector[nameEnd] == '-' || selector[nameEnd] == '_' ||
			(selector[nameEnd] >= 'a' && selector[nameEnd] <= 'z') || (selector[nameEnd] >= 'A' && selector[nameEnd] <= 'Z') ||
			(selector[nameEnd] >= '0' && selector[nameEnd] <= '9')) {
			nameEnd++
		}
		if nameEnd < len(selector) && selector[nameEnd] == '(' {
			depth := 1
			index = nameEnd + 1
			for index < len(selector) && depth > 0 {
				switch selector[index] {
				case '(':
					depth++
				case ')':
					depth--
				}
				index++
			}
			index--
			continue
		}
		result.WriteString(selector[index:nameEnd])
		index = nameEnd - 1
	}
	return result.String()
}

func cssForbiddenLiteral(property, value string) bool {
	if property == "color" || strings.HasSuffix(property, "-color") || property == "background" || property == "background-image" {
		return cssColorPattern.MatchString(value)
	}
	switch property {
	case "font-size", "margin", "padding", "gap", "row-gap", "column-gap", "border-radius":
		return hasLiteralDimensionForProperty(property, value)
	}
	if property == "width" || property == "height" || strings.HasPrefix(property, "min-width") || strings.HasPrefix(property, "max-width") || strings.HasPrefix(property, "min-height") || strings.HasPrefix(property, "max-height") || strings.HasPrefix(property, "border-width") {
		return hasLiteralDimensionForProperty(property, value)
	}
	return false
}

func hasLiteralDimensionForProperty(property, value string) bool {
	if property == "height" || property == "min-height" || property == "max-height" {
		value = regexp.MustCompile(`(^|[^0-9.])100dvh\b`).ReplaceAllString(value, "$1")
	}
	return hasLiteralDimension(value)
}

func hasLiteralDimension(value string) bool {
	return regexp.MustCompile(`(?:^|[^0-9.])(?:[0-9]+(?:\.[0-9]+)?|\.[0-9]+)(?:px|rem|em|ch|vw|vh|dvw|dvh|svh|lvh|ms|s)\b`).MatchString(regexp.MustCompile(`(?:^|[^0-9.])0(?:\.0+)?(?:px|rem|em|ch|vw|vh|dvw|dvh|svh|lvh|ms|s)\b`).ReplaceAllString(value, ""))
}

func cssForbiddenPhysicalProperty(property, value string) bool {
	if strings.HasPrefix(property, "inline-size") || strings.HasPrefix(property, "block-size") {
		return true
	}
	if property == "inset" || strings.HasPrefix(property, "inset-top") || strings.HasPrefix(property, "inset-right") || strings.HasPrefix(property, "inset-bottom") || strings.HasPrefix(property, "inset-left") {
		return true
	}
	for _, name := range []string{"margin", "padding"} {
		if strings.HasPrefix(property, name+"-") && !strings.HasPrefix(property, name+"-inline-") && !strings.HasPrefix(property, name+"-block-") {
			return true
		}
		if property == name && !cssUniformFourSides(value) {
			return true
		}
	}
	if strings.HasPrefix(property, "border-") && (strings.Contains(property, "-left") || strings.Contains(property, "-right") || strings.Contains(property, "-top") || strings.Contains(property, "-bottom") || strings.Contains(property, "top-") || strings.Contains(property, "bottom-")) {
		return true
	}
	if property == "border-radius" && !cssUniformFourSides(value) {
		return true
	}
	if property == "text-align" && (strings.Contains(value, "left") || strings.Contains(value, "right")) {
		return true
	}
	if (property == "float" || property == "clear") && (value == "left" || value == "right") {
		return true
	}
	return false
}

func cssUniformFourSides(value string) bool {
	parts := strings.Fields(strings.Split(value, "/")[0])
	if len(parts) == 0 || len(parts) > 4 {
		return false
	}
	for _, part := range parts[1:] {
		if part != parts[0] {
			return false
		}
	}
	return true
}

func cssImportantAllowed(layer string, atRules []cssAtRuleFrame) bool {
	if layer != "utilities" {
		return false
	}
	for _, rule := range atRules {
		if rule.name == "media" && (strings.Contains(rule.condition, "print") || strings.Contains(rule.condition, "prefers-reduced-motion")) {
			return true
		}
	}
	return false
}

func templateClassGroups() [][]string {
	var groups [][]string
	for _, root := range []*template.Template{pageTemplate, healthPageTemplate, ownerTokensContentTemplate} {
		if root == nil {
			continue
		}
		for _, tmpl := range root.Templates() {
			if tmpl.Tree == nil || tmpl.Tree.Root == nil {
				continue
			}
			for _, text := range templateTextNodes(tmpl.Tree.Root) {
				for _, match := range htmlClassPattern.FindAllStringSubmatch(text, -1) {
					groups = append(groups, strings.Fields(match[1]))
				}
			}
		}
	}
	return groups
}

func templateTextNodes(node parse.Node) []string {
	if node == nil {
		return nil
	}
	switch current := node.(type) {
	case *parse.TextNode:
		if current == nil {
			return nil
		}
		return []string{string(current.Text)}
	case *parse.ListNode:
		if current == nil {
			return nil
		}
		var text []string
		for _, child := range current.Nodes {
			text = append(text, templateTextNodes(child)...)
		}
		return text
	case *parse.IfNode:
		if current == nil {
			return nil
		}
		return append(templateTextNodes(current.List), templateTextNodes(current.ElseList)...)
	case *parse.RangeNode:
		if current == nil {
			return nil
		}
		return append(templateTextNodes(current.List), templateTextNodes(current.ElseList)...)
	case *parse.WithNode:
		if current == nil {
			return nil
		}
		return append(templateTextNodes(current.List), templateTextNodes(current.ElseList)...)
	default:
		return nil
	}
}

var cssHookOnlyClasses = map[string]bool{
	"about-page": true, "contact-page": true, "entry-page": true,
	"help-page": true, "key-point": true, "privacy-policy": true,
	"search-page": true, "tagline": true, "terms-page": true,
}

var cssVendorHookClasses = map[string]bool{"g-recaptcha": true, "h-captcha": true}
