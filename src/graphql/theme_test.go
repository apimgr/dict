package graphql

import (
	"strings"
	"testing"

	"github.com/apimgr/dict/src/common/theme"
)

func TestThemeCSSUsesSharedDarkAndLightPalettes(t *testing.T) {
	css := ThemeCSS()
	for _, color := range []string{
		theme.ThemePaletteDark.Background, theme.ThemePaletteDark.Foreground, theme.ThemePaletteDark.Muted,
		theme.ThemePaletteDark.SurfaceAlt, theme.ThemePaletteDark.Border, theme.ThemePaletteDark.Success,
		theme.ThemePaletteLight.Background, theme.ThemePaletteLight.Foreground, theme.ThemePaletteLight.Muted,
		theme.ThemePaletteLight.SurfaceAlt, theme.ThemePaletteLight.Border, theme.ThemePaletteLight.Success,
	} {
		if !strings.Contains(css, color) {
			t.Errorf("generated GraphiQL theme is missing palette color %s", color)
		}
	}
	for _, selector := range []string{"html.theme-dark .graphiql-container", "html.theme-light .graphiql-container", "html.theme-auto .graphiql-container"} {
		if !strings.Contains(css, selector) {
			t.Errorf("generated GraphiQL theme is missing selector %q", selector)
		}
	}
	for _, rule := range []string{"#graphiql .CodeMirror-scroll", ".CodeMirror .cm-comment", ".CodeMirror .CodeMirror-linenumber", "#graphiql textarea", "font-size: var(--font-size-base) !important", "overflow-wrap: anywhere", "@media (min-width: 640px)", "min-height: var(--size-md)"} {
		if !strings.Contains(css, rule) {
			t.Errorf("generated GraphiQL stylesheet is missing %q", rule)
		}
	}
}
