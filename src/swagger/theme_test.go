package swagger

import (
	"strings"
	"testing"

	"github.com/apimgr/dict/src/common/theme"
)

func TestThemeCSSUsesSharedDarkAndLightPalettes(t *testing.T) {
	css := ThemeCSS()
	for _, color := range []string{
		theme.ThemePaletteDark.Background, theme.ThemePaletteDark.Foreground,
		theme.ThemePaletteDark.SurfaceAlt, theme.ThemePaletteDark.Primary,
		theme.ThemePaletteDark.Border, theme.ThemePaletteDark.Success,
		theme.ThemePaletteDark.Warning, theme.ThemePaletteDark.Error, theme.ThemePaletteDark.Info,
		theme.ThemePaletteLight.Background, theme.ThemePaletteLight.Foreground,
		theme.ThemePaletteLight.SurfaceAlt, theme.ThemePaletteLight.Primary,
		theme.ThemePaletteLight.Border, theme.ThemePaletteLight.Success,
		theme.ThemePaletteLight.Warning, theme.ThemePaletteLight.Error, theme.ThemePaletteLight.Info,
	} {
		if !strings.Contains(css, color) {
			t.Errorf("generated Swagger theme is missing palette color %s", color)
		}
	}
	for _, selector := range []string{"html.theme-dark .swagger-ui", "html.theme-light .swagger-ui", "html.theme-auto .swagger-ui"} {
		if !strings.Contains(css, selector) {
			t.Errorf("generated Swagger theme is missing selector %q", selector)
		}
	}
	for _, rule := range []string{".swagger-ui .download-url-wrapper", ".swagger-ui .topbar .download-url-wrapper .download-url-button", ".swagger-ui input,", ".swagger-ui .authorize > span", "font-size: var(--font-size-base) !important", "background: var(--color-bg-card) !important", ".opblock-summary-control", "min-height: var(--size-md)", "overflow-wrap: anywhere"} {
		if !strings.Contains(css, rule) {
			t.Errorf("generated Swagger stylesheet is missing %q", rule)
		}
	}
}
