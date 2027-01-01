package swagger

import (
	"fmt"
	"strings"

	"github.com/apimgr/dict/src/common/theme"
)

// ThemeCSS returns Swagger UI colors derived from the shared application palettes.
func ThemeCSS() string {
	return documentationThemeCSS(".swagger-ui", theme.ThemePaletteDark, theme.ThemePaletteLight)
}

func documentationThemeCSS(selector string, dark, light theme.ThemePalette) string {
	var css strings.Builder
	fmt.Fprint(&css, `.swagger-ui .download-url-wrapper {
  display: flex;
  flex-wrap: wrap;
  gap: var(--space-2);
  align-items: end;
}
.swagger-ui .download-url-label,
.swagger-ui .swagger-server-label {
  display: block;
  color: var(--color-text);
  font-size: var(--font-size-sm);
}
.swagger-ui input,
.swagger-ui select,
.swagger-ui textarea {
  font-size: var(--font-size-base) !important;
}
.swagger-ui .authorize > span {
  color: var(--color-text) !important;
  background: var(--color-bg-card) !important;
}
.swagger-ui .download-url-label {
  flex-basis: 100%;
}
.swagger-ui .download-url-input {
  box-sizing: border-box;
  min-width: 0;
  flex: 1 1 var(--container-xs);
  min-height: var(--size-md);
  color: var(--color-text);
  background: var(--color-bg);
  border-color: var(--color-border);
}
.swagger-ui .topbar .download-url-wrapper .download-url-input {
  color: var(--color-text) !important;
  background: var(--color-bg-card) !important;
  border-color: var(--color-border) !important;
}
.swagger-ui button,
.swagger-ui .models-control {
  min-width: var(--size-md);
  min-height: var(--size-md);
}
.swagger-ui .topbar .download-url-wrapper .download-url-button {
  color: var(--color-on-primary);
  background: var(--color-primary);
  border-color: var(--color-primary);
}
.swagger-ui :is(h1, h2, h3, h4, h5, h6, p, span, label, a, small, div, li, td, th, strong, code, select) {
  color: var(--color-text) !important;
}
.swagger-ui .download-url-label {
  color: var(--color-text) !important;
  background: var(--color-bg-card);
}
.swagger-ui .opblock-summary-method {
  color: var(--color-on-primary) !important;
  background: var(--color-primary) !important;
}
.swagger-ui .json-schema-2020-12-expand-deep-button,
.swagger-ui .json-schema-2020-12__constraint {
  color: var(--color-text) !important;
  background: var(--color-bg-card) !important;
}
.swagger-ui .json-schema-2020-12-expand-deep-button {
  border-color: var(--color-border) !important;
}
.swagger-ui .opblock,
.swagger-ui .scheme-container,
.swagger-ui .opblock .opblock-section-header {
  color: var(--color-text) !important;
  background: var(--color-bg-card) !important;
}
.swagger-ui .opblock-summary,
.swagger-ui .opblock-summary-control,
.swagger-ui .opblock-summary-path,
.swagger-ui .opblock-summary-description {
  min-width: 0;
  max-width: 100%;
  overflow-wrap: anywhere;
}
.swagger-ui .opblock-summary-control {
  box-sizing: border-box;
  width: 100%;
  min-width: 0;
  min-height: var(--size-md);
  padding-block: var(--space-2);
  flex-wrap: wrap;
  white-space: normal;
}
.swagger-ui .opblock-summary .view-line-link,
.swagger-ui .opblock-summary button.copy-to-clipboard {
  display: none;
}
.swagger-ui button:focus-visible,
.swagger-ui input:focus-visible,
.swagger-ui a:focus-visible {
  box-shadow: var(--focus-ring-offset);
  outline: none;
}
`)
	writeTheme := func(mode string, palette theme.ThemePalette, tint string) {
		root := "html." + mode + " " + selector
		fmt.Fprintf(&css, "%s { background: %s; color: %s; }\n", root, palette.Background, palette.Foreground)
		fmt.Fprintf(&css, "%s .topbar { background: %s; }\n", root, palette.SurfaceAlt)
		fmt.Fprintf(&css, "%s .info .title, %s .opblock-tag { color: %s; }\n", root, root, palette.Foreground)
		for _, operation := range []struct {
			name  string
			color string
		}{{"get", palette.Info}, {"post", palette.Success}, {"put", palette.Warning}, {"delete", palette.Error}} {
			fmt.Fprintf(&css, "%s .opblock.opblock-%s { background: color-mix(in srgb, %s %s%%, transparent); border-color: %s; }\n", root, operation.name, operation.color, tint, operation.color)
		}
		fmt.Fprintf(&css, "%s input, %s textarea, %s select { background: %s; color: %s; border-color: %s; }\n", root, root, root, palette.SurfaceAlt, palette.Foreground, palette.Border)
		fmt.Fprintf(&css, "%s .btn { background: %s; color: %s; }\n", root, palette.Primary, palette.Background)
	}
	writeTheme("theme-dark", dark, "12")
	writeTheme("theme-light", light, "10")
	fmt.Fprintf(&css, "@media (prefers-color-scheme: dark) {\n")
	writeTheme("theme-auto", dark, "12")
	fmt.Fprintf(&css, "}\n@media (prefers-color-scheme: light) {\n")
	writeTheme("theme-auto", light, "10")
	fmt.Fprintf(&css, "}\n")
	return css.String()
}
