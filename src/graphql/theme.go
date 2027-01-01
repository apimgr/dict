package graphql

import (
	"fmt"
	"strings"

	"github.com/apimgr/dict/src/common/theme"
)

// ThemeCSS returns GraphiQL colors derived from the shared application palettes.
func ThemeCSS() string {
	dark, light := theme.ThemePaletteDark, theme.ThemePaletteLight
	var css strings.Builder
	fmt.Fprint(&css, `#graphiql {
  width: 100%;
  max-width: 100%;
  min-width: 0;
  overflow: hidden;
  direction: ltr;
  color: var(--color-text);
  background: var(--color-bg-card);
  border: var(--border-width) solid var(--color-border);
  border-radius: var(--radius-lg);
}
#graphiql .graphiql-container,
#graphiql .editorWrap,
#graphiql .topBarWrap,
#graphiql .topBar,
#graphiql .toolbar,
#graphiql .queryWrap,
#graphiql .resultWrap {
  box-sizing: border-box;
  min-width: 0;
  max-width: 100%;
}
#graphiql .graphiql-container {
  width: 100%;
  overflow: hidden;
  contain: layout paint;
  flex-direction: column;
}
#graphiql .editorWrap,
#graphiql .topBarWrap,
#graphiql .topBar,
#graphiql .toolbar {
  flex-wrap: wrap;
}
#graphiql .topBar,
#graphiql .toolbar {
  height: auto;
  overflow: visible;
}
#graphiql .toolbar-button,
#graphiql .docExplorerShow,
#graphiql .historyShow {
  min-width: var(--size-md);
  min-height: var(--size-md);
  padding: var(--space-2);
}
#graphiql .CodeMirror,
#graphiql .CodeMirror-scroll {
  min-width: 0;
  max-width: 100%;
}
#graphiql .CodeMirror-scroll {
  overflow-x: auto;
}
#graphiql .CodeMirror-sizer,
#graphiql .CodeMirror-lines,
#graphiql .CodeMirror-measure {
  max-width: 100% !important;
}
#graphiql .CodeMirror-line,
#graphiql .CodeMirror-line-like {
  white-space: pre-wrap !important;
  overflow-wrap: anywhere;
}
#graphiql .CodeMirror textarea {
  width: var(--space-px) !important;
  min-width: var(--space-px) !important;
  height: var(--space-px) !important;
  min-height: var(--space-px) !important;
  overflow: hidden;
}
#graphiql .variable-editor-title-text {
  color: var(--color-text) !important;
  background: var(--color-bg-card) !important;
}
#graphiql input,
#graphiql select,
#graphiql textarea {
  font-size: var(--font-size-base) !important;
}
#graphiql button,
#graphiql [role="button"],
#graphiql input,
#graphiql select,
#graphiql textarea {
  min-width: var(--size-md);
  min-height: var(--size-md);
}
#graphiql button:focus-visible,
#graphiql [role="button"]:focus-visible,
#graphiql input:focus-visible,
#graphiql select:focus-visible,
#graphiql textarea:focus-visible {
  box-shadow: var(--focus-ring-offset);
  outline: none;
}
/* sm */
@media (min-width: 640px) {
  #graphiql .graphiql-container {
    flex-direction: row;
  }
}
`)
	writeTheme := func(mode string, palette theme.ThemePalette) {
		root := "html." + mode + " .graphiql-container"
		fmt.Fprintf(&css, "%s { background: %s; color: %s; }\n", root, palette.Background, palette.Foreground)
		fmt.Fprintf(&css, "%s .CodeMirror { background: %s; color: %s; }\n", root, palette.Background, palette.Foreground)
		fmt.Fprintf(&css, "%s .CodeMirror .cm-comment, %s .CodeMirror .CodeMirror-linenumber { color: %s !important; }\n", root, root, palette.Muted)
		fmt.Fprintf(&css, "%s .CodeMirror-gutters { background: %s; border-inline-end-color: %s; }\n", root, palette.SurfaceAlt, palette.Border)
		fmt.Fprintf(&css, "%s .result-window { background: %s; color: %s; }\n", root, palette.Background, palette.Foreground)
		fmt.Fprintf(&css, "%s .execute-button { background: %s; color: %s; }\n", root, palette.Success, palette.Background)
		fmt.Fprintf(&css, "%s .toolbar-button { background: %s; color: %s; }\n", root, palette.SurfaceAlt, palette.Foreground)
	}
	writeTheme("theme-dark", dark)
	writeTheme("theme-light", light)
	fmt.Fprintln(&css, "@media (prefers-color-scheme: dark) {")
	writeTheme("theme-auto", dark)
	fmt.Fprintln(&css, "}")
	fmt.Fprintln(&css, "@media (prefers-color-scheme: light) {")
	writeTheme("theme-auto", light)
	fmt.Fprintln(&css, "}")
	return css.String()
}
