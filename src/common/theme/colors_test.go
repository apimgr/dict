package theme

import "testing"

func TestThemePalettesUseDocumentedSemanticColors(t *testing.T) {
	wantDark := ThemePalette{
		Background: "#282a36", Foreground: "#f8f8f2", Primary: "#e0c7ff",
		Secondary: "#50fa7b", Accent: "#ffb3d9", Success: "#50fa7b",
		Warning: "#ffb86c", Error: "#ffb3b3", Info: "#8be9fd",
		Surface: "#2b2d3a", SurfaceAlt: "#21222c", Border: "#959bad", Muted: "#b8c0e0",
	}
	wantLight := ThemePalette{
		Background: "#ffffff", Foreground: "#1f2328", Primary: "#0969da",
		Secondary: "#1a7f37", Accent: "#8250df", Success: "#1a7f37",
		Warning: "#7d4e00", Error: "#d1242f", Info: "#0969da",
		Surface: "#ffffff", SurfaceAlt: "#f6f8fa", Border: "#818b98", Muted: "#59636e",
	}
	if ThemePaletteDark != wantDark {
		t.Errorf("dark theme palette = %#v, want AI.md palette %#v", ThemePaletteDark, wantDark)
	}
	if ThemePaletteLight != wantLight {
		t.Errorf("light theme palette = %#v, want AI.md palette %#v", ThemePaletteLight, wantLight)
	}
}

func TestTerminalPalettesUseDocumentedANSIColors(t *testing.T) {
	if TerminalPaletteDark.Foreground != "15" || TerminalPaletteDark.Muted != "7" || TerminalPaletteDark.Primary != "13" || TerminalPaletteDark.Success != "10" || TerminalPaletteDark.Warning != "11" || TerminalPaletteDark.Error != "9" || TerminalPaletteDark.Info != "12" || TerminalPaletteDark.Border != "13" {
		t.Fatalf("dark terminal palette does not match AI.md: %#v", TerminalPaletteDark)
	}
	if TerminalPaletteLight.Foreground != "0" || TerminalPaletteLight.Muted != "8" || TerminalPaletteLight.Primary != "4" || TerminalPaletteLight.Success != "2" || TerminalPaletteLight.Warning != "3" || TerminalPaletteLight.Error != "1" || TerminalPaletteLight.Info != "4" || TerminalPaletteLight.Border != "4" {
		t.Fatalf("light terminal palette does not match AI.md: %#v", TerminalPaletteLight)
	}
}
