// Package banner renders the responsive server startup banner.
package banner

import (
	"strings"
	"unicode"
)

// ServerBannerInfo contains values resolved by the startup flow.
type ServerBannerInfo struct {
	AppName         string
	Version         string
	AppMode         string
	StartupDatetime string
	URLs            []string
	OnionURL        string
	I2PURL          string
	SMTPAddress     string
	AdminToken      string
	Labels          Labels
}

// Labels contains the localized labels used by the server banner.
type Labels struct {
	RunningInMode string
	Onion         string
	I2P           string
	SMTP          string
	Listening     string
	Started       string
	AdminToken    string
}

// RenderOptions describes the terminal state at the instant the banner prints.
type RenderOptions struct {
	Width        int
	StdoutIsTTY  bool
	ColorEnabled bool
	NoColor      bool
	TermDumb     bool
	EmojiEnabled bool
}

type line struct {
	plain string
	fancy string
	group int
}

// RenderServerStartupBanner renders the banner and optional first-run token line.
func RenderServerStartupBanner(info ServerBannerInfo, options RenderOptions) string {
	lines := bannerLines(info)
	colorEnabled := options.ColorEnabled && options.StdoutIsTTY && !options.NoColor && !options.TermDumb && options.EmojiEnabled
	var output strings.Builder
	if plainLayout(options) {
		writeLines(&output, lines, false, colorEnabled)
	} else {
		switch {
		case options.Width < 40:
			writeMicro(&output, info, colorEnabled)
		case options.Width < 60:
			writeLines(&output, lines, false, colorEnabled)
		case options.Width < 80:
			writeLines(&output, lines, true, colorEnabled)
		default:
			box, fits := renderBox(lines, options.Width, colorEnabled)
			if fits {
				output.WriteString(box)
			} else {
				writeLines(&output, lines, true, colorEnabled)
			}
		}
	}
	if token := oneLine(info.AdminToken); token != "" {
		output.WriteString(colorize(label(info.Labels.AdminToken, "Admin token (shown once)")+": "+token, colorEnabled))
		output.WriteByte('\n')
	}
	return output.String()
}

func plainLayout(options RenderOptions) bool {
	return !options.StdoutIsTTY || options.NoColor || options.TermDumb || !options.EmojiEnabled
}

func bannerLines(info ServerBannerInfo) []line {
	mode := oneLine(info.AppMode)
	modeIcon := "🔒"
	if strings.HasPrefix(mode, "development") {
		modeIcon = "🔧"
	}
	lines := []line{
		{plain: oneLine(info.AppName) + " · " + oneLine(info.Version), fancy: "🚀 " + oneLine(info.AppName) + " · 📦 " + oneLine(info.Version), group: 0},
		{plain: label(info.Labels.RunningInMode, "Running in mode") + ": " + mode, fancy: modeIcon + " " + label(info.Labels.RunningInMode, "Running in mode") + ": " + mode, group: 1},
	}
	for _, overlay := range []struct {
		icon, label, fallback, value string
	}{
		{"🧅", info.Labels.Onion, "Tor", info.OnionURL},
		{"🔗", info.Labels.I2P, "I2P", info.I2PURL},
		{"📧", info.Labels.SMTP, "SMTP", info.SMTPAddress},
	} {
		if value := oneLine(overlay.value); value != "" {
			plain := label(overlay.label, overlay.fallback) + ": " + value
			lines = append(lines, line{plain: plain, fancy: overlay.icon + " " + plain, group: 2})
		}
	}
	for _, rawURL := range info.URLs {
		if value := oneLine(rawURL); value != "" {
			plain := label(info.Labels.Listening, "Listening on") + " " + value
			lines = append(lines, line{plain: plain, fancy: "📡 " + plain, group: 3})
		}
	}
	started := label(info.Labels.Started, "Server started on") + " " + oneLine(info.StartupDatetime)
	return append(lines, line{plain: started, fancy: "✅ " + started, group: 3})
}

func writeMicro(output *strings.Builder, info ServerBannerInfo, colorEnabled bool) {
	name := oneLine(info.AppName)
	for _, address := range info.URLs {
		if address = oneLine(address); address != "" {
			name += " " + address
			break
		}
	}
	output.WriteString(colorize(name, colorEnabled))
	output.WriteByte('\n')
}

func writeLines(output *strings.Builder, lines []line, fancy, colorEnabled bool) {
	for _, item := range lines {
		if fancy {
			output.WriteString(colorize(item.fancy, colorEnabled))
		} else {
			output.WriteString(colorize(item.plain, colorEnabled))
		}
		output.WriteByte('\n')
	}
}

func renderBox(lines []line, width int, colorEnabled bool) (string, bool) {
	inner := 0
	for _, item := range lines {
		if current := displayWidth(item.fancy); current > inner {
			inner = current
		}
	}
	if width <= 0 || inner+6 > width {
		return "", false
	}
	bar := strings.Repeat("─", inner+4)
	var output strings.Builder
	output.WriteString(colorize("╭"+bar+"╮", colorEnabled) + "\n")
	previousGroup := lines[0].group
	for index, item := range lines {
		if index > 0 && item.group != previousGroup {
			output.WriteString(colorize("├"+bar+"┤", colorEnabled) + "\n")
		}
		padding := inner - displayWidth(item.fancy)
		output.WriteString(colorize("│  "+item.fancy+strings.Repeat(" ", padding)+"  │", colorEnabled) + "\n")
		previousGroup = item.group
	}
	output.WriteString(colorize("╰"+bar+"╯", colorEnabled) + "\n")
	return output.String(), true
}

func colorize(value string, enabled bool) string {
	if !enabled {
		return value
	}
	return "\x1b[36m" + value + "\x1b[0m"
}

func displayWidth(value string) int {
	width := 0
	for _, char := range value {
		if unicode.Is(unicode.Mn, char) || unicode.Is(unicode.Me, char) || char == '\u200d' || char >= '\ufe00' && char <= '\ufe0f' {
			continue
		}
		if unicode.IsControl(char) {
			continue
		}
		if isWide(char) {
			width += 2
		} else {
			width++
		}
	}
	return width
}

func isWide(char rune) bool {
	return char >= 0x1100 && char <= 0x115f ||
		char == 0x2329 || char == 0x232a ||
		char >= 0x2e80 && char <= 0xa4cf ||
		char >= 0xac00 && char <= 0xd7a3 ||
		char >= 0xf900 && char <= 0xfaff ||
		char >= 0xfe10 && char <= 0xfe19 ||
		char >= 0xfe30 && char <= 0xfe6f ||
		char >= 0xff00 && char <= 0xff60 ||
		char >= 0xffe0 && char <= 0xffe6 ||
		char >= 0x1f300 && char <= 0x1faff ||
		char >= 0x20000 && char <= 0x3fffd
}

func oneLine(value string) string {
	var output strings.Builder
	space := false
	for _, char := range strings.TrimSpace(value) {
		if unicode.IsControl(char) || char == '\u2028' || char == '\u2029' {
			if !space {
				output.WriteByte(' ')
				space = true
			}
			continue
		}
		output.WriteRune(char)
		space = false
	}
	return strings.TrimSpace(output.String())
}

func label(value, fallback string) string {
	if value = oneLine(value); value != "" {
		return value
	}
	return fallback
}
