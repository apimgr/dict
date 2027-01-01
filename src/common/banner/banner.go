// Package banner renders startup banners shared by the server and CLI binaries.
package banner

import (
	"io"
	"strings"
	"sync"
	"unicode"
)

var ConsoleMu sync.Mutex

type Line struct {
	Icon  string
	Plain string
	Fancy string
}

type Banner struct {
	Groups     [][]Line
	Micro      string
	MicroAfter []string
	After      []string
}

type RenderOptions struct {
	Width        int
	StdoutIsTTY  bool
	ColorEnabled bool
	NoColor      bool
	TermDumb     bool
	EmojiEnabled bool
}

func Render(value Banner, options RenderOptions) string {
	var output strings.Builder
	color := options.ColorEnabled && options.StdoutIsTTY && !options.NoColor
	plain := !options.StdoutIsTTY || options.NoColor || options.TermDumb || !options.EmojiEnabled
	lines := flatten(value.Groups)
	switch {
	case plain || options.Width >= 40 && options.Width < 60:
		writeGroups(&output, value.Groups, false, color)
	case options.Width < 40:
		writeMicro(&output, value.Micro, options.Width, color)
		for _, line := range value.MicroAfter {
			writeLine(&output, line, color)
		}
	case options.Width < 80:
		writeGroups(&output, value.Groups, true, color)
	default:
		box, fits := renderBox(lines, options.Width, color)
		if fits {
			output.WriteString(box)
		} else {
			writeGroups(&output, value.Groups, true, color)
		}
	}
	for _, line := range value.After {
		writeLine(&output, line, color)
	}
	return output.String()
}

func Print(output io.Writer, value Banner, options RenderOptions) error {
	ConsoleMu.Lock()
	defer ConsoleMu.Unlock()
	_, err := io.WriteString(output, Render(value, options))
	return err
}

type consoleWriter struct {
	output io.Writer
}

func (writer consoleWriter) Write(contents []byte) (int, error) {
	ConsoleMu.Lock()
	defer ConsoleMu.Unlock()
	return writer.output.Write(contents)
}

// ConsoleWriter serializes one writer's output with startup banner writes.
func ConsoleWriter(output io.Writer) io.Writer {
	return consoleWriter{output: output}
}

func writeMicro(output *strings.Builder, value string, width int, color bool) {
	value = oneLine(value)
	if width <= 0 || DisplayWidth(value) <= width {
		writeLine(output, value, color)
		return
	}

	separator := strings.LastIndexByte(value, ' ')
	if separator <= 0 || separator == len(value)-1 {
		writeWrapped(output, value, width, color)
		return
	}
	writeWrapped(output, value[:separator], width, color)
	writeWrapped(output, value[separator+1:], width, color)
}

func writeWrapped(output *strings.Builder, value string, width int, color bool) {
	var line strings.Builder
	lineWidth := 0
	for _, char := range value {
		charWidth := DisplayWidth(string(char))
		if lineWidth > 0 && lineWidth+charWidth > width {
			writeLine(output, line.String(), color)
			line.Reset()
			lineWidth = 0
		}
		line.WriteRune(char)
		lineWidth += charWidth
	}
	if line.Len() > 0 {
		writeLine(output, line.String(), color)
	}
}

func DisplayWidth(value string) int {
	width := 0
	for _, char := range value {
		if unicode.Is(unicode.Mn, char) || unicode.Is(unicode.Me, char) || char == '\u200d' || char >= '\ufe00' && char <= '\ufe0f' || unicode.IsControl(char) {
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

func writeGroups(output *strings.Builder, groups [][]Line, fancy, color bool) {
	for _, group := range groups {
		for _, line := range group {
			text := line.Plain
			if fancy {
				text = line.Fancy
				if text == "" && line.Icon != "" {
					text = line.Icon + " " + line.Plain
				}
			}
			writeLine(output, text, color)
		}
	}
}

func writeLine(output *strings.Builder, value string, color bool) {
	if color {
		output.WriteString("\x1b[36m")
	}
	output.WriteString(oneLine(value))
	if color {
		output.WriteString("\x1b[0m")
	}
	output.WriteByte('\n')
}

func renderBox(lines []boxLine, width int, color bool) (string, bool) {
	inner := 0
	for _, line := range lines {
		if current := DisplayWidth(line.Fancy); current > inner {
			inner = current
		}
	}
	if width <= 0 || inner+6 > width {
		return "", false
	}
	bar := strings.Repeat("─", inner+4)
	var output strings.Builder
	writeLine(&output, "╭"+bar+"╮", color)
	for _, line := range lines {
		padding := inner - DisplayWidth(line.Fancy)
		writeLine(&output, "│  "+line.Fancy+strings.Repeat(" ", padding)+"  │", color)
	}
	writeLine(&output, "╰"+bar+"╯", color)
	return output.String(), true
}

type boxLine struct {
	Fancy string
}

func flatten(groups [][]Line) []boxLine {
	var lines []boxLine
	for _, group := range groups {
		for _, line := range group {
			fancy := line.Fancy
			if fancy == "" {
				fancy = line.Plain
				if line.Icon != "" {
					fancy = line.Icon + " " + fancy
				}
			}
			lines = append(lines, boxLine{Fancy: oneLine(fancy)})
		}
	}
	return lines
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
