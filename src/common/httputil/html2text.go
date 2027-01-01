package httputil

import (
	"fmt"
	"html"
	"strings"

	xhtml "golang.org/x/net/html"
)

// HTML2TextConverter turns server-rendered HTML into readable terminal text.
func HTML2TextConverter(source string, width int) string {
	if width < 20 {
		width = 80
	}
	document, err := xhtml.Parse(strings.NewReader(source))
	if err != nil {
		return strings.TrimSpace(stripTags(source)) + "\n"
	}
	var output strings.Builder
	convertNode(&output, document, width)
	return normalizeOutput(output.String())
}

func convertNode(output *strings.Builder, node *xhtml.Node, width int) {
	if node.Type == xhtml.TextNode {
		writeInline(output, node.Data)
		return
	}
	if node.Type != xhtml.ElementNode {
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			convertNode(output, child, width)
		}
		return
	}
	switch node.Data {
	case "script", "style", "form", "button", "input", "select", "textarea", "nav", "svg":
		return
	case "h1":
		text := strings.ToUpper(nodeText(node))
		line := strings.Repeat("═", width)
		writeBlock(output, line+"\n"+centerText(text, width)+"\n"+line+"\n\n")
	case "h2":
		writeBlock(output, "─── "+nodeText(node)+" ───\n\n")
	case "h3":
		writeBlock(output, "► "+nodeText(node)+"\n\n")
	case "p":
		writeBlock(output, wordWrap(inlineText(node), width)+"\n\n")
	case "ul", "ol":
		index := 0
		for item := node.FirstChild; item != nil; item = item.NextSibling {
			if item.Type != xhtml.ElementNode || item.Data != "li" {
				continue
			}
			index++
			prefix := "  • "
			if node.Data == "ol" {
				prefix = fmt.Sprintf("  %d. ", index)
			}
			writeBlock(output, prefix+wordWrap(inlineText(item), width-len(prefix))+"\n")
		}
		writeBlock(output, "\n")
	case "a":
		text, href := inlineText(node), nodeAttribute(node, "href")
		if href != "" {
			writeInline(output, text+" ["+href+"]")
		} else {
			writeInline(output, text)
		}
	case "strong", "b":
		writeInline(output, "*"+nodeText(node)+"*")
	case "em", "i":
		writeInline(output, "_"+nodeText(node)+"_")
	case "code":
		writeInline(output, "\x60"+nodeText(node)+"\x60")
	case "pre":
		for _, line := range strings.Split(strings.TrimRight(rawText(node), "\n"), "\n") {
			writeBlock(output, "    "+line+"\n")
		}
		writeBlock(output, "\n")
	case "table":
		convertTable(output, node, width)
	case "hr":
		writeBlock(output, strings.Repeat("─", width)+"\n\n")
	case "blockquote":
		for _, line := range strings.Split(nodeText(node), "\n") {
			writeBlock(output, "│ "+line+"\n")
		}
		writeBlock(output, "\n")
	case "br":
		writeBlock(output, "\n")
	default:
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			convertNode(output, child, width)
		}
	}
}

func convertTable(output *strings.Builder, table *xhtml.Node, width int) {
	var rows [][]string
	var visit func(*xhtml.Node)
	visit = func(node *xhtml.Node) {
		if node.Type == xhtml.ElementNode && node.Data == "tr" {
			var row []string
			for cell := node.FirstChild; cell != nil; cell = cell.NextSibling {
				if cell.Type == xhtml.ElementNode && (cell.Data == "th" || cell.Data == "td") {
					row = append(row, nodeText(cell))
				}
			}
			if len(row) > 0 {
				rows = append(rows, row)
			}
			return
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			visit(child)
		}
	}
	visit(table)
	for index, row := range rows {
		writeBlock(output, "│ "+strings.Join(row, " │ ")+" │\n")
		if index == 0 {
			writeBlock(output, "├"+strings.Repeat("─", max(width-2, 1))+"┤\n")
		}
	}
	if len(rows) > 0 {
		writeBlock(output, "\n")
	}
}

func nodeText(node *xhtml.Node) string {
	var output strings.Builder
	var collect func(*xhtml.Node)
	collect = func(current *xhtml.Node) {
		if current.Type == xhtml.ElementNode {
			switch current.Data {
			case "script", "style", "form", "button", "input", "select", "textarea":
				return
			}
		}
		if current.Type == xhtml.TextNode {
			text := strings.Join(strings.Fields(current.Data), " ")
			if text != "" {
				if output.Len() > 0 {
					output.WriteByte(' ')
				}
				output.WriteString(text)
			}
		}
		for child := current.FirstChild; child != nil; child = child.NextSibling {
			collect(child)
		}
	}
	collect(node)
	return strings.TrimSpace(output.String())
}

func inlineText(node *xhtml.Node) string {
	if node.Type == xhtml.TextNode {
		return strings.Join(strings.Fields(node.Data), " ")
	}
	if node.Type != xhtml.ElementNode {
		var parts []string
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			if text := inlineText(child); text != "" {
				parts = append(parts, text)
			}
		}
		return strings.Join(parts, " ")
	}
	switch node.Data {
	case "script", "style", "form", "button", "input", "select", "textarea":
		return ""
	case "strong", "b":
		return "*" + inlineChildren(node) + "*"
	case "em", "i":
		return "_" + inlineChildren(node) + "_"
	case "code":
		return "\x60" + inlineChildren(node) + "\x60"
	case "a":
		text := inlineChildren(node)
		if href := nodeAttribute(node, "href"); href != "" {
			return text + " [" + href + "]"
		}
		return text
	case "br":
		return "\n"
	default:
		return inlineChildren(node)
	}
}

func inlineChildren(node *xhtml.Node) string {
	var parts []string
	for child := node.FirstChild; child != nil; child = child.NextSibling {
		if text := inlineText(child); text != "" {
			parts = append(parts, text)
		}
	}
	return strings.Join(parts, " ")
}

func rawText(node *xhtml.Node) string {
	if node.Type == xhtml.TextNode {
		return node.Data
	}
	if node.Type == xhtml.ElementNode {
		switch node.Data {
		case "script", "style", "form", "button", "input", "select", "textarea":
			return ""
		case "br":
			return "\n"
		}
	}
	var output strings.Builder
	for child := node.FirstChild; child != nil; child = child.NextSibling {
		output.WriteString(rawText(child))
	}
	return output.String()
}

func nodeAttribute(node *xhtml.Node, name string) string {
	for _, attribute := range node.Attr {
		if strings.EqualFold(attribute.Key, name) {
			return html.UnescapeString(strings.TrimSpace(attribute.Val))
		}
	}
	return ""
}

func wordWrap(value string, width int) string {
	if width < 1 {
		width = 80
	}
	words := strings.Fields(value)
	var output strings.Builder
	length := 0
	for _, word := range words {
		wordLength := len([]rune(word))
		if length > 0 && length+1+wordLength > width {
			output.WriteByte('\n')
			length = 0
		}
		if length > 0 {
			output.WriteByte(' ')
			length++
		}
		output.WriteString(word)
		length += wordLength
	}
	return output.String()
}

func centerText(value string, width int) string {
	length := len([]rune(value))
	if length >= width {
		return value
	}
	return strings.Repeat(" ", (width-length)/2) + value
}

func writeInline(output *strings.Builder, value string) {
	value = strings.Join(strings.Fields(value), " ")
	if value == "" {
		return
	}
	if output.Len() > 0 {
		last := output.String()[output.Len()-1]
		if last != '\n' && last != ' ' {
			output.WriteByte(' ')
		}
	}
	output.WriteString(value)
}

func writeBlock(output *strings.Builder, value string) {
	if output.Len() > 0 && value != "" && output.String()[output.Len()-1] != '\n' && value[0] != '\n' {
		output.WriteByte('\n')
	}
	output.WriteString(value)
}

func normalizeOutput(value string) string {
	lines := strings.Split(value, "\n")
	clean := make([]string, 0, len(lines))
	blank := false
	for _, line := range lines {
		line = strings.TrimRight(line, " \t\r")
		if line == "" {
			if !blank && len(clean) > 0 {
				clean = append(clean, "")
			}
			blank = true
			continue
		}
		clean = append(clean, line)
		blank = false
	}
	return strings.TrimRight(strings.Join(clean, "\n"), "\n") + "\n"
}

func stripTags(value string) string {
	var output strings.Builder
	inside := false
	for _, character := range value {
		switch character {
		case '<':
			inside = true
		case '>':
			inside = false
		default:
			if !inside {
				output.WriteRune(character)
			}
		}
	}
	return html.UnescapeString(output.String())
}
