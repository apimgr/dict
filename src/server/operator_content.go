package server

import (
	"bytes"
	"fmt"
	"html"
	"html/template"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/apimgr/dict/src/common/i18n"
	"github.com/apimgr/dict/src/common/markdown"
	"github.com/microcosm-cc/bluemonday"
	xhtml "golang.org/x/net/html"
	"golang.org/x/net/html/atom"
)

type OperatorContent struct {
	Format         string
	Body           string
	BodyByLanguage map[string]string
}

var operatorRichPolicy = func() *bluemonday.Policy {
	policy := bluemonday.NewPolicy()
	policy.AllowElements("p", "br", "span", "div", "strong", "b", "em", "i", "u", "s", "small", "h2", "h3", "h4", "h5", "h6", "ul", "ol", "li", "a", "img", "table", "thead", "tbody", "tr", "th", "td", "pre", "code", "blockquote", "hr", "dl", "dt", "dd", "sup", "sub")
	policy.AllowAttrs("href", "title", "target", "rel").OnElements("a")
	policy.RequireNoReferrerOnLinks(true)
	policy.AllowAttrs("src", "alt", "title", "width", "height").OnElements("img")
	policy.AllowAttrs("class", "id").Globally()
	policy.AllowURLSchemes("http", "https", "mailto")
	policy.AllowRelativeURLs(true)
	return policy
}()

func resolveOperatorBody(content OperatorContent, language string) string {
	if value, ok := content.BodyByLanguage[language]; ok && strings.TrimSpace(value) != "" {
		return value
	}
	if value, ok := content.BodyByLanguage["default"]; ok && strings.TrimSpace(value) != "" {
		return value
	}
	return content.Body
}

func (s *Server) operatorSource(r *http.Request, name string) (body, format string, ok bool) {
	settings := s.currentPageSettings()
	content, exists := settings.OperatorContent[name]
	if !exists || strings.TrimSpace(content.Body) == "" && len(content.BodyByLanguage) == 0 {
		switch name {
		case "privacy":
			content = OperatorContent{Format: "txt", Body: settings.PrivacyContent}
		case "terms":
			content = OperatorContent{Format: "txt", Body: settings.TermsContent}
		case "footer":
			content = OperatorContent{Format: settings.FooterFormat, Body: settings.FooterContent, BodyByLanguage: settings.FooterContentByLanguage}
		default:
			return "", "", false
		}
	}
	format = strings.ToLower(strings.TrimSpace(content.Format))
	if format == "" {
		format = "md"
		if name == "header" || name == "footer" {
			format = "html"
		}
	}
	if (name == "header" || name == "footer") && format != "html" || format != "md" && format != "html" && format != "txt" {
		log.Printf("WARN: invalid branding.content.%s.format; using built-in content", name)
		return "", "", false
	}
	language := "en"
	if r != nil {
		language = i18n.Resolve(r).Meta.Language
	}
	body = strings.TrimSpace(resolveOperatorBody(content, language))
	if body == "" {
		return "", format, false
	}
	if len(body) > maxFooterBodyBytes {
		log.Printf("WARN: branding.content.%s.body exceeds 256 KiB; using built-in content", name)
		return "", "", false
	}
	return s.substituteOperatorVariables(r, body, format), format, true
}

func (s *Server) operatorHTML(r *http.Request, name string) template.HTML {
	body, format, ok := s.operatorSource(r, name)
	if !ok {
		return ""
	}
	switch format {
	case "md":
		rendered, err := markdown.Render(body)
		if err != nil {
			log.Printf("WARN: branding.content.%s.body could not be rendered; using built-in content", name)
			return ""
		}
		body = rendered
	case "txt":
		paragraphs := strings.Split(body, "\n\n")
		for index := range paragraphs {
			paragraphs[index] = "<p>" + strings.ReplaceAll(html.EscapeString(strings.TrimSpace(paragraphs[index])), "\n", "<br>") + "</p>"
		}
		body = strings.Join(paragraphs, "")
	case "html":
		var err error
		body, err = relevelOperatorHTML(body)
		if err != nil {
			log.Printf("WARN: branding.content.%s.body could not be parsed; using built-in content", name)
			return ""
		}
	}
	if name == "header" || name == "footer" {
		body = sanitizeFooterHTML(body)
	} else {
		body = operatorRichPolicy.Sanitize(body)
	}
	host, overlay := "", ""
	if r != nil {
		host = s.resolveRequestURL(r).fqdn
		overlay = s.overlayAddressForRequest(r)
	}
	return template.HTML(stripFooterLinks(body, host, overlay))
}

func insertOperatorHeader(rendered string, content template.HTML) string {
	if content == "" {
		return rendered
	}
	return strings.Replace(rendered, "</header>", string(content)+"</header>", 1)
}

func relevelOperatorHTML(source string) (string, error) {
	context := &xhtml.Node{Type: xhtml.ElementNode, Data: "div", DataAtom: atom.Div}
	nodes, err := xhtml.ParseFragment(strings.NewReader(source), context)
	if err != nil {
		return "", fmt.Errorf("parse operator HTML fragment: %w", err)
	}
	minimum := 7
	var visit func(*xhtml.Node, func(*xhtml.Node))
	visit = func(node *xhtml.Node, apply func(*xhtml.Node)) {
		if node.Type == xhtml.ElementNode && len(node.Data) == 2 && node.Data[0] == 'h' && node.Data[1] >= '1' && node.Data[1] <= '6' {
			apply(node)
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			visit(child, apply)
		}
	}
	root := &xhtml.Node{Type: xhtml.ElementNode, Data: "div", DataAtom: atom.Div}
	for _, node := range nodes {
		root.AppendChild(node)
	}
	visit(root, func(node *xhtml.Node) {
		level := int(node.Data[1] - '0')
		if level < minimum {
			minimum = level
		}
	})
	previous := 2
	visit(root, func(node *xhtml.Node) {
		level := int(node.Data[1]-'0') - minimum + 3
		if level > previous+1 {
			level = previous + 1
		}
		if level > 6 {
			level = 6
		}
		node.Data = "h" + strconv.Itoa(level)
		node.DataAtom = atom.Lookup([]byte(node.Data))
		previous = level
	})
	var rendered bytes.Buffer
	for node := root.FirstChild; node != nil; node = node.NextSibling {
		if err := xhtml.Render(&rendered, node); err != nil {
			return "", fmt.Errorf("render operator HTML fragment: %w", err)
		}
	}
	return rendered.String(), nil
}

func (s *Server) substituteOperatorVariables(r *http.Request, source, format string) string {
	name := strings.TrimSpace(s.AppName)
	if name == "" {
		name = "dict"
	}
	version := strings.TrimSpace(s.Version)
	if version == "" {
		version = "devel"
	}
	buildDate := "N/A"
	if epoch := parseBuildEpoch(s.BuildEpoch); epoch > 0 {
		language := "en"
		if r != nil {
			language = i18n.Resolve(r).Meta.Language
		}
		buildDate = s.requestDisplayTime(r, time.Unix(epoch, 0).UTC().Format(time.RFC3339), language)
	}
	variables := map[string]string{
		"{current_year}":    strconv.Itoa(time.Now().UTC().Year()),
		"{project_name}":    name,
		"{project_org}":     "apimgr",
		"{project_version}": version,
		"{build_datetime}":  buildDate,
	}
	s.databaseHealthMu.RLock()
	tor, i2p, exposeI2P := s.torHealth, s.i2pHealth, s.i2pExpose
	s.databaseHealthMu.RUnlock()
	variables["{onion_address}"] = ""
	if tor.Enabled && tor.Running {
		variables["{onion_address}"] = tor.Hostname
	}
	variables["{i2p_address}"] = ""
	if i2p.Enabled && i2p.Running && exposeI2P {
		variables["{i2p_address}"] = i2p.Hostname
	}
	for placeholder, value := range variables {
		if format != "txt" {
			value = html.EscapeString(value)
		}
		source = strings.ReplaceAll(source, placeholder, value)
	}
	return source
}

func parseBuildEpoch(value string) int64 {
	epoch, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64)
	if err != nil || epoch < 1 {
		return 0
	}
	return epoch
}
