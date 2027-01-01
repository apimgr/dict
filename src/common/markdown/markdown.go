package markdown

import (
	"bytes"
	"fmt"
	"net/url"

	"github.com/microcosm-cc/bluemonday"
	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/ast"
	"github.com/yuin/goldmark/extension"
	rendererhtml "github.com/yuin/goldmark/renderer/html"
	"github.com/yuin/goldmark/text"
)

var renderer = goldmark.New(
	goldmark.WithExtensions(extension.GFM),
	goldmark.WithRendererOptions(rendererhtml.WithUnsafe()),
)

var policy = func() *bluemonday.Policy {
	allowed := bluemonday.NewPolicy()
	allowed.AllowElements(
		"p", "br", "hr", "h2", "h3", "h4", "h5", "h6", "ul", "ol", "li",
		"a", "strong", "em", "del", "blockquote", "pre", "code", "table",
		"thead", "tbody", "tr", "th", "td", "dl", "dt", "dd", "sup", "sub",
	)
	allowed.AllowAttrs("href", "title", "rel").OnElements("a")
	allowed.AllowAttrs("class").OnElements("code")
	allowed.AllowURLSchemes("http", "https", "mailto")
	return allowed
}()

// Render converts CommonMark to sanitized HTML and levels headings from h3.
func Render(source string) (string, error) {
	document := renderer.Parser().Parse(text.NewReader([]byte(source)))
	minimum := 7
	if err := ast.Walk(document, func(node ast.Node, entering bool) (ast.WalkStatus, error) {
		if entering {
			if heading, ok := node.(*ast.Heading); ok && heading.Level < minimum {
				minimum = heading.Level
			}
			if link, ok := node.(*ast.Link); ok && isExternalURL(link.Destination) {
				link.SetAttributeString("rel", []byte("noopener noreferrer nofollow ugc"))
			}
			if link, ok := node.(*ast.AutoLink); ok && isExternalURL(link.URL([]byte(source))) {
				link.SetAttributeString("rel", []byte("noopener noreferrer nofollow ugc"))
			}
		}
		return ast.WalkContinue, nil
	}); err != nil {
		return "", fmt.Errorf("inspect Markdown headings: %w", err)
	}
	if minimum <= 6 {
		previous := 2
		if err := ast.Walk(document, func(node ast.Node, entering bool) (ast.WalkStatus, error) {
			if entering {
				if heading, ok := node.(*ast.Heading); ok {
					level := heading.Level - minimum + 3
					if level > previous+1 {
						level = previous + 1
					}
					if level > 6 {
						level = 6
					}
					heading.Level = level
					previous = level
				}
			}
			return ast.WalkContinue, nil
		}); err != nil {
			return "", fmt.Errorf("level Markdown headings: %w", err)
		}
	}
	var rendered bytes.Buffer
	if err := renderer.Renderer().Render(&rendered, []byte(source), document); err != nil {
		return "", fmt.Errorf("render Markdown: %w", err)
	}
	return policy.Sanitize(rendered.String()), nil
}

func isExternalURL(destination []byte) bool {
	parsed, err := url.Parse(string(destination))
	return err == nil && (parsed.Scheme == "http" || parsed.Scheme == "https") && parsed.Host != ""
}
