package server

import (
	"bytes"
	"net/url"
	"strings"

	"github.com/microcosm-cc/bluemonday"
	xhtml "golang.org/x/net/html"
	"golang.org/x/net/html/atom"
)

const maxFooterBodyBytes = 256 * 1024

var footerHTMLPolicy = func() *bluemonday.Policy {
	policy := bluemonday.NewPolicy()
	policy.AllowElements("p", "br", "span", "div", "strong", "b", "em", "i", "u", "s", "small")
	policy.AllowElements("h2", "h3", "h4", "h5", "h6", "ul", "ol", "li", "a", "img")
	policy.AllowAttrs("href", "title", "target", "rel").OnElements("a")
	policy.RequireNoReferrerOnLinks(true)
	policy.AllowAttrs("src", "alt", "title", "width", "height").OnElements("img")
	policy.AllowAttrs("class", "id").Globally()
	policy.AllowURLSchemes("http", "https")
	policy.AllowRelativeURLs(true)
	return policy
}()

func sanitizeFooterHTML(value string) string {
	if strings.TrimSpace(value) == "" {
		return value
	}
	return stripFooterLinks(footerHTMLPolicy.Sanitize(value), "", "")
}

func stripFooterLinks(value, requestHost, overlayAddress string) string {
	if strings.TrimSpace(value) == "" {
		return value
	}
	context := &xhtml.Node{Type: xhtml.ElementNode, Data: "div", DataAtom: atom.Div}
	nodes, err := xhtml.ParseFragment(strings.NewReader(value), context)
	if err != nil {
		return ""
	}
	host := strings.ToLower((&url.URL{Host: requestHost}).Hostname())
	isOverlay := isOverlayHost(host, overlayAddress)
	var clean func(*xhtml.Node) []*xhtml.Node
	clean = func(node *xhtml.Node) []*xhtml.Node {
		if node.Type == xhtml.ElementNode && node.Data == "a" {
			href := ""
			for _, attr := range node.Attr {
				if attr.Key == "href" {
					href = attr.Val
					break
				}
			}
			parsed, parseErr := url.Parse(href)
			blockedContact := parseErr == nil && strings.HasSuffix(strings.TrimRight(parsed.Path, "/"), "/server/contact")
			targetHost := strings.ToLower(parsed.Hostname())
			targetOverlay := isOverlayHost(targetHost, overlayAddress)
			blockedOverlay := parseErr == nil && parsed.IsAbs() && parsed.Hostname() != "" && ((!isOverlay && parsed.Scheme == "http") || (isOverlay && !targetOverlay))
			if blockedContact || blockedOverlay {
				var children []*xhtml.Node
				for child := node.FirstChild; child != nil; child = child.NextSibling {
					children = append(children, clean(child)...)
				}
				return children
			}
		}
		copy := &xhtml.Node{Type: node.Type, DataAtom: node.DataAtom, Data: node.Data, Namespace: node.Namespace, Attr: append([]xhtml.Attribute(nil), node.Attr...)}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			for _, cleaned := range clean(child) {
				copy.AppendChild(cleaned)
			}
		}
		return []*xhtml.Node{copy}
	}
	var output bytes.Buffer
	for _, node := range nodes {
		for _, cleaned := range clean(node) {
			if err := xhtml.Render(&output, cleaned); err != nil {
				return ""
			}
		}
	}
	return output.String()
}
