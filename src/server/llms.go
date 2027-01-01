package server

import (
	"encoding/json"
	"fmt"
	"html"
	"log"
	"net/http"
	"net/mail"
	"net/url"
	"sort"
	"strings"
	"unicode/utf8"
)

type LLMSCustomSection struct {
	Title   string
	Content string
}

type LLMSSettings struct {
	IncludeEndpoints bool
	IncludeSchemas   bool
	CustomSections   []LLMSCustomSection
	SecurityEmail    string
}

func (s *Server) SetLLMSSettings(settings LLMSSettings) {
	settings.CustomSections = append([]LLMSCustomSection(nil), settings.CustomSections...)
	s.llmsMu.Lock()
	s.LLMS = settings
	s.llmsMu.Unlock()
	s.responseCacheGeneration.Add(1)
}

func (s *Server) llmsSettings() LLMSSettings {
	s.llmsMu.RLock()
	defer s.llmsMu.RUnlock()
	settings := s.LLMS
	settings.CustomSections = append([]LLMSCustomSection(nil), settings.CustomSections...)
	return settings
}

func (s *Server) llmsText(w http.ResponseWriter, r *http.Request) {
	settings := s.llmsSettings()
	pages := s.currentPageSettings()
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	baseURL := s.BuildURL(r, "/api/"+apiVersion)
	mcpURL := s.BuildURL(r, "/api/"+apiVersion+"/server/mcp")
	_, _ = fmt.Fprintf(w, "# dict\n> A self-hosted dictionary server and lexical reference service with bundled offline lookups.\n\n")
	_, _ = fmt.Fprintf(w, "## API\nBase URL: %s\nAuthentication: none for REST; MCP requires a Bearer token.\nMCP: %s (Streamable HTTP; Bearer token required)\n", baseURL, mcpURL)
	if settings.IncludeEndpoints {
		_, _ = w.Write([]byte("\n## Endpoints\n"))
		for _, endpoint := range s.llmsEndpoints(settings.IncludeSchemas) {
			_, _ = fmt.Fprintf(w, "- %s %s - %s\n", endpoint.method, s.BuildURL(r, endpoint.path), endpoint.summary)
			if endpoint.schema != "" {
				_, _ = fmt.Fprintf(w, "  Schema: %s\n", endpoint.schema)
			}
		}
	}
	_, _ = w.Write([]byte("\n## Capabilities\n- DICT protocol lookup\n- Bundled offline lexical reference\n- Web search, pagination, sorting, and source provenance\n"))
	contacts := make([]string, 0, 2)
	if email := safeLLMSEmail(pages.ContactEmail); email != "" {
		contacts = append(contacts, "API issues: "+email)
	}
	if email := safeLLMSEmail(settings.SecurityEmail); email != "" {
		contacts = append(contacts, "Security: "+email)
	}
	if len(contacts) > 0 {
		_, _ = w.Write([]byte("\n## Contact\n"))
		for _, contact := range contacts {
			_, _ = fmt.Fprintln(w, contact)
		}
	}
	for _, section := range settings.CustomSections {
		title := strings.TrimSpace(section.Title)
		if utf8.RuneCountInString(title) < 1 || utf8.RuneCountInString(title) > 80 || utf8.RuneCountInString(section.Content) > 4096 {
			log.Printf("WARN: skipping invalid web.llms.custom_sections entry")
			continue
		}
		_, _ = fmt.Fprintf(w, "\n## %s\n%s\n", html.EscapeString(title), safeLLMSMarkdown(section.Content))
	}
}

func safeLLMSEmail(value string) string {
	value = strings.TrimSpace(value)
	address, err := mail.ParseAddress(value)
	if err != nil || address.Address != value || strings.ContainsAny(value, "\r\n") {
		return ""
	}
	return value
}

type llmsEndpoint struct {
	method  string
	path    string
	summary string
	schema  string
}

func (s *Server) llmsEndpoints(includeSchemas bool) []llmsEndpoint {
	registry := s.currentRouteRegistry()
	routes := registry.Routes()
	endpoints := make([]llmsEndpoint, 0, len(routes))
	var paths map[string]interface{}
	if includeSchemas {
		document := s.openapiDocument()
		paths, _ = document["paths"].(map[string]interface{})
	}
	for _, route := range routes {
		if !route.Listed || route.Internal || route.Auth == "operator" || route.Auth == "service" {
			continue
		}
		summary := route.Summary
		if route.Auth == "token" {
			summary += " (Bearer token required)"
		}
		endpoint := llmsEndpoint{method: route.Method, path: route.Path, summary: summary}
		if includeSchemas {
			if pathItem, ok := paths[route.Path].(map[string]interface{}); ok {
				if operation, ok := pathItem[strings.ToLower(route.Method)].(map[string]interface{}); ok {
					shape := map[string]any{}
					for _, field := range []string{"parameters", "requestBody", "responses"} {
						if value, exists := operation[field]; exists {
							shape[field] = value
						}
					}
					if encoded, err := json.Marshal(shape); err == nil {
						endpoint.schema = string(encoded)
					}
				}
			}
		}
		endpoints = append(endpoints, endpoint)
	}
	endpoints = append(endpoints, llmsEndpoint{method: http.MethodGet, path: "/server/healthz", summary: "Health check"})
	sort.Slice(endpoints, func(i, j int) bool {
		if endpoints[i].path != endpoints[j].path {
			return endpoints[i].path < endpoints[j].path
		}
		return endpoints[i].method < endpoints[j].method
	})
	return endpoints
}

func safeLLMSMarkdown(content string) string {
	var output strings.Builder
	position := 0
	for position < len(content) {
		linkEnd := strings.Index(content[position:], "](")
		if linkEnd < 0 {
			output.WriteString(html.EscapeString(content[position:]))
			break
		}
		linkEnd += position
		labelStart := strings.LastIndex(content[position:linkEnd], "[")
		if labelStart < 0 {
			output.WriteString(html.EscapeString(content[position : linkEnd+2]))
			position = linkEnd + 2
			continue
		}
		labelStart += position
		depth := 1
		urlStart := linkEnd + 2
		urlEnd := urlStart
		for urlEnd < len(content) && content[urlEnd] != '\n' {
			switch content[urlEnd] {
			case '(':
				depth++
			case ')':
				depth--
				if depth == 0 {
					goto foundLinkEnd
				}
			}
			urlEnd++
		}
		output.WriteString(html.EscapeString(content[position:]))
		break

	foundLinkEnd:
		output.WriteString(html.EscapeString(content[position:labelStart]))
		label := content[labelStart+1 : linkEnd]
		target := strings.TrimSpace(content[urlStart:urlEnd])
		if safeLLMSLinkTarget(target) {
			fmt.Fprintf(&output, "[%s](%s)", html.EscapeString(label), html.EscapeString(target))
		} else {
			output.WriteString(html.EscapeString(label))
		}
		position = urlEnd + 1
	}
	return output.String()
}

func safeLLMSLinkTarget(target string) bool {
	if strings.ContainsAny(target, "\r\n\t ") || strings.HasPrefix(target, "//") {
		return false
	}
	parsed, err := url.Parse(target)
	if err != nil || parsed.Host != "" && parsed.Scheme == "" || parsed.IsAbs() && parsed.Scheme != "https" {
		return false
	}
	return true
}
