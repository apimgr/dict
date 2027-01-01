package server

import (
	"html/template"
	"log"
	"net/http"
	"net/url"
	"strings"

	"github.com/apimgr/dict/src/common/i18n"
	"github.com/graphql-go/graphql"
)

type pageContent struct {
	Page      string        `json:"page"`
	Title     string        `json:"title"`
	Sections  []pageSection `json:"sections"`
	Sources   []pageSource  `json:"sources"`
	Markdown  string        `json:"markdown,omitempty"`
	HTML      string        `json:"html,omitempty"`
	Text      string        `json:"text,omitempty"`
	Extension string        `json:"extension"`
}

type pageSection struct {
	Title      string        `json:"title,omitempty"`
	HTML       template.HTML `json:"-"`
	Paragraphs []string      `json:"paragraphs"`
	Items      []string      `json:"items"`
	Examples   []pageExample `json:"examples"`
	Links      []pageLink    `json:"links"`
}

type pageExample struct {
	Request     string `json:"request"`
	Description string `json:"description,omitempty"`
}

type pageLink struct {
	Label string `json:"label"`
	URL   string `json:"url"`
}

type pageSource struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Languages   string `json:"languages"`
	License     string `json:"license"`
	URL         string `json:"url"`
}

type pageContentRequest struct {
	Lang string `json:"lang,omitempty"`
}

type pageContentResponse struct {
	OK   bool        `json:"ok"`
	Data pageContent `json:"data"`
}

type dictionarySourceResponse struct {
	OK   bool               `json:"ok"`
	Data dictionaryResponse `json:"data"`
}

type dictionarySourceRequest struct {
	Source string `json:"source"`
}

type mcpHelpAuthResponse struct {
	Scheme string `json:"scheme"`
}

type mcpHelpToolResponse struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

type mcpHelpDataResponse struct {
	Enabled bool                  `json:"enabled"`
	URL     string                `json:"url"`
	Aliases []string              `json:"aliases"`
	Auth    mcpHelpAuthResponse   `json:"auth"`
	Tools   []mcpHelpToolResponse `json:"tools"`
	Project string                `json:"project"`
}

type mcpHelpResponse struct {
	OK   bool                `json:"ok"`
	Data mcpHelpDataResponse `json:"data"`
}

func (s *Server) apiPage(name string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if name == "contact" || s.currentPageSettings().SEOForceNoIndex {
			w.Header().Set("X-Robots-Tag", "noindex, nofollow")
		}
		if name == "contact" && s.currentPageSettings().ContactDisabled {
			apiError(w, r, http.StatusNotFound, "error.unknown_page")
			return
		}
		page, ok := s.publicPage(r, name)
		if !ok {
			apiError(w, r, http.StatusNotFound, "error.unknown_page")
			return
		}
		page.Sections = apiPageSections(page.Sections)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": page})
	}
}

func (s *Server) apiDictionarySource(w http.ResponseWriter, r *http.Request) {
	source, ok := s.Catalog.Source(r.URL.Query().Get("source"))
	if !ok {
		apiError(w, r, http.StatusNotFound, "error.unknown_database")
		return
	}
	writeJSON(w, http.StatusOK, dictionarySourceResponse{OK: true, Data: publicDictionary(source)})
}

func apiPageSections(sections []pageSection) []pageSection {
	result := make([]pageSection, 0, len(sections))
	for _, section := range sections {
		if section.HTML == "" {
			result = append(result, section)
		}
	}
	return result
}

func (s *Server) mcpHelpData(r *http.Request) map[string]any {
	tools := make([]map[string]string, 0)
	projectLines := make([]string, 0)
	for _, tool := range s.mcpToolDefinitions() {
		tools = append(tools, map[string]string{"name": tool.Name, "description": tool.Description})
		projectLines = append(projectLines, "- `"+tool.Name+"` — "+tool.Description)
	}
	project := strings.Join(projectLines, "\n")
	messages := i18n.Resolve(r).Messages
	for index := range tools {
		key := "swagger.operation." + tools[index]["name"] + ".summary"
		if localized := strings.TrimSpace(messages[key]); localized != "" {
			tools[index]["description"] = localized
		}
	}
	if configured := strings.TrimSpace(s.currentPageSettings().MCPHelpContent); configured != "" {
		project = configured
	} else if project == "" {
		project = messages["help.mcp_no_guidance"]
	} else {
		project += "\n\n" + messages["help.mcp_no_additional_guidance"]
	}
	endpoint := s.resolvedMCPHelpURL(r)
	aliases := []string{s.BuildURL(r, "/api/mcp"), s.BuildURL(r, "/mcp")}
	return map[string]any{"enabled": true, "url": endpoint, "aliases": aliases, "auth": map[string]string{"scheme": "Bearer"}, "tools": tools, "project": project}
}

func (s *Server) apiMCPHelp(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": s.mcpHelpData(r)})
}

func (s *Server) resolveMCPHelp(p graphql.ResolveParams) (interface{}, error) {
	request, ok := p.Context.Value(graphRequestKey{}).(*http.Request)
	if !ok {
		return nil, graphExecutionError{code: "SERVER_ERROR", status: http.StatusInternalServerError, message: "request context unavailable"}
	}
	return s.mcpHelpData(request), nil
}

func (s *Server) publicPage(r *http.Request, name string) (pageContent, bool) {
	locale := i18n.Resolve(r)
	m := locale.Messages
	lang := locale.Meta.Language
	page := pageContent{Page: name, Sections: []pageSection{}, Sources: []pageSource{}}
	link := func(key, path string) pageLink {
		return pageLink{Label: m[key], URL: path + "?lang=" + url.QueryEscape(lang)}
	}
	switch name {
	case "about":
		page.Title = m["about.title"]
		page.Sections = append(page.Sections,
			pageSection{Paragraphs: []string{m["home.tagline"], m["about.description"]}},
			pageSection{Title: m["about.features"], Items: []string{m["about.feature.dict"], m["about.feature.web"], m["about.feature.sources"], m["about.feature.offline"]}},
			pageSection{Title: m["about.original.title"], Items: []string{m["about.original.assets"]}},
			pageSection{Title: m["about.geoip.title"], Links: []pageLink{{Label: "IP Geolocation by DB-IP", URL: "https://db-ip.com/"}}},
			pageSection{Links: []pageLink{link("nav.help", "/server/help"), link("help.openapi", "/server/docs/swagger")}},
			pageSection{Title: m["footer.attributions"]},
		)
		for _, source := range s.Catalog.Sources() {
			page.Sources = append(page.Sources, pageSource{Name: source.Name, Description: source.Description, Languages: strings.Join(source.Languages, ", "), License: source.License, URL: "/dictionaries/" + url.PathEscape(source.Name) + "/source?lang=" + url.QueryEscape(lang)})
		}
	case "help":
		page.Title = m["help.title"]
		apiBase := "/api/" + apiVersion
		page.Sections = append(page.Sections,
			pageSection{Paragraphs: []string{m["help.intro"]}},
			pageSection{Title: m["help.api"], Examples: []pageExample{{Request: "GET " + apiBase + "/dictionaries?language=en", Description: m["help.dictionaries"]}, {Request: "GET " + apiBase + "/definitions?term=hello", Description: m["help.definitions"]}, {Request: "GET " + apiBase + "/matches?term=hello&strategy=prefix", Description: m["help.matches"]}, {Request: "GET " + apiBase + "/entries?database=eng-fra&headword=hello", Description: m["help.entries"]}}, Links: []pageLink{link("help.openapi", "/server/docs/swagger"), link("help.graphql", "/server/docs/graphql")}},
			pageSection{Title: m["help.dict_title"], Examples: []pageExample{{Request: "SHOW DB"}, {Request: "DEFINE ! \"hello\""}, {Request: "QUIT"}}, Paragraphs: []string{m["help.readonly"]}},
			pageSection{Title: m["help.more"], Links: []pageLink{link("help.mcp_integration", "/server/help/mcp")}},
			pageSection{Title: m["help.faq"], Items: []string{m["help.faq.offline_question"] + " — " + m["help.faq.offline_answer"], m["help.faq.readonly_question"] + " — " + m["help.faq.readonly_answer"]}},
		)
	case "privacy":
		settings := s.currentPageSettings()
		retention := settings.Retention
		if retention == "" {
			retention = m["privacy.retention"]
		}
		stored, sold := m["privacy.stored_no"], m["privacy.sold_no"]
		if settings.StoredOnServer {
			stored = m["privacy.stored_yes"]
		}
		if settings.DataSold {
			sold = m["privacy.sold_yes"]
		}
		cookieCategories := []string{m["privacy.cookies.essential"]}
		if settings.PreferencesCookiesEnabled {
			cookieCategories = append(cookieCategories, m["privacy.cookies.preferences"])
		}
		if settings.AnalyticsCookiesEnabled {
			analytics := m["privacy.cookies.analytics"]
			suffix := m["privacy.cookies.analytics_suffix_not_sold"]
			if settings.DataSold {
				suffix = m["privacy.cookies.analytics_suffix_sold"]
			}
			cookieCategories = append(cookieCategories, strings.TrimSpace(analytics+" "+suffix))
		}
		page.Title = m["privacy.title"]
		page.Sections = append(page.Sections,
			pageSection{Title: m["privacy.processing_title"], Paragraphs: []string{m["privacy.processing"], m["privacy.logs"], stored}},
			pageSection{Title: m["privacy.cookies_title"], Paragraphs: []string{m["privacy.cookies"]}, Items: cookieCategories},
			pageSection{Title: m["privacy.sharing_title"], Paragraphs: []string{m["privacy.sharing"], sold}, Items: append(append([]string{}, settings.Sharing...), settings.ThirdParty...)},
			pageSection{Title: m["privacy.retention_title"], Paragraphs: []string{retention}},
		)
		page.Extension = string(s.operatorHTML(r, "privacy"))
		if page.Extension != "" {
			page.Sections = append(page.Sections, pageSection{HTML: template.HTML(`<section class="section-card stack">` + page.Extension + `</section>`)})
		}
	case "terms":
		page.Title = m["terms.title"]
		if body, format, ok := s.operatorSource(r, "terms"); ok {
			setPageOperatorSource(&page, body, format)
			page.Sections = append(page.Sections, pageSection{HTML: s.operatorHTML(r, "terms")})
		} else {
			appName := strings.TrimSpace(s.AppName)
			if appName == "" {
				appName = "dict"
			}
			acceptance := strings.ReplaceAll(m["terms.acceptance"], "{app_name}", appName)
			page.Sections = append(page.Sections,
				pageSection{Title: m["terms.acceptance_title"], Paragraphs: []string{acceptance}},
				pageSection{Title: m["terms.acceptable_use_title"], Paragraphs: []string{m["terms.acceptable_use"]}},
				pageSection{Title: m["terms.liability_title"], Paragraphs: []string{m["terms.liability"]}},
				pageSection{Title: m["terms.changes_title"], Paragraphs: []string{m["terms.changes"]}},
				pageSection{Title: m["terms.governing_law_title"], Paragraphs: []string{m["terms.governing_law"]}},
			)
		}
	case "contact":
		settings := s.currentPageSettings()
		page.Title = m["contact.title"]
		paragraphs := []string{m["contact.intro"]}
		if settings.ContactName != "" {
			paragraphs = append(paragraphs, settings.ContactName)
		}
		links := []pageLink{link("nav.help", "/server/help")}
		if settings.ContactEmail != "" {
			links = append(links, pageLink{Label: settings.ContactEmail, URL: "mailto:" + settings.ContactEmail})
		} else {
			paragraphs = append(paragraphs, m["contact.unconfigured"])
		}
		page.Sections = append(page.Sections, pageSection{Paragraphs: paragraphs, Links: links})
	default:
		return pageContent{}, false
	}
	if name == "about" {
		if body, format, ok := s.operatorSource(r, "about"); ok {
			setPageOperatorSource(&page, body, format)
			page.Sections = append(page.Sections, pageSection{HTML: s.operatorHTML(r, "about")})
		}
	}
	if name == "help" {
		body := s.currentPageSettings().HelpContent
		if strings.TrimSpace(body) != "" {
			rendered, err := renderMCPMarkdown(body)
			if err != nil {
				log.Printf("WARN: page.help.content could not be rendered; using built-in content")
			} else {
				setPageOperatorSource(&page, body, "md")
				page.Sections = append(page.Sections, pageSection{HTML: template.HTML(`<section class="section-card stack">` + string(rendered) + `</section>`)})
			}
		}
	}
	for i := range page.Sections {
		section := &page.Sections[i]
		if section.Paragraphs == nil {
			section.Paragraphs = []string{}
		}
		if section.Items == nil {
			section.Items = []string{}
		}
		if section.Examples == nil {
			section.Examples = []pageExample{}
		}
		if section.Links == nil {
			section.Links = []pageLink{}
		}
	}
	return page, true
}

func setPageOperatorSource(page *pageContent, body, format string) {
	switch format {
	case "md":
		page.Markdown = body
	case "html":
		page.HTML = body
	case "txt":
		page.Text = body
	}
}

func (s *Server) resolvePublicPage(name string) graphql.FieldResolveFn {
	return func(p graphql.ResolveParams) (interface{}, error) {
		request, ok := p.Context.Value(graphRequestKey{}).(*http.Request)
		if !ok {
			return nil, graphExecutionError{code: "SERVER_ERROR", status: http.StatusInternalServerError, message: "request context unavailable"}
		}
		request = requestWithGraphLanguage(request, argString(p, "lang"))
		page, ok := s.publicPage(request, name)
		if !ok {
			return nil, graphExecutionError{code: "NOT_FOUND", status: http.StatusNotFound, message: i18n.Resolve(request).Messages["error.unknown_page"]}
		}
		return publicPageGraphData(page), nil
	}
}

func publicPageGraphData(page pageContent) map[string]any {
	sections := make([]map[string]any, 0, len(page.Sections))
	for _, section := range page.Sections {
		if section.HTML != "" {
			continue
		}
		examples := make([]map[string]any, 0, len(section.Examples))
		for _, example := range section.Examples {
			examples = append(examples, map[string]any{"request": example.Request, "description": example.Description})
		}
		links := make([]map[string]any, 0, len(section.Links))
		for _, link := range section.Links {
			links = append(links, map[string]any{"label": link.Label, "url": link.URL})
		}
		sections = append(sections, map[string]any{"title": section.Title, "paragraphs": section.Paragraphs, "items": section.Items, "examples": examples, "links": links})
	}
	sources := make([]map[string]any, 0, len(page.Sources))
	for _, source := range page.Sources {
		sources = append(sources, map[string]any{"name": source.Name, "description": source.Description, "languages": source.Languages, "license": source.License, "url": source.URL})
	}
	var markdown, htmlContent, textContent any
	if page.Markdown != "" {
		markdown = page.Markdown
	}
	if page.HTML != "" {
		htmlContent = page.HTML
	}
	if page.Text != "" {
		textContent = page.Text
	}
	return map[string]any{"page": page.Page, "title": page.Title, "sections": sections, "sources": sources, "markdown": markdown, "html": htmlContent, "text": textContent, "extension": page.Extension}
}
