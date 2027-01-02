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
	Page       string              `json:"page"`
	Title      string              `json:"title"`
	Sections   []pageSection       `json:"sections"`
	Sources    []pageSource        `json:"sources"`
	Markdown   string              `json:"markdown,omitempty"`
	HTML       string              `json:"html,omitempty"`
	Text       string              `json:"text,omitempty"`
	Extension  string              `json:"extension"`
	Summary    *privacySummary     `json:"summary,omitempty"`
	Cookies    *privacyCookies     `json:"cookies,omitempty"`
	Data       *privacyData        `json:"data,omitempty"`
	Tracking   *privacyTracking    `json:"tracking,omitempty"`
	Retention  *privacyRetention   `json:"retention,omitempty"`
	ThirdParty *privacyThirdParty  `json:"third_party,omitempty"`
	CCPA       *privacyCCPA        `json:"ccpa,omitempty"`
	Content    *privacyPageContent `json:"content,omitempty"`
}

type privacySummary struct {
	DataStoredOnServer bool `json:"data_stored_on_server"`
	DataSold           bool `json:"data_sold"`
	UserControl        bool `json:"user_control"`
}

type privacyCookieCategory struct {
	Enabled     bool   `json:"enabled"`
	Description string `json:"description"`
}

type privacyCookies struct {
	Essential   privacyCookieCategory `json:"essential"`
	Preferences privacyCookieCategory `json:"preferences"`
	Analytics   privacyCookieCategory `json:"analytics"`
}

type privacyData struct {
	Sold           bool             `json:"sold"`
	StoredOnServer bool             `json:"stored_on_server"`
	Sharing        []PrivacySharing `json:"sharing"`
}

type privacyTracking struct {
	Enabled  bool   `json:"enabled"`
	Type     string `json:"type"`
	TypeName string `json:"type_name"`
}

type privacyRetention struct {
	Period            string `json:"period"`
	ExportAvailable   bool   `json:"export_available"`
	DeletionAvailable bool   `json:"deletion_available"`
}

type privacyThirdParty struct {
	Services []PrivacyThirdPartyService `json:"services"`
}

type privacyCCPA struct {
	Applicable   bool   `json:"applicable"`
	OptOutURL    string `json:"opt_out_url"`
	UserOptedOut bool   `json:"user_opted_out"`
}

type privacyPageContent struct {
	ConsentMessage string `json:"consent_message"`
	DataUsage      string `json:"data_usage"`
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
		section.HTML = ""
		if section.Title == "" && len(section.Paragraphs) == 0 && len(section.Items) == 0 && len(section.Examples) == 0 && len(section.Links) == 0 {
			continue
		}
		result = append(result, section)
	}
	return result
}

func privacyCookieItems(settings PageSettings, messages map[string]string, analyticsDescription string) []string {
	items := []string{messages["privacy.cookies.essential"] + ": " + messages["privacy.cookies.essential_description"]}
	if settings.PreferencesCookiesEnabled {
		items = append(items, messages["privacy.cookies.preferences"]+": "+messages["privacy.cookies.preferences_description"])
	}
	if settings.AnalyticsCookiesEnabled {
		items = append(items, messages["privacy.cookies.analytics"]+": "+analyticsDescription)
	}
	return items
}

func privacyStorageMessage(stored bool, messages map[string]string) string {
	if stored {
		return messages["privacy.storage.stored"]
	}
	return messages["privacy.storage.not_stored"]
}

func privacyAnalyticsData(sharing []PrivacySharing, messages map[string]string) string {
	for _, entry := range sharing {
		if strings.EqualFold(strings.TrimSpace(entry.Condition), "analytics") && strings.TrimSpace(entry.Data) != "" {
			return entry.Data
		}
	}
	return messages["privacy.third_party.analytics_data"]
}

func privacySharingItems(sharing []PrivacySharing) []string {
	items := make([]string, 0, len(sharing))
	for _, entry := range sharing {
		if entry.Condition == "" && entry.When == "" && entry.Data == "" {
			continue
		}
		item := entry.Condition
		if entry.When != "" {
			if item != "" {
				item += ": "
			}
			item += entry.When
		}
		if entry.Data != "" {
			if item != "" {
				item += " — "
			}
			item += entry.Data
		}
		items = append(items, item)
	}
	return items
}

func privacyContactLink(settings PageSettings, messages map[string]string, lang string) pageLink {
	if email := strings.TrimSpace(settings.ContactDPOEmail); email != "" {
		label := email
		if name := strings.TrimSpace(settings.ContactDPOName); name != "" {
			label = name + " (" + email + ")"
		}
		return pageLink{Label: label, URL: (&url.URL{Scheme: "mailto", Opaque: email}).String()}
	}
	return pageLink{Label: messages["privacy.contact_policy"], URL: "/server/security?lang=" + url.QueryEscape(lang)}
}

func privacyThirdPartySection(services []PrivacyThirdPartyService, messages map[string]string) pageSection {
	section := pageSection{Title: messages["privacy.third_party.title"]}
	if len(services) == 0 {
		section.Paragraphs = []string{messages["privacy.third_party.none"]}
		return section
	}
	for _, service := range services {
		item := service.Name + " — " + service.Purpose + " — " + service.DataSent
		if safePrivacyPolicyURL(service.PolicyURL) {
			item += " — " + messages["privacy.third_party.policy"] + ": " + service.PolicyURL
		}
		section.Items = append(section.Items, item)
	}
	var body strings.Builder
	body.WriteString(`<div class="table-wrapper" tabindex="0"><table class="data-table"><thead><tr><th scope="col">`)
	body.WriteString(template.HTMLEscapeString(messages["privacy.third_party.service"]))
	body.WriteString(`</th><th scope="col">`)
	body.WriteString(template.HTMLEscapeString(messages["privacy.third_party.purpose"]))
	body.WriteString(`</th><th scope="col">`)
	body.WriteString(template.HTMLEscapeString(messages["privacy.third_party.data_sent"]))
	body.WriteString(`</th><th scope="col">`)
	body.WriteString(template.HTMLEscapeString(messages["privacy.third_party.policy"]))
	body.WriteString(`</th></tr></thead><tbody>`)
	for _, service := range services {
		body.WriteString(`<tr><th scope="row">`)
		body.WriteString(template.HTMLEscapeString(service.Name))
		body.WriteString(`</th><td>`)
		body.WriteString(template.HTMLEscapeString(service.Purpose))
		body.WriteString(`</td><td>`)
		body.WriteString(template.HTMLEscapeString(service.DataSent))
		body.WriteString(`</td><td>`)
		if safePrivacyPolicyURL(service.PolicyURL) {
			body.WriteString(`<a href="`)
			body.WriteString(template.HTMLEscapeString(service.PolicyURL))
			body.WriteString(`" rel="noopener noreferrer" target="_blank">`)
			body.WriteString(template.HTMLEscapeString(messages["privacy.third_party.view_policy"]))
			body.WriteString(`</a>`)
		}
		body.WriteString(`</td></tr>`)
	}
	body.WriteString(`</tbody></table></div>`)
	section.HTML = template.HTML(body.String())
	return section
}

func safePrivacyPolicyURL(raw string) bool {
	parsed, err := url.Parse(raw)
	return err == nil && parsed.Scheme == "https" && parsed.Host != "" && parsed.User == nil && !strings.ContainsAny(raw, "\r\n\x00")
}

func trackingProviderName(provider string) string {
	switch provider {
	case "google":
		return "Google Analytics"
	case "matomo":
		return "Matomo"
	case "piwik":
		return "Piwik"
	case "owa":
		return "Open Web Analytics"
	case "fathom":
		return "Fathom Analytics"
	case "plausible":
		return "Plausible Analytics"
	case "umami":
		return "Umami"
	case "cloudflare":
		return "Cloudflare Web Analytics"
	case "simple":
		return "Simple analytics"
	default:
		return provider
	}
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
		tracking := s.currentTracker()
		_, trackingEnabled := trackerFor(tracking)
		analyticsDescription := m["privacy.cookies.analytics_description"]
		if settings.DataSold {
			analyticsDescription = strings.TrimSpace(analyticsDescription + " " + m["privacy.cookies.analytics_suffix_sold"])
		} else {
			analyticsDescription = strings.TrimSpace(analyticsDescription + " " + m["privacy.cookies.analytics_suffix_not_sold"])
		}
		if !trackingEnabled {
			analyticsDescription = m["privacy.cookies.analytics_disabled"]
		}
		trackingType := strings.ToLower(strings.TrimSpace(tracking.Type))
		trackingName := trackingProviderName(trackingType)
		services := append([]PrivacyThirdPartyService(nil), settings.ThirdParty...)
		for index := range services {
			if !safePrivacyPolicyURL(services[index].PolicyURL) {
				services[index].PolicyURL = ""
			}
		}
		if trackingEnabled && trackingType != "simple" {
			services = append(services, PrivacyThirdPartyService{
				Name: trackingName, Purpose: m["privacy.third_party.analytics_purpose"],
				DataSent: privacyAnalyticsData(settings.Sharing, m),
			})
		}
		consentMessage := localizedConsentText(settings.ConsentMessage, "privacy.consent.message", m)
		if settings.DataSold {
			consentMessage = localizedConsentText(settings.ConsentMessageIfSold, "privacy.consent.message_sold", m)
		}
		dataUsage := m["privacy.data_usage"]
		if settings.DataSold {
			dataUsage = m["privacy.data_usage_if_sold"]
		}
		page.Title = m["privacy.title"]
		page.Summary = &privacySummary{DataStoredOnServer: settings.StoredOnServer, DataSold: settings.DataSold, UserControl: true}
		page.Cookies = &privacyCookies{
			Essential:   privacyCookieCategory{Enabled: true, Description: m["privacy.cookies.essential_description"]},
			Preferences: privacyCookieCategory{Enabled: settings.PreferencesCookiesEnabled, Description: m["privacy.cookies.preferences_description"]},
			Analytics:   privacyCookieCategory{Enabled: settings.AnalyticsCookiesEnabled && trackingEnabled, Description: analyticsDescription},
		}
		page.Data = &privacyData{Sold: settings.DataSold, StoredOnServer: settings.StoredOnServer, Sharing: append([]PrivacySharing(nil), settings.Sharing...)}
		page.Tracking = &privacyTracking{Enabled: trackingEnabled, Type: trackingType, TypeName: trackingName}
		page.Retention = &privacyRetention{Period: retention, ExportAvailable: true, DeletionAvailable: true}
		page.ThirdParty = &privacyThirdParty{Services: services}
		page.CCPA = &privacyCCPA{Applicable: settings.DataSold, OptOutURL: "/server/privacy#ccpa-opt-out", UserOptedOut: cookieCCPAOptOut(r)}
		page.Content = &privacyPageContent{ConsentMessage: consentMessage, DataUsage: dataUsage}
		stored := m["privacy.stored_no"]
		if settings.StoredOnServer {
			stored = m["privacy.stored_yes"]
		}
		sold := m["privacy.sold_no"]
		if settings.DataSold {
			sold = m["privacy.sold_yes"]
		}
		page.Sections = append(page.Sections,
			pageSection{Title: m["privacy.summary.title"], Paragraphs: []string{stored, sold, m["privacy.summary.control"]}},
			pageSection{Title: m["privacy.cookie_policy_title"], Paragraphs: []string{m["privacy.cookies.essential_description"]}, Items: privacyCookieItems(settings, m, analyticsDescription)},
			pageSection{Title: m["privacy.data_collection_title"], Paragraphs: []string{m["privacy.processing"], m["privacy.logs"]}},
			pageSection{Title: m["privacy.data_usage_title"], Paragraphs: []string{dataUsage}},
			pageSection{Title: m["privacy.data_security_title"], Paragraphs: []string{m["privacy.data_security"]}},
			pageSection{Title: m["privacy.storage_title"], Paragraphs: []string{privacyStorageMessage(settings.StoredOnServer, m)}, Items: privacySharingItems(settings.Sharing)},
			pageSection{Title: m["privacy.retention_title"], Paragraphs: []string{retention}},
			privacyThirdPartySection(services, m),
			pageSection{Title: m["privacy.rights_title"], Paragraphs: []string{m["privacy.rights"]}, Links: []pageLink{privacyContactLink(settings, m, lang)}},
		)
		if !settings.DataSold {
			page.Sections = append(page.Sections, pageSection{Title: m["privacy.ccpa.section_title"], Paragraphs: []string{m["privacy.ccpa.no_sale"]}})
		} else {
			page.Sections = append(page.Sections, pageSection{Title: m["privacy.ccpa.section_title"], Paragraphs: []string{m["privacy.ccpa.description"]}, Links: []pageLink{link("privacy.ccpa.save", "/server/privacy#ccpa-opt-out")}})
		}
		page.Sections = append(page.Sections, pageSection{Title: m["consent.manage"], Paragraphs: []string{m["consent.categories"]}, Links: []pageLink{link("consent.manage", "/server/privacy#cookie-preferences")}})
		page.Extension = string(s.operatorHTML(r, "privacy"))
		if page.Extension != "" {
			page.Sections = append(page.Sections, pageSection{HTML: template.HTML(`<section class="section-card stack">` + page.Extension + `</section>`)})
		}
		page.Sections = append(page.Sections, pageSection{Title: m["privacy.contact_title"], Paragraphs: []string{m["privacy.contact"]}, Links: []pageLink{privacyContactLink(settings, m, lang)}})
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
	for _, section := range apiPageSections(page.Sections) {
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
	result := map[string]any{"page": page.Page, "title": page.Title, "sections": sections, "sources": sources, "markdown": markdown, "html": htmlContent, "text": textContent, "extension": page.Extension}
	if page.Summary != nil {
		result["summary"] = page.Summary
		result["cookies"] = page.Cookies
		result["data"] = page.Data
		result["tracking"] = page.Tracking
		result["retention"] = page.Retention
		result["third_party"] = page.ThirdParty
		result["ccpa"] = page.CCPA
		result["content"] = page.Content
	}
	return result
}
