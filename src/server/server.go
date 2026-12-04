// Package server serves the read-only web interface and JSON API.
package server

import (
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"strings"
	"sync"

	"github.com/apimgr/dict/src/common/i18n"
	"github.com/apimgr/dict/src/dictd"
	"github.com/apimgr/dict/src/dictionary"
	"github.com/go-chi/chi/v5"
	"github.com/graphql-go/graphql"
)

const apiVersion = "v1"

// Server exposes the same catalog through HTML, JSON, and source archive routes.
type Server struct {
	Catalog    *dictionary.Catalog
	DICT       dictd.Catalog
	Language   string
	Pages      PageSettings
	schemaOnce sync.Once
	schema     graphql.Schema
	schemaErr  error
	languageMu sync.RWMutex
	language   string
	pagesMu    sync.RWMutex
}

// PageSettings contains operator-provided legal and public contact text.
type PageSettings struct {
	PrivacyContent string
	TermsContent   string
	ContactName    string
	ContactEmail   string
	DataSold       bool
	StoredOnServer bool
	Retention      string
	Sharing        []string
	Cookies        []string
	ThirdParty     []string
}

type pageData struct {
	Page            string
	Title           string
	Lang            string
	Dir             string
	T               map[string]string
	Term            string
	Database        string
	Strategy        string
	LanguageFilter  string
	ContentFilter   string
	LanguageOptions []languageOption
	Dictionaries    []dictionary.Source
	Entries         []lookupEntry
	Source          dictionary.Source
	Pages           PageSettings
	Error           string
}

type languageOption struct {
	Code       string
	NativeName string
	URL        string
}

type lookupEntry struct {
	Database    string `json:"database"`
	Word        string `json:"headword"`
	Text        string `json:"text"`
	Source      string `json:"source"`
	License     string `json:"license"`
	Attribution string `json:"attribution"`
}

var pageTemplate = template.Must(template.New("page").Funcs(template.FuncMap{"join": strings.Join, "urlquery": url.QueryEscape, "count": func(pattern string, n int) string { return fmt.Sprintf(pattern, n) }}).Parse(`<!doctype html>
<html lang="{{.Lang}}" dir="{{.Dir}}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>{{index .T .Title}} · dict</title><link rel="stylesheet" href="/static/site.css"></head>
<body><header><a href="/?lang={{.Lang}}">dict</a><nav aria-label="{{index .T "nav.primary"}}"><a href="/search?lang={{.Lang}}">{{index .T "nav.search"}}</a><a href="/dictionaries?lang={{.Lang}}">{{index .T "nav.dictionaries"}}</a><a href="/server/about?lang={{.Lang}}">{{index .T "nav.about"}}</a><a href="/server/help?lang={{.Lang}}">{{index .T "nav.help"}}</a></nav><details class="language"><summary>{{index .T "language.select"}}</summary><ul class="language-list">{{range .LanguageOptions}}<li><a lang="{{.Code}}" href="{{.URL}}">{{.NativeName}}</a></li>{{end}}</ul></details></header><main><h1>{{index .T .Title}}</h1>
{{if eq .Page "home"}}<p>{{index .T "home.tagline"}}</p><form action="/search" method="get"><input type="hidden" name="lang" value="{{.Lang}}"><label>{{index .T "home.term"}} <input name="term" required maxlength="256"></label><button>{{index .T "home.search"}}</button></form><p><a href="/dictionaries?lang={{.Lang}}">{{count (index .T "home.browse_count") (len .Dictionaries)}}</a></p>{{end}}
{{if eq .Page "about"}}<p>{{index .T "home.tagline"}}</p><p>{{index .T "about.description"}}</p><h2>{{index .T "about.features"}}</h2><ul><li>{{index .T "about.feature.dict"}}</li><li>{{index .T "about.feature.web"}}</li><li>{{index .T "about.feature.sources"}}</li><li>{{index .T "about.feature.offline"}}</li></ul><p><a href="/server/help?lang={{.Lang}}">{{index .T "nav.help"}}</a> · <a href="/server/docs/swagger?lang={{.Lang}}">{{index .T "help.openapi"}}</a></p><h2>{{index .T "footer.attributions"}}</h2>{{end}}
{{if eq .Page "help"}}<p>{{index .T "help.intro"}}</p><h2>{{index .T "help.api"}}</h2><ul><li><code>GET /api/v1/dictionaries?language=en</code> — {{index .T "help.dictionaries"}}</li><li><code>GET /api/v1/definitions?term=hello</code> — {{index .T "help.definitions"}}</li><li><code>GET /api/v1/matches?term=hello&amp;strategy=prefix</code> — {{index .T "help.matches"}}</li><li><code>GET /api/v1/entries?database=eng-fra&amp;headword=hello</code> — {{index .T "help.entries"}}</li></ul><p><a href="/server/docs/swagger?lang={{.Lang}}">{{index .T "help.openapi"}}</a> · <a href="/server/docs/graphql?lang={{.Lang}}">{{index .T "help.graphql"}}</a></p><h2>{{index .T "help.dict_title"}}</h2><p><code>SHOW DB</code></p><p><code>DEFINE ! &quot;hello&quot;</code></p><p><code>QUIT</code></p><p>{{index .T "help.readonly"}}</p><h2>{{index .T "help.faq"}}</h2><dl><dt>{{index .T "help.faq.offline_question"}}</dt><dd>{{index .T "help.faq.offline_answer"}}</dd><dt>{{index .T "help.faq.readonly_question"}}</dt><dd>{{index .T "help.faq.readonly_answer"}}</dd></dl>{{end}}
{{if eq .Page "privacy"}}<section><h2>{{index .T "privacy.processing_title"}}</h2><p>{{index .T "privacy.processing"}}</p><p>{{index .T "privacy.logs"}}</p>{{if .Pages.StoredOnServer}}<p>{{index .T "privacy.stored_yes"}}</p>{{else}}<p>{{index .T "privacy.stored_no"}}</p>{{end}}<h2>{{index .T "privacy.cookies_title"}}</h2><p>{{index .T "privacy.cookies"}}</p>{{if .Pages.Cookies}}<ul aria-label="{{index .T "privacy.cookies_title"}}">{{range .Pages.Cookies}}<li>{{.}}</li>{{end}}</ul>{{end}}<h2>{{index .T "privacy.sharing_title"}}</h2><p>{{index .T "privacy.sharing"}}</p>{{if .Pages.Sharing}}<ul aria-label="{{index .T "privacy.sharing_title"}}">{{range .Pages.Sharing}}<li>{{.}}</li>{{end}}</ul>{{end}}{{if .Pages.ThirdParty}}<ul aria-label="{{index .T "privacy.sharing_title"}}">{{range .Pages.ThirdParty}}<li>{{.}}</li>{{end}}</ul>{{end}}<p>{{if .Pages.DataSold}}{{index .T "privacy.sold_yes"}}{{else}}{{index .T "privacy.sold_no"}}{{end}}</p><h2>{{index .T "privacy.retention_title"}}</h2><p>{{if .Pages.Retention}}{{.Pages.Retention}}{{else}}{{index .T "privacy.retention"}}{{end}}</p>{{if .Pages.PrivacyContent}}<h2>{{index .T "privacy.operator_content"}}</h2><p>{{.Pages.PrivacyContent}}</p>{{end}}</section>{{end}}
{{if eq .Page "terms"}}<section>{{if .Pages.TermsContent}}<p>{{.Pages.TermsContent}}</p>{{else}}<h2>{{index .T "terms.use_title"}}</h2><p>{{index .T "terms.use"}}</p><h2>{{index .T "terms.sources_title"}}</h2><p>{{index .T "terms.sources"}}</p><h2>{{index .T "terms.warranty_title"}}</h2><p>{{index .T "terms.warranty"}}</p>{{end}}</section>{{end}}
{{if eq .Page "contact"}}<section><p>{{index .T "contact.intro"}}</p>{{if .Pages.ContactName}}<p>{{.Pages.ContactName}}</p>{{end}}{{if .Pages.ContactEmail}}<p><a href="mailto:{{.Pages.ContactEmail}}">{{.Pages.ContactEmail}}</a></p>{{else}}<p>{{index .T "contact.unconfigured"}}</p>{{end}}<p><a href="/server/help?lang={{.Lang}}">{{index .T "nav.help"}}</a></p></section>{{end}}
{{if eq .Page "search"}}<form action="/search" method="get"><input type="hidden" name="lang" value="{{.Lang}}"><label>{{index .T "search.term"}} <input name="term" value="{{.Term}}" required maxlength="256"></label><label>{{index .T "search.database"}} <select name="database"><option value="*">{{index .T "search.all"}}</option>{{range .Dictionaries}}<option value="{{.Name}}" {{if eq $.Database .Name}}selected{{end}}>{{.Name}} — {{.Description}}</option>{{end}}</select></label><label>{{index .T "search.match"}} <select name="strategy"><option value="exact">{{index .T "search.exact"}}</option><option value="prefix">{{index .T "search.prefix"}}</option><option value="substring">{{index .T "search.substring"}}</option><option value="suffix">{{index .T "search.suffix"}}</option><option value="lev">{{index .T "search.approximate"}}</option></select></label><button>{{index .T "search.submit"}}</button></form>{{end}}
{{if eq .Page "dictionaries"}}<form action="/dictionaries" method="get"><input type="hidden" name="lang" value="{{.Lang}}"><label>{{index .T "dictionaries.language"}} <input name="language" value="{{.LanguageFilter}}" maxlength="8"></label><label>{{index .T "dictionaries.content_type"}} <input name="content_type" value="{{.ContentFilter}}" maxlength="32"></label><button>{{index .T "dictionaries.filter"}}</button></form>{{end}}
{{if .Error}}<p role="status">{{index .T .Error}}</p>{{end}}
{{if .Dictionaries}}<ul>{{range .Dictionaries}}<li><strong>{{.Name}}</strong> — {{.Description}} ({{join .Languages ", "}}; {{.License}}) <a href="/dictionaries/{{.Name}}/source?lang={{$.Lang}}">{{index $.T "dictionaries.source_license"}}</a></li>{{end}}</ul>{{end}}
{{if .Entries}}<ol>{{range .Entries}}<li><h2><a href="/entry?database={{urlquery .Database}}&amp;headword={{urlquery .Word}}&amp;lang={{$.Lang}}">{{.Word}}</a></h2><p>{{.Database}} · {{.License}} · {{.Attribution}}</p><pre>{{.Text}}</pre></li>{{end}}</ol>{{end}}
{{if .Source.Key}}<h2>{{index .T "source.provenance"}}</h2><dl><dt>{{index .T "source.publisher"}}</dt><dd>{{.Source.Publisher}}</dd><dt>{{index .T "footer.attributions"}}</dt><dd>{{.Source.Attribution}}</dd><dt>{{index .T "source.edition"}}</dt><dd>{{.Source.Version}}</dd><dt>{{index .T "source.languages"}}</dt><dd>{{join .Source.Languages ", "}}</dd><dt>{{index .T "source.license"}}</dt><dd><a href="{{.Source.LicenseURL}}">{{.Source.License}}</a></dd><dt>{{index .T "source.origin"}}</dt><dd><a href="{{.Source.Origin}}">{{.Source.Origin}}</a></dd><dt>{{index .T "source.retrieved"}}</dt><dd>{{.Source.Retrieved}}</dd><dt>{{index .T "source.modifications"}}</dt><dd>{{if eq .Source.Modifications "none"}}{{index .T "source.none"}}{{else}}{{.Source.Modifications}}{{end}}</dd></dl><p><a href="/api/` + apiVersion + `/sources/{{.Source.Key}}/archive">{{index .T "source.download"}}</a></p>{{end}}
</main><footer>{{index .T "footer.disclaimer"}} <a href="/server/about?lang={{.Lang}}">{{index .T "nav.about"}}</a> · <a href="/server/privacy?lang={{.Lang}}">{{index .T "privacy.title"}}</a> · <a href="/server/terms?lang={{.Lang}}">{{index .T "terms.title"}}</a> · <a href="/server/contact?lang={{.Lang}}">{{index .T "contact.title"}}</a></footer></body></html>`))

func (s *Server) Handler() http.Handler {
	mux := chi.NewRouter()
	mux.Get("/", s.home)
	mux.Get("/search", s.searchPage)
	mux.Get("/dictionaries", s.dictionariesPage)
	mux.Get("/entry", s.entryPage)
	mux.Get("/dictionaries/{database}/source", s.sourcePage)
	mux.Get("/server/about", s.aboutPage)
	mux.Get("/server/help", s.helpPage)
	mux.Get("/server/privacy", s.privacyPage)
	mux.Get("/server/terms", s.termsPage)
	mux.Get("/server/contact", s.contactPage)
	mux.Get("/api/"+apiVersion+"/dictionaries", s.apiDictionaries)
	mux.Get("/api/"+apiVersion+"/definitions", s.apiDefinitions)
	mux.Get("/api/"+apiVersion+"/matches", s.apiMatches)
	mux.Get("/api/"+apiVersion+"/entries", s.apiEntry)
	mux.Get("/api/"+apiVersion+"/sources/{source}/archive", s.apiArchive)
	mux.Get("/api/"+apiVersion+"/graphql", s.graphqlHandler)
	mux.Post("/api/"+apiVersion+"/graphql", s.graphqlHandler)
	mux.Get("/api/"+apiVersion+"/server/graphql", s.graphqlHandler)
	mux.Post("/api/"+apiVersion+"/server/graphql", s.graphqlHandler)
	mux.Get("/api/graphql", s.graphqlHandler)
	mux.Post("/api/graphql", s.graphqlHandler)
	mux.Get("/api/"+apiVersion+"/server/swagger", s.openapiHandler)
	mux.Get("/api/swagger", s.openapiHandler)
	mux.Get("/server/docs/swagger", s.swaggerPage)
	mux.Get("/server/docs/graphql", s.graphqlPage)
	mux.Get("/locales/{language}.json", s.localeHandler)
	mux.Get("/server/healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux.Get("/api/"+apiVersion+"/server/healthz", s.healthAPI)
	mux.Handle("/static/*", http.StripPrefix("/static/", http.FileServer(http.FS(staticContent))))
	return securityHeaders(defaultLanguage(mux, s.currentLanguage))
}

func defaultLanguage(next http.Handler, language func() string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		configured := language()
		if configured == "" {
			next.ServeHTTP(w, r)
			return
		}
		if r.URL.Query().Get("lang") == "" && r.Header.Get("Accept-Language") == "" {
			if _, err := r.Cookie("lang"); err != nil {
				r.Header.Set("Accept-Language", configured)
			}
		}
		next.ServeHTTP(w, r)
	})
}

// SetDefaultLanguage changes the fallback locale without rebuilding the HTTP handler.
func (s *Server) SetDefaultLanguage(language string) {
	s.languageMu.Lock()
	s.language = language
	s.languageMu.Unlock()
}

// SetPageSettings updates configurable policy and contact content.
func (s *Server) SetPageSettings(settings PageSettings) {
	s.pagesMu.Lock()
	s.Pages = settings
	s.pagesMu.Unlock()
}

func (s *Server) currentPageSettings() PageSettings {
	s.pagesMu.RLock()
	settings := s.Pages
	s.pagesMu.RUnlock()
	return settings
}

func (s *Server) currentLanguage() string {
	s.languageMu.RLock()
	language := s.language
	s.languageMu.RUnlock()
	if language != "" {
		return language
	}
	return s.Language
}

func (s *Server) home(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	s.render(w, r, pageData{Page: "home", Title: "home.title", Dictionaries: s.Catalog.Sources()})
}

func (s *Server) searchPage(w http.ResponseWriter, r *http.Request) {
	term := strings.TrimSpace(r.URL.Query().Get("term"))
	data := pageData{Page: "search", Title: "search.title", Term: term, Database: r.URL.Query().Get("database"), Strategy: r.URL.Query().Get("strategy"), Dictionaries: s.Catalog.Sources()}
	if term != "" {
		data.Entries, data.Error = s.lookup(r, data.Database, data.Strategy, term)
		if data.Error == "" && len(data.Entries) == 0 {
			data.Error = "error.no_match"
		}
	}
	s.render(w, r, data)
}

func (s *Server) dictionariesPage(w http.ResponseWriter, r *http.Request) {
	language := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("language")))
	contentType := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("content_type")))
	sources := filterSources(s.Catalog.Sources(), language, contentType)
	s.render(w, r, pageData{Page: "dictionaries", Title: "dictionaries.title", Dictionaries: sources, LanguageFilter: language, ContentFilter: contentType})
}

func filterSources(sources []dictionary.Source, language, contentType string) []dictionary.Source {
	filtered := make([]dictionary.Source, 0, len(sources))
	for _, source := range sources {
		languageMatch := language == ""
		for _, code := range source.Languages {
			if strings.EqualFold(code, language) {
				languageMatch = true
				break
			}
		}
		contentTypeMatch := contentType == ""
		for _, value := range source.ContentTypes {
			if strings.EqualFold(value, contentType) {
				contentTypeMatch = true
				break
			}
		}
		if languageMatch && contentTypeMatch {
			filtered = append(filtered, source)
		}
	}
	return filtered
}

func (s *Server) entryPage(w http.ResponseWriter, r *http.Request) {
	database, term := r.URL.Query().Get("database"), r.URL.Query().Get("headword")
	entries, err := s.lookup(r, database, "exact", term)
	data := pageData{Title: "entry.title", Database: database, Term: term, Entries: entries}
	if err != "" {
		data.Error = err
	} else if len(entries) == 0 {
		data.Error = "error.no_match"
	}
	if len(entries) > 0 {
		if source, ok := s.Catalog.Source(database); ok {
			data.Source = source
		}
	}
	s.render(w, r, data)
}

func (s *Server) sourcePage(w http.ResponseWriter, r *http.Request) {
	source, ok := s.Catalog.Source(chi.URLParam(r, "database"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	s.render(w, r, pageData{Title: "source.title", Source: source})
}

func (s *Server) aboutPage(w http.ResponseWriter, r *http.Request) {
	s.render(w, r, pageData{Page: "about", Title: "about.title", Dictionaries: s.Catalog.Sources()})
}

func (s *Server) helpPage(w http.ResponseWriter, r *http.Request) {
	s.render(w, r, pageData{Page: "help", Title: "help.title"})
}

func (s *Server) privacyPage(w http.ResponseWriter, r *http.Request) {
	s.render(w, r, pageData{Page: "privacy", Title: "privacy.title", Pages: s.currentPageSettings()})
}

func (s *Server) termsPage(w http.ResponseWriter, r *http.Request) {
	s.render(w, r, pageData{Page: "terms", Title: "terms.title", Pages: s.currentPageSettings()})
}

func (s *Server) contactPage(w http.ResponseWriter, r *http.Request) {
	s.render(w, r, pageData{Page: "contact", Title: "contact.title", Pages: s.currentPageSettings()})
}

func (s *Server) apiDictionaries(w http.ResponseWriter, r *http.Request) {
	language := strings.ToLower(r.URL.Query().Get("language"))
	contentType := strings.ToLower(r.URL.Query().Get("content_type"))
	sources := filterSources(s.Catalog.Sources(), language, contentType)
	writeJSON(w, http.StatusOK, sources)
}

func (s *Server) apiDefinitions(w http.ResponseWriter, r *http.Request) {
	term := r.URL.Query().Get("term")
	if term == "" {
		apiError(w, r, http.StatusBadRequest, "error.term_required")
		return
	}
	entries, err := s.lookup(r, r.URL.Query().Get("database"), "exact", term)
	if err != "" {
		apiError(w, r, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, entries)
}

func (s *Server) apiMatches(w http.ResponseWriter, r *http.Request) {
	term, strategy := r.URL.Query().Get("term"), r.URL.Query().Get("strategy")
	if term == "" {
		apiError(w, r, http.StatusBadRequest, "error.term_required")
		return
	}
	if strategy == "" {
		strategy = "exact"
	}
	results := make(map[string][]string)
	selected := s.selected(r.URL.Query().Get("database"))
	if len(selected) == 0 {
		apiError(w, r, http.StatusNotFound, "error.unknown_database")
		return
	}
	for _, db := range selected {
		words, err := db.Match(r.Context(), strategy, term)
		if err != nil {
			apiError(w, r, http.StatusBadRequest, "error.invalid_matching")
			return
		}
		if len(words) > 0 {
			results[db.Name()] = words
		}
	}
	writeJSON(w, http.StatusOK, results)
}

func (s *Server) apiEntry(w http.ResponseWriter, r *http.Request) {
	database, term := r.URL.Query().Get("database"), r.URL.Query().Get("headword")
	if database == "" || term == "" {
		apiError(w, r, http.StatusBadRequest, "error.entry_required")
		return
	}
	entries, err := s.lookup(r, database, "exact", term)
	if err != "" {
		apiError(w, r, http.StatusBadRequest, err)
		return
	}
	if len(entries) == 0 {
		http.NotFound(w, r)
		return
	}
	writeJSON(w, http.StatusOK, entries)
}

func (s *Server) apiArchive(w http.ResponseWriter, r *http.Request) {
	name, contents, ok := s.Catalog.Archive(chi.URLParam(r, "source"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/x-xz")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", name))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(contents)
}

func (s *Server) lookup(r *http.Request, database, strategy, term string) ([]lookupEntry, string) {
	if len(term) > 256 {
		return nil, "term is too long"
	}
	if database == "" {
		database = "*"
	}
	if strategy == "" {
		strategy = "exact"
	}
	var entries []lookupEntry
	selected := s.selected(database)
	if len(selected) == 0 {
		return nil, "error.unknown_database"
	}
	for _, db := range selected {
		words, err := db.Match(r.Context(), strategy, term)
		if err != nil {
			return nil, "error.invalid_matching"
		}
		for _, word := range words {
			found, err := db.Define(r.Context(), word)
			if err != nil {
				return nil, "error.unavailable"
			}
			source, _ := s.Catalog.Source(db.Name())
			for _, entry := range found {
				entries = append(entries, lookupEntry{Database: db.Name(), Word: entry.Word, Text: entry.Text, Source: source.Key, License: source.License, Attribution: source.Attribution})
			}
			if len(entries) >= 100 {
				return entries[:100], ""
			}
		}
	}
	return entries, ""
}

func (s *Server) selected(name string) []dictd.Database {
	databases := s.DICT.Databases()
	if name == "" || name == "*" || strings.EqualFold(name, "all") {
		return databases
	}
	for _, db := range databases {
		if strings.EqualFold(db.Name(), name) {
			return []dictd.Database{db}
		}
	}
	return nil
}

func (s *Server) render(w http.ResponseWriter, r *http.Request, data pageData) {
	locale := i18n.Resolve(r)
	data.Lang = locale.Meta.Language
	data.Dir = locale.Meta.Direction
	data.T = locale.Messages
	for _, option := range i18n.Supported() {
		localizedURL := *r.URL
		query := localizedURL.Query()
		query.Set("lang", option.Language)
		localizedURL.RawQuery = query.Encode()
		data.LanguageOptions = append(data.LanguageOptions, languageOption{Code: option.Language, NativeName: option.NativeName, URL: localizedURL.String()})
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := pageTemplate.Execute(w, data); err != nil {
		http.Error(w, "page rendering failed", http.StatusInternalServerError)
	}
}

func (s *Server) localeHandler(w http.ResponseWriter, r *http.Request) {
	contents, ok := i18n.File(chi.URLParam(r, "language"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=86400")
	_, _ = w.Write(contents)
}

func (s *Server) healthAPI(w http.ResponseWriter, r *http.Request) {
	locale := i18n.Resolve(r)
	writeJSON(w, http.StatusOK, map[string]string{"status": "healthy", "message": locale.Messages["health.healthy"]})
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func apiError(w http.ResponseWriter, r *http.Request, status int, key string) {
	message, ok := i18n.Resolve(r).Messages[key]
	if !ok {
		message = i18n.Resolve(r).Messages["error.unavailable"]
	}
	writeJSON(w, status, map[string]string{"error": key, "message": message})
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		next.ServeHTTP(w, r)
	})
}
