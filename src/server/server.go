// Package server serves the read-only web interface and JSON API.
package server

import (
	"container/list"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"github.com/apimgr/dict/src/common/i18n"
	"github.com/apimgr/dict/src/dictd"
	"github.com/apimgr/dict/src/dictionary"
	"github.com/go-chi/chi/v5"
	"github.com/graphql-go/graphql"
)

const apiVersion = "v1"

// Server exposes the same catalog through HTML, JSON, and source archive routes.
type Server struct {
	Catalog               *dictionary.Catalog
	DICT                  dictd.Catalog
	DebugEnabled          bool
	Language              string
	AssetStamp            string
	Version               string
	PublicDomains         []string
	Pages                 PageSettings
	healthDegradedReasons []string
	schemaOnce            sync.Once
	schema                graphql.Schema
	schemaErr             error
	languageMu            sync.RWMutex
	language              string
	pagesMu               sync.RWMutex
	accentWarn            sync.Once
	submitMu              sync.Mutex
	operatorTokenMu       sync.RWMutex
	operatorToken         string
	operatorTokenValid    bool
	submissions           map[string]*list.Element
	submissionOrder       list.List
}

// SetOperatorToken updates the credential used by operator protected routes.
func (s *Server) SetOperatorToken(token string, valid bool) {
	s.operatorTokenMu.Lock()
	s.operatorToken = token
	s.operatorTokenValid = valid
	s.operatorTokenMu.Unlock()
}

// SetHealthDegradedReasons updates public-safe configuration health reasons.
func (s *Server) SetHealthDegradedReasons(reasons []string) {
	s.operatorTokenMu.Lock()
	s.healthDegradedReasons = append([]string(nil), reasons...)
	s.operatorTokenMu.Unlock()
}

func (s *Server) operatorTokenSnapshot() (string, bool) {
	s.operatorTokenMu.RLock()
	defer s.operatorTokenMu.RUnlock()
	return s.operatorToken, s.operatorTokenValid
}

type submissionResult struct {
	theme       string
	destination string
	expires     time.Time
}

type cachedSubmission struct {
	id     string
	result submissionResult
}

// PageSettings contains operator-provided legal and public contact text.
type PageSettings struct {
	Theme            string
	Accent           string
	ToastDuration    int
	ToastWarning     int
	SubmitCacheLimit int
	PrivacyContent   string
	TermsContent     string
	ContactName      string
	ContactEmail     string
	DataSold         bool
	StoredOnServer   bool
	Retention        string
	Sharing          []string
	Cookies          []string
	ThirdParty       []string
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
	Homepage        homepageData
	Theme           string
	ThemeClass      string
	NextTheme       string
	CSRFToken       string
	SubmitID        string
	ReturnTo        string
	OfflineVariant  string
	AssetStamp      string
	RuntimeStamp    string
}

type homepageData struct {
	Title       string            `json:"title"`
	Description string            `json:"description"`
	Actions     []homepageAction  `json:"actions"`
	Sections    []homepageSection `json:"sections"`
}

type homepageAction struct {
	ID      string `json:"id"`
	Label   string `json:"label"`
	URL     string `json:"url"`
	Primary bool   `json:"primary"`
}

type homepageSection struct {
	ID          string         `json:"id"`
	Title       string         `json:"title"`
	Description string         `json:"description"`
	Items       []homepageItem `json:"items,omitempty"`
}

type homepageItem struct {
	ID          string `json:"id"`
	Label       string `json:"label"`
	URL         string `json:"url"`
	Description string `json:"description"`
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
<html lang="{{.Lang}}" dir="{{.Dir}}" class="theme-{{.ThemeClass}}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="offline-variant" content="{{.OfflineVariant}}"><meta name="offline-title" content="{{index .T "offline.title"}}"><meta name="offline-heading" content="{{index .T "offline.heading"}}"><meta name="offline-message" content="{{index .T "offline.message"}}"><meta name="offline-unavailable-title" content="{{index .T "offline.unavailable_title"}}"><meta name="offline-unavailable-heading" content="{{index .T "offline.unavailable_heading"}}"><meta name="offline-unavailable-message" content="{{index .T "offline.unavailable_message"}}"><meta name="offline-back" content="{{index .T "offline.back"}}"><meta name="update-available" content="{{index .T "update.available"}}"><meta name="update-now" content="{{index .T "update.now"}}"><meta name="update-later" content="{{index .T "update.later"}}"><title>{{index .T .Title}} · dict</title><link rel="stylesheet" href="/static/site.css?v={{.AssetStamp}}"><link rel="stylesheet" href="/static/css/runtime.css?v={{.RuntimeStamp}}"></head>
<body><a class="skip-link" href="#main-content">{{index .T "access.skip_main"}}</a><a class="skip-link" href="#navigation">{{index .T "access.skip_navigation"}}</a><header class="site-header"><a class="site-brand" href="/?lang={{.Lang}}">dict</a><nav class="nav-links" id="navigation" aria-label="{{index .T "nav.primary"}}"><a href="/?lang={{.Lang}}">{{index .T "nav.home"}}</a><a href="/search?lang={{.Lang}}">{{index .T "nav.search"}}</a><a href="/dictionaries?lang={{.Lang}}">{{index .T "nav.dictionaries"}}</a></nav><div class="site-header-actions"><form action="/server/preferences" method="POST" class="theme-toggle-form"><input type="hidden" name="csrf_token" value="{{.CSRFToken}}"><input type="hidden" name="submit_id" value="{{.SubmitID}}"><input type="hidden" name="theme" value="{{.NextTheme}}"><input type="hidden" name="return_to" value="{{.ReturnTo}}"><button type="submit" class="btn theme-button" data-loading-text="{{index .T "theme.saving"}}" aria-label="{{index .T "theme.toggle"}}" title="{{index .T "theme.toggle"}}"><span class="icon-dark" aria-hidden="true">☾</span><span class="icon-light" aria-hidden="true">☀</span><span class="icon-auto" aria-hidden="true">◐</span></button><p class="form-error" data-form-error data-message="{{index .T "theme.error"}}" role="alert" hidden></p></form></div></header>
{{if eq .Page "home"}}<main id="main-content" class="site-main page-home"><div class="container stack"><header class="page-header page-header--hero text-center stack"><h1 class="page-title">{{.Homepage.Title}}</h1><p class="page-lead">{{.Homepage.Description}}</p><form class="search-form search-form--lead" role="search" method="get" action="/search"><input type="hidden" name="lang" value="{{.Lang}}"><div class="search-form-row"><label class="visually-hidden" for="homepage-search-q">{{index .T "search.term"}}</label><input class="input input-lg" id="homepage-search-q" name="q" type="search" maxlength="256" required><button class="btn btn-primary btn-lg" type="submit" data-loading-text="{{index .T "search.loading"}}">{{index .T "search.submit"}}</button></div></form>{{if .Homepage.Actions}}<div class="cluster">{{range .Homepage.Actions}}<a class="btn {{if .Primary}}btn-primary{{else}}btn-secondary{{end}} btn-lg" id="homepage-action-{{.ID}}" href="{{.URL}}">{{.Label}}</a>{{end}}</div>{{end}}</header>{{range .Homepage.Sections}}{{$section := .}}<section class="stack" id="homepage-section-{{$section.ID}}" aria-labelledby="homepage-section-title-{{$section.ID}}"><h2 class="text-center" id="homepage-section-title-{{$section.ID}}">{{$section.Title}}</h2>{{if $section.Description}}<p class="text-muted text-center">{{$section.Description}}</p>{{end}}<ul class="hub-list grid">{{range $section.Items}}<li class="hub-item">{{if .URL}}<a class="hub-link" id="homepage-item-{{$section.ID}}-{{.ID}}" href="{{.URL}}"><span class="hub-title">{{.Label}}</span><span class="hub-desc">{{.Description}}</span></a>{{else}}<div class="hub-link" id="homepage-item-{{$section.ID}}-{{.ID}}"><span class="hub-title">{{.Label}}</span><span class="hub-desc">{{.Description}}</span></div>{{end}}</li>{{end}}</ul></section>{{end}}</div></main>{{else}}<main id="main-content" class="site-main"><div class="container stack"><header class="page-header"><h1 class="page-title">{{index .T .Title}}</h1></header>
{{if eq .Page "about"}}<p>{{index .T "home.tagline"}}</p><p>{{index .T "about.description"}}</p><h2>{{index .T "about.features"}}</h2><ul><li>{{index .T "about.feature.dict"}}</li><li>{{index .T "about.feature.web"}}</li><li>{{index .T "about.feature.sources"}}</li><li>{{index .T "about.feature.offline"}}</li></ul><p><a href="/server/help?lang={{.Lang}}">{{index .T "nav.help"}}</a> · <a href="/server/docs/swagger?lang={{.Lang}}">{{index .T "help.openapi"}}</a></p><h2>{{index .T "footer.attributions"}}</h2>{{end}}
{{if eq .Page "help"}}<p>{{index .T "help.intro"}}</p><h2>{{index .T "help.api"}}</h2><ul><li><code>GET /api/v1/dictionaries?language=en</code> — {{index .T "help.dictionaries"}}</li><li><code>GET /api/v1/definitions?term=hello</code> — {{index .T "help.definitions"}}</li><li><code>GET /api/v1/matches?term=hello&amp;strategy=prefix</code> — {{index .T "help.matches"}}</li><li><code>GET /api/v1/entries?database=eng-fra&amp;headword=hello</code> — {{index .T "help.entries"}}</li></ul><p><a href="/server/docs/swagger?lang={{.Lang}}">{{index .T "help.openapi"}}</a> · <a href="/server/docs/graphql?lang={{.Lang}}">{{index .T "help.graphql"}}</a></p><h2>{{index .T "help.dict_title"}}</h2><p><code>SHOW DB</code></p><p><code>DEFINE ! &quot;hello&quot;</code></p><p><code>QUIT</code></p><p>{{index .T "help.readonly"}}</p><h2>{{index .T "help.faq"}}</h2><dl><dt>{{index .T "help.faq.offline_question"}}</dt><dd>{{index .T "help.faq.offline_answer"}}</dd><dt>{{index .T "help.faq.readonly_question"}}</dt><dd>{{index .T "help.faq.readonly_answer"}}</dd></dl>{{end}}
{{if eq .Page "privacy"}}<section><h2>{{index .T "privacy.processing_title"}}</h2><p>{{index .T "privacy.processing"}}</p><p>{{index .T "privacy.logs"}}</p>{{if .Pages.StoredOnServer}}<p>{{index .T "privacy.stored_yes"}}</p>{{else}}<p>{{index .T "privacy.stored_no"}}</p>{{end}}<h2>{{index .T "privacy.cookies_title"}}</h2><p>{{index .T "privacy.cookies"}}</p>{{if .Pages.Cookies}}<ul aria-label="{{index .T "privacy.cookies_title"}}">{{range .Pages.Cookies}}<li>{{.}}</li>{{end}}</ul>{{end}}<h2>{{index .T "privacy.sharing_title"}}</h2><p>{{index .T "privacy.sharing"}}</p>{{if .Pages.Sharing}}<ul aria-label="{{index .T "privacy.sharing_title"}}">{{range .Pages.Sharing}}<li>{{.}}</li>{{end}}</ul>{{end}}{{if .Pages.ThirdParty}}<ul aria-label="{{index .T "privacy.sharing_title"}}">{{range .Pages.ThirdParty}}<li>{{.}}</li>{{end}}</ul>{{end}}<p>{{if .Pages.DataSold}}{{index .T "privacy.sold_yes"}}{{else}}{{index .T "privacy.sold_no"}}{{end}}</p><h2>{{index .T "privacy.retention_title"}}</h2><p>{{if .Pages.Retention}}{{.Pages.Retention}}{{else}}{{index .T "privacy.retention"}}{{end}}</p>{{if .Pages.PrivacyContent}}<h2>{{index .T "privacy.operator_content"}}</h2><p>{{.Pages.PrivacyContent}}</p>{{end}}</section>{{end}}
{{if eq .Page "terms"}}<section>{{if .Pages.TermsContent}}<p>{{.Pages.TermsContent}}</p>{{else}}<h2>{{index .T "terms.use_title"}}</h2><p>{{index .T "terms.use"}}</p><h2>{{index .T "terms.sources_title"}}</h2><p>{{index .T "terms.sources"}}</p><h2>{{index .T "terms.warranty_title"}}</h2><p>{{index .T "terms.warranty"}}</p>{{end}}</section>{{end}}
{{if eq .Page "contact"}}<section><p>{{index .T "contact.intro"}}</p>{{if .Pages.ContactName}}<p>{{.Pages.ContactName}}</p>{{end}}{{if .Pages.ContactEmail}}<p><a href="mailto:{{.Pages.ContactEmail}}">{{.Pages.ContactEmail}}</a></p>{{else}}<p>{{index .T "contact.unconfigured"}}</p>{{end}}<p><a href="/server/help?lang={{.Lang}}">{{index .T "nav.help"}}</a></p></section>{{end}}
{{if eq .Page "search"}}<form class="search-form" role="search" action="/search" method="get"><input type="hidden" name="lang" value="{{.Lang}}"><div class="search-form-row"><label class="visually-hidden" for="search-q">{{index .T "search.term"}}</label><input class="input" id="search-q" name="q" type="search" value="{{.Term}}" required maxlength="256"><button type="submit" class="btn btn-primary" data-loading-text="{{index .T "search.loading"}}">{{index .T "search.submit"}}</button></div><div class="filter-bar"><div class="filter-bar-field"><label class="form-group-label" for="search-database">{{index .T "search.database"}}</label><select class="input input-sm" id="search-database" name="database"><option value="*">{{index .T "search.all"}}</option>{{range .Dictionaries}}<option value="{{.Name}}" {{if eq $.Database .Name}}selected{{end}}>{{.Name}} — {{.Description}}</option>{{end}}</select></div><div class="filter-bar-field"><label class="form-group-label" for="search-strategy">{{index .T "search.match"}}</label><select class="input input-sm" id="search-strategy" name="strategy"><option value="exact" {{if eq .Strategy "exact"}}selected{{end}}>{{index .T "search.exact"}}</option><option value="prefix" {{if eq .Strategy "prefix"}}selected{{end}}>{{index .T "search.prefix"}}</option><option value="substring" {{if eq .Strategy "substring"}}selected{{end}}>{{index .T "search.substring"}}</option><option value="suffix" {{if eq .Strategy "suffix"}}selected{{end}}>{{index .T "search.suffix"}}</option><option value="lev" {{if eq .Strategy "lev"}}selected{{end}}>{{index .T "search.approximate"}}</option></select></div><a class="btn btn-ghost btn-sm" href="/search?lang={{.Lang}}">{{index .T "search.reset"}}</a></div></form>{{end}}
{{if eq .Page "dictionaries"}}<form class="filter-bar" action="/dictionaries" method="get"><input type="hidden" name="lang" value="{{.Lang}}"><div class="filter-bar-field"><label class="form-group-label" for="dictionary-language">{{index .T "dictionaries.language"}}</label><input class="input" id="dictionary-language" name="language" value="{{.LanguageFilter}}" maxlength="8"></div><div class="filter-bar-field"><label class="form-group-label" for="dictionary-content-type">{{index .T "dictionaries.content_type"}}</label><input class="input" id="dictionary-content-type" name="content_type" value="{{.ContentFilter}}" maxlength="32"></div><button type="submit" class="btn btn-primary" data-loading-text="{{index .T "dictionaries.loading"}}">{{index .T "dictionaries.filter"}}</button><a class="btn btn-ghost btn-sm" href="/dictionaries?lang={{.Lang}}">{{index .T "search.reset"}}</a></form>{{end}}
{{if .Error}}<p role="status">{{index .T .Error}}</p>{{end}}
{{if and (or (eq .Page "dictionaries") (eq .Page "about")) .Dictionaries}}<ul class="result-list">{{range .Dictionaries}}<li class="result-item"><span class="result-title">{{.Name}}</span><p class="result-desc">{{.Description}}</p><p class="result-meta">{{join .Languages ", "}} · {{.License}}</p><div class="result-actions"><a class="btn btn-secondary btn-sm" href="/dictionaries/{{.Name}}/source?lang={{$.Lang}}">{{index $.T "dictionaries.source_license"}}</a></div></li>{{end}}</ul>{{else if eq .Page "dictionaries"}}<div class="empty-state" role="status"><h2 class="empty-state-title">{{index .T "dictionaries.empty"}}</h2></div>{{end}}
{{if .Entries}}<p class="text-muted" role="status">{{count (index .T "search.results_count") (len .Entries)}}</p><ol class="result-list">{{range .Entries}}<li class="result-item"><a class="result-title" href="/entry?database={{urlquery .Database}}&amp;headword={{urlquery .Word}}&amp;lang={{$.Lang}}">{{.Word}}</a><p class="result-meta">{{.Database}} · {{.License}}</p><p class="result-desc">{{.Text}}</p></li>{{end}}</ol>{{end}}
{{if .Source.Key}}<h2>{{index .T "source.provenance"}}</h2><dl><dt>{{index .T "source.publisher"}}</dt><dd>{{.Source.Publisher}}</dd><dt>{{index .T "footer.attributions"}}</dt><dd>{{.Source.Attribution}}</dd><dt>{{index .T "source.edition"}}</dt><dd>{{.Source.Version}}</dd><dt>{{index .T "source.languages"}}</dt><dd>{{join .Source.Languages ", "}}</dd><dt>{{index .T "source.license"}}</dt><dd><a href="{{.Source.LicenseURL}}">{{.Source.License}}</a></dd><dt>{{index .T "source.origin"}}</dt><dd><a href="{{.Source.Origin}}">{{.Source.Origin}}</a></dd><dt>{{index .T "source.retrieved"}}</dt><dd>{{.Source.Retrieved}}</dd><dt>{{index .T "source.modifications"}}</dt><dd>{{if eq .Source.Modifications "none"}}{{index .T "source.none"}}{{else}}{{.Source.Modifications}}{{end}}</dd></dl><p><a href="/api/` + apiVersion + `/sources/{{.Source.Key}}/archive">{{index .T "source.download"}}</a></p>{{end}}
</div></main>{{end}}<footer class="site-footer">{{index .T "footer.disclaimer"}} <a href="/server/about?lang={{.Lang}}">{{index .T "nav.about"}}</a> · <a href="/server/privacy?lang={{.Lang}}">{{index .T "privacy.title"}}</a> · <a href="/server/terms?lang={{.Lang}}">{{index .T "terms.title"}}</a> · <a href="/server/contact?lang={{.Lang}}">{{index .T "contact.title"}}</a></footer><script src="/static/app.js?v={{.AssetStamp}}" defer></script></body></html>`))

func (s *Server) Handler() http.Handler {
	mux := chi.NewRouter()
	s.registerDebugRoutes(mux)
	mux.Get("/", s.home)
	mux.Get("/search", s.searchPage)
	mux.Post("/search", s.searchSubmit)
	mux.Get("/dictionaries", s.dictionariesPage)
	mux.Post("/dictionaries", s.dictionariesSubmit)
	mux.Get("/entry", s.entryPage)
	mux.Get("/dictionaries/{database}/source", s.sourcePage)
	mux.Get("/server/about", s.aboutPage)
	mux.Get("/server/help", s.helpPage)
	mux.Get("/server/privacy", s.privacyPage)
	mux.Get("/server/terms", s.termsPage)
	mux.Get("/server/contact", s.contactPage)
	mux.Post("/server/preferences", s.savePreferences)
	mux.Get("/api/"+apiVersion+"/dictionaries", s.apiDictionaries)
	mux.Get("/api/autodiscover", s.apiAutodiscover)
	mux.Get("/api/"+apiVersion+"/homepage", s.apiHomepage)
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
	mux.Get("/static/css/runtime.css", s.runtimeCSS)
	mux.HandleFunc("/service-worker.js", s.serviceWorker)
	return securityHeaders(pathSecurity(defaultLanguage(mux, s.currentLanguage)))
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
	locale := i18n.Resolve(r)
	data := s.homepage(locale.Messages, locale.Meta.Language)
	s.render(w, r, pageData{Page: "home", Title: "home.title", Homepage: data})
}

func (s *Server) apiHomepage(w http.ResponseWriter, r *http.Request) {
	locale := i18n.Resolve(r)
	data := s.homepage(locale.Messages, locale.Meta.Language)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": data})
}

func (s *Server) homepage(messages map[string]string, language string) homepageData {
	title := messages["homepage.title"]
	if title == "" {
		title = strings.ReplaceAll(messages["home.title"], "{project_name}", "dict")
	}
	description := messages["homepage.description"]
	if description == "" {
		description = messages["home.tagline"]
	}
	return homepageData{
		Title: title, Description: description,
		Actions:  []homepageAction{{ID: "search", Label: messages["homepage.actions.search.label"], URL: "/search?lang=" + url.QueryEscape(language)}},
		Sections: []homepageSection{},
	}
}

func (s *Server) searchPage(w http.ResponseWriter, r *http.Request) {
	term := strings.TrimSpace(r.URL.Query().Get("q"))
	if term == "" {
		term = strings.TrimSpace(r.URL.Query().Get("term"))
	}
	strategy := r.URL.Query().Get("strategy")
	if strategy == "" {
		strategy = "exact"
	}
	data := pageData{Page: "search", Title: "search.title", Term: term, Database: r.URL.Query().Get("database"), Strategy: strategy, Dictionaries: s.Catalog.Sources()}
	if term != "" {
		data.Entries, data.Error = s.lookup(r, data.Database, data.Strategy, term)
		if data.Error == "" && len(data.Entries) == 0 {
			data.Error = "error.no_match"
		}
	}
	s.render(w, r, data)
}

func (s *Server) searchSubmit(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}
	values := url.Values{}
	for _, key := range []string{"term", "database", "strategy", "lang"} {
		if value := strings.TrimSpace(r.FormValue(key)); value != "" {
			values.Set(key, value)
		}
	}
	http.Redirect(w, r, "/search?"+values.Encode(), http.StatusSeeOther)
}

func (s *Server) dictionariesPage(w http.ResponseWriter, r *http.Request) {
	language := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("language")))
	contentType := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("content_type")))
	sources := filterSources(s.Catalog.Sources(), language, contentType)
	s.render(w, r, pageData{Page: "dictionaries", Title: "dictionaries.title", Dictionaries: sources, LanguageFilter: language, ContentFilter: contentType})
}

func (s *Server) dictionariesSubmit(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}
	values := url.Values{}
	for _, key := range []string{"language", "content_type", "lang"} {
		if value := strings.TrimSpace(r.FormValue(key)); value != "" {
			values.Set(key, value)
		}
	}
	http.Redirect(w, r, "/dictionaries?"+values.Encode(), http.StatusSeeOther)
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
	submitID, err := newSubmitID()
	if err != nil {
		http.Error(w, "page rendering failed", http.StatusInternalServerError)
		return
	}
	data.SubmitID = submitID
	locale := i18n.Resolve(r)
	data.Lang = locale.Meta.Language
	data.Dir = locale.Meta.Direction
	data.T = locale.Messages
	settings := s.currentPageSettings()
	data.Theme, data.OfflineVariant = offlineVariant(r, data.Lang, settings.Theme)
	data.ThemeClass = data.Theme
	if data.ThemeClass == "" {
		data.ThemeClass = "auto"
	}
	data.NextTheme = nextTheme(data.Theme)
	data.CSRFToken = s.csrfToken(w, r)
	data.ReturnTo = r.URL.RequestURI()
	data.AssetStamp = buildAssetStamp(s.AssetStamp)
	data.RuntimeStamp = runtimeAssetStamp(settings, data.AssetStamp)
	if offlineEligible(data.Page) && !hasPrivateCookie(r) {
		w.Header().Set("X-Offline-Cache", "public")
		w.Header().Set("X-Offline-Variant", data.OfflineVariant)
		w.Header().Set("Vary", "Cookie, Accept-Language")
		w.Header().Set("Cache-Control", "no-store")
	}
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

func nextTheme(current string) string {
	switch current {
	case "dark":
		return "light"
	case "light":
		return "auto"
	default:
		return "dark"
	}
}

func (s *Server) csrfToken(w http.ResponseWriter, r *http.Request) string {
	cookieName := csrfCookieName(r)
	if cookie, err := r.Cookie(cookieName); err == nil && len(cookie.Value) == 64 {
		return cookie.Value
	}
	var tokenBytes [32]byte
	if _, err := rand.Read(tokenBytes[:]); err != nil {
		return ""
	}
	token := hex.EncodeToString(tokenBytes[:])
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: token, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: r.TLS != nil, MaxAge: 86400 * 365})
	return token
}

func (s *Server) savePreferences(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}
	if !sameRequestOrigin(r) {
		http.Error(w, "invalid request", http.StatusForbidden)
		return
	}
	cookie, err := r.Cookie(csrfCookieName(r))
	token := r.FormValue("csrf_token")
	if err != nil || len(cookie.Value) != len(token) || subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(token)) != 1 {
		http.Error(w, "invalid request", http.StatusForbidden)
		return
	}
	submitID := r.FormValue("submit_id")
	if !validSubmitID(submitID) {
		http.Error(w, "invalid submit id", http.StatusBadRequest)
		return
	}
	s.submitMu.Lock()
	defer s.submitMu.Unlock()
	now := time.Now()
	if s.submissions == nil {
		s.submissions = make(map[string]*list.Element)
	}
	for front := s.submissionOrder.Front(); front != nil; front = s.submissionOrder.Front() {
		entry := front.Value.(cachedSubmission)
		if now.Before(entry.result.expires) {
			break
		}
		delete(s.submissions, entry.id)
		s.submissionOrder.Remove(front)
	}
	if previous, ok := s.submissions[submitID]; ok {
		entry := previous.Value.(cachedSubmission)
		writePreferenceResult(w, r, entry.result)
		return
	}
	theme := r.FormValue("theme")
	if theme != "dark" && theme != "light" && theme != "auto" {
		http.Error(w, "invalid theme", http.StatusBadRequest)
		return
	}
	limit := s.currentPageSettings().SubmitCacheLimit
	if limit > 0 && len(s.submissions) >= limit {
		http.Error(w, "submission replay capacity reached", http.StatusServiceUnavailable)
		return
	}
	destination := r.FormValue("return_to")
	if !strings.HasPrefix(destination, "/") || strings.HasPrefix(destination, "//") || strings.ContainsAny(destination, "\\\r\n") {
		destination = "/"
	}
	result := submissionResult{theme: theme, destination: destination, expires: now.Add(10 * time.Minute)}
	entry := cachedSubmission{id: submitID, result: result}
	s.submissions[submitID] = s.submissionOrder.PushBack(entry)
	writePreferenceResult(w, r, result)
}

func writePreferenceResult(w http.ResponseWriter, r *http.Request, result submissionResult) {
	http.SetCookie(w, &http.Cookie{Name: "theme", Value: result.theme, Path: "/", SameSite: http.SameSiteLaxMode, Secure: r.TLS != nil, MaxAge: 86400 * 365})
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, result.destination, http.StatusSeeOther)
}

func newSubmitID() (string, error) {
	var value [32]byte
	if _, err := rand.Read(value[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(value[:]), nil
}

func validSubmitID(value string) bool {
	if len(value) != 64 {
		return false
	}
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == 32
}

func csrfCookieName(r *http.Request) string {
	if r.TLS != nil {
		return "__Host-theme_csrf"
	}
	return "theme_csrf"
}

func sameRequestOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		if referer, err := url.Parse(r.Header.Get("Referer")); err == nil {
			origin = referer.Scheme + "://" + referer.Host
		}
	}
	parsed, err := url.Parse(origin)
	return err == nil && (parsed.Scheme == "http" || parsed.Scheme == "https") && parsed.Host != "" && parsed.User == nil && parsed.Path == "" && parsed.RawQuery == "" && parsed.Fragment == "" && strings.EqualFold(parsed.Host, r.Host)
}

func (s *Server) serviceWorker(w http.ResponseWriter, r *http.Request) {
	contents, err := staticContent.Open("sw.js")
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer func() { _ = contents.Close() }()
	stamp := buildAssetStamp(s.AssetStamp)
	data, err := io.ReadAll(contents)
	if err != nil {
		http.Error(w, "service worker unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	_, _ = io.WriteString(w, strings.ReplaceAll(string(data), "__ASSET_STAMP__", stamp))
}

func buildAssetStamp(configured string) string {
	version, revision := "development", ""
	if configured != "" {
		version = configured
	}
	if buildInfo, ok := debug.ReadBuildInfo(); ok {
		if configured == "" && buildInfo.Main.Version != "" && buildInfo.Main.Version != "(devel)" {
			version = buildInfo.Main.Version
		}
		for _, setting := range buildInfo.Settings {
			if setting.Key == "vcs.revision" {
				revision = setting.Value
			}
		}
	}
	if len(revision) > 12 {
		revision = revision[:12]
	}
	stamp := version
	if configured == "" && revision != "" {
		stamp += "-" + revision
	}
	return strings.Map(func(character rune) rune {
		if character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z' || character >= '0' && character <= '9' || character == '.' || character == '_' || character == '-' {
			return character
		}
		return '-'
	}, stamp)
}

func offlineEligible(page string) bool {
	switch page {
	case "home", "entry", "source", "about", "help", "privacy", "terms", "contact":
		return true
	default:
		return false
	}
}

func hasPrivateCookie(r *http.Request) bool {
	for _, cookie := range r.Cookies() {
		name := strings.ToLower(cookie.Name)
		if strings.Contains(name, "owner_token") || strings.Contains(name, "session") || name == "sid" {
			return true
		}
	}
	return false
}

func offlineVariant(r *http.Request, language, defaultTheme string) (string, string) {
	theme := defaultTheme
	if theme != "dark" && theme != "light" && theme != "auto" {
		theme = "dark"
	}
	if cookie, err := r.Cookie("theme"); err == nil {
		switch cookie.Value {
		case "dark", "light", "auto":
			theme = cookie.Value
		}
	}
	consent := "none"
	if cookie, err := r.Cookie("cookie_consent"); err == nil && cookie.Value != "" {
		digest := sha256.Sum256([]byte(cookie.Value))
		consent = hex.EncodeToString(digest[:4])
	}
	variant := theme + "." + language + "." + consent
	if theme == "auto" {
		theme = ""
	}
	return theme, variant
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
	s.operatorTokenMu.RLock()
	reasons := append([]string(nil), s.healthDegradedReasons...)
	s.operatorTokenMu.RUnlock()
	response := map[string]any{"status": "healthy"}
	if len(reasons) > 0 {
		response["status"] = "degraded"
		response["degraded_reasons"] = reasons
	}
	writeJSON(w, http.StatusOK, response)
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
