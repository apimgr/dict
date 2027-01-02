package server

import (
	"context"
	"encoding/json"
	"fmt"
	"html/template"
	"io/fs"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/apimgr/dict/src/common/i18n"
	"github.com/apimgr/dict/src/common/markdown"
	"github.com/apimgr/dict/src/config"
	"github.com/apimgr/dict/src/dictd"
	"github.com/apimgr/dict/src/dictionary"
	"github.com/go-chi/chi/v5"
)

func (s *Server) Handler() http.Handler {
	router := chi.NewRouter()
	s.registerRoutes(router)
	router.MethodNotAllowed(s.methodNotAllowed(router))
	frontend := frontendContentNegotiation(pathSecurity(defaultLanguage(router, s.currentLanguage)))
	handler := apiContentNegotiation(s, frontend)
	handler = s.responseCacheMiddleware(handler)
	handler = s.geoIPMiddleware(handler)
	handler = s.rateLimitMiddleware(handler)
	handler = s.requestLimitsMiddleware(handler)
	handler = s.ipBlockMiddleware(handler)
	handler = s.privacySignalMiddleware(handler)
	handler = corsMiddleware(s, router, handler)
	handler = securityHeaders(s, handler)
	handler = recoverRequests(handler)
	handler = serverContext(s, handler)
	handler = s.inFlightSubmissionMiddleware(handler)
	handler = s.requestStats(handler)
	handler = s.requestID(handler)
	handler = s.buildStampMiddleware(handler)
	handler = s.canonicalSlashRedirect(handler)
	return s.mountBasePath(handler)
}

func (s *Server) canonicalSlashRedirect(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" || !strings.HasSuffix(r.URL.Path, "/") {
			next.ServeHTTP(w, r)
			return
		}
		path := strings.TrimRight(r.URL.Path, "/")
		location := prefixURLPath(s.requestBasePath(r), path)
		if r.URL.RawQuery != "" {
			location += "?" + r.URL.RawQuery
		}
		http.Redirect(w, r, location, http.StatusMovedPermanently)
	})
}

func (s *Server) methodNotAllowed(router chi.Router) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var matched *Route
		for _, route := range s.currentRouteRegistry().Routes() {
			if router.Match(chi.NewRouteContext(), route.Method, r.URL.Path) {
				copy := route
				matched = &copy
				break
			}
		}
		if strings.HasPrefix(r.URL.Path, "/server/tor/") || strings.HasPrefix(r.URL.Path, "/server/i2p/") ||
			matched == nil || matched.Internal || matched.Auth == "service" || matched.Auth == "operator" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Allow", strings.Join(allowedRouteMethods(router, r.URL.Path), ", "))
		if matched.Kind == "api" || isAPIPath(r.URL.Path) {
			apiError(w, r, http.StatusMethodNotAllowed, "error.method_not_allowed")
			return
		}
		s.renderFrontendError(w, r, "error.method_not_allowed", http.StatusMethodNotAllowed)
	}
}

type pageServerContextKey struct{}

func serverContext(server *Server, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), pageServerContextKey{}, server)))
	})
}

func serverFromRequest(r *http.Request) *Server {
	if r == nil {
		return nil
	}
	server, _ := r.Context().Value(pageServerContextKey{}).(*Server)
	return server
}

func isAPIPath(path string) bool {
	return strings.HasPrefix(path, "/api/") || path == "/mcp" || strings.HasPrefix(path, "/mcp/") || strings.HasPrefix(path, "/server/auth/")
}

func isHealthRequest(path string) bool {
	path = strings.TrimSuffix(path, ".txt")
	return path == "/healthz" || path == "/api/healthz" || path == "/server/healthz" || strings.HasSuffix(path, "/server/healthz")
}

func allowedRouteMethods(router chi.Routes, path string) []string {
	if router == nil {
		return nil
	}
	methods := []string{http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions}
	matched := make([]string, 0, len(methods))
	for _, method := range methods {
		if router.Match(chi.NewRouteContext(), method, path) {
			matched = append(matched, method)
		}
	}
	return matched
}

func (s *Server) renderFrontendError(w http.ResponseWriter, r *http.Request, key string, status int) {
	message := i18n.Resolve(r).Messages[key]
	if message == "" {
		message = http.StatusText(status)
	}
	data := pageData{
		Page: "error", Title: "error.title", StatusCode: status,
		StatusText: http.StatusText(status), Error: message,
		ErrorReturnURL: s.BuildURL(r, "/"),
	}
	s.render(w, r, data)
}

func defaultLanguage(next http.Handler, language func() string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		configured := strings.TrimSpace(language())
		if configured != "" && r.URL.Query().Get("lang") == "" && r.Header.Get("Accept-Language") == "" {
			if _, err := r.Cookie("lang"); err != nil {
				r.Header.Set("Accept-Language", configured)
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) SetDefaultLanguage(language string) {
	s.languageMu.Lock()
	s.language = strings.TrimSpace(language)
	s.languageMu.Unlock()
}

func (s *Server) SetPageSettings(settings PageSettings) {
	s.pagesMu.Lock()
	s.Pages = settings
	s.pagesMu.Unlock()
	s.responseCacheGeneration.Add(1)
}

func (s *Server) currentPageSettings() PageSettings {
	s.pagesMu.RLock()
	settings := s.Pages
	s.pagesMu.RUnlock()
	if settings.SEOFeedMaxItems < 1 || settings.SEOFeedMaxItems > 200 {
		settings.SEOFeedMaxItems = 50
	}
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
	name := s.AppName
	if name == "" {
		name = "dict"
	}
	title := strings.ReplaceAll(locale.Messages["home.title"], "{project_name}", name)
	description := strings.ReplaceAll(locale.Messages["home.tagline"], "{project_name}", name)
	data := homepageData{
		Title: title, Description: description,
		Actions: []homepageAction{{
			ID: "search", Label: locale.Messages["homepage.actions.search.label"],
			URL: "/search?lang=" + url.QueryEscape(locale.Meta.Language), Primary: true,
		}},
	}
	s.render(w, r, pageData{Page: "home", Title: "home.title", Homepage: data})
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
	strategy, validStrategy := dictd.NormalizeMatchingStrategy(strategy)
	databaseName := strings.TrimSpace(r.URL.Query().Get("database"))
	page, limit, start, end, validPagination := parsePagination(r)
	data := pageData{
		Page: "search", Title: "search.title", Term: term,
		Database: databaseName, Strategy: strategy,
	}
	if s.Catalog != nil {
		data.Dictionaries = s.Catalog.Sources()
	}
	if len(term) > 256 {
		data.Error = "error.term_too_long"
	} else if !validStrategy {
		data.Error = "error.invalid_matching"
	} else if !validPagination {
		data.Error = "error.invalid_pagination"
	} else if term != "" {
		if databaseName != "" {
			selected := s.selected(databaseName)
			if len(selected) == 0 {
				data.Error = "error.unknown_database"
			} else {
				data.Database = selected[0].Name()
			}
		}
		if data.Error == "" {
			entries, message := s.lookup(r, data.Database, data.Strategy, term)
			data.Error = message
			if message == "" {
				data.ResultPage = page
				data.ResultLimit = limit
				data.ResultTotal = len(entries)
				data.ResultPages = (len(entries) + limit - 1) / limit
				if page > 1 {
					data.ResultPrevious = page - 1
				}
				if page < data.ResultPages {
					data.ResultNext = page + 1
				}
				data.ResultPageLinks, data.ResultLeadingGap, data.ResultTrailingGap = paginationWindow(page, data.ResultPages)
				data.Entries = pageItems(entries, start, end)
				data.NoResults = len(entries) == 0
			}
		}
	}
	s.render(w, r, data)
}

func (s *Server) dictionariesPage(w http.ResponseWriter, r *http.Request) {
	language := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("language")))
	contentType := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("content_type")))
	var sources []dictionary.Source
	if s.Catalog != nil {
		sources = filterSources(s.Catalog.Sources(), language, contentType)
	}
	s.render(w, r, pageData{Page: "dictionaries", Title: "dictionaries.title", Dictionaries: sources, LanguageFilter: language, ContentFilter: contentType})
}

func filterSources(sources []dictionary.Source, language, contentType string) []dictionary.Source {
	filtered := make([]dictionary.Source, 0, len(sources))
	for _, source := range sources {
		languageMatch, contentTypeMatch := language == "", contentType == ""
		for _, value := range source.Languages {
			languageMatch = languageMatch || strings.EqualFold(value, language)
		}
		for _, value := range source.ContentTypes {
			contentTypeMatch = contentTypeMatch || strings.EqualFold(value, contentType)
		}
		if languageMatch && contentTypeMatch {
			filtered = append(filtered, source)
		}
	}
	return filtered
}

func (s *Server) entryPage(w http.ResponseWriter, r *http.Request) {
	databaseName, term := strings.TrimSpace(r.URL.Query().Get("database")), strings.TrimSpace(r.URL.Query().Get("headword"))
	if databaseName == "" || term == "" {
		s.render(w, r, pageData{Page: "entry", Title: "entry.title", Database: databaseName, Term: term, Error: "error.entry_required"})
		return
	}
	entries, message := s.lookup(r, databaseName, "exact", term)
	data := pageData{Page: "entry", Title: "entry.title", Database: databaseName, Term: term, Entries: entries, ResultTotal: len(entries), Error: message, NoResults: message == "" && len(entries) == 0}
	if len(entries) > 0 && s.Catalog != nil {
		data.Source, _ = s.Catalog.Source(entries[0].Source)
		data.Database = entries[0].Database
	}
	s.render(w, r, data)
}

func (s *Server) sourcePage(w http.ResponseWriter, r *http.Request) {
	if s.Catalog == nil {
		http.NotFound(w, r)
		return
	}
	source, found := s.Catalog.Source(chi.URLParam(r, "database"))
	if !found {
		s.renderFrontendError(w, r, "error.unknown_page", http.StatusNotFound)
		return
	}
	s.render(w, r, pageData{Page: "source", Title: "source.title", Source: source})
}

func (s *Server) contactPage(w http.ResponseWriter, r *http.Request) {
	if s.currentPageSettings().ContactDisabled {
		s.renderFrontendError(w, r, "error.unknown_page", http.StatusNotFound)
		return
	}
	if view, err := s.contactFormViewForRequest(r); err == nil {
		s.render(w, r, pageData{Page: "contact", Title: "contact.title", Pages: s.currentPageSettings(), ContactForm: view})
		return
	}
	s.render(w, r, pageData{Page: "contact", Title: "contact.title", Pages: s.currentPageSettings()})
}

func (s *Server) lookup(r *http.Request, databaseName, strategy, term string) ([]lookupEntry, string) {
	if strings.TrimSpace(term) == "" {
		return nil, "error.term_required"
	}
	if len(term) > 256 {
		return nil, "error.term_too_long"
	}
	if databaseName == "" {
		databaseName = "*"
	}
	if strategy == "" {
		strategy = "exact"
	}
	strategy, valid := dictd.NormalizeMatchingStrategy(strategy)
	if !valid {
		return nil, "error.invalid_matching"
	}
	selected := s.selected(databaseName)
	if len(selected) == 0 {
		return nil, "error.unknown_database"
	}
	entries := make([]lookupEntry, 0)
	for _, db := range selected {
		words, err := db.Match(r.Context(), strategy, term)
		if err != nil {
			return nil, "error.invalid_matching"
		}
		for _, word := range words {
			definitions, err := db.Define(r.Context(), word)
			if err != nil {
				return nil, "error.unavailable"
			}
			source, _ := s.Catalog.Source(db.Name())
			for _, definition := range definitions {
				entries = append(entries, lookupEntry{Database: db.Name(), Word: definition.Word, Text: definition.Text, Source: source.Key, License: source.License, Attribution: source.Attribution})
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
	status := data.StatusCode
	defer func() {
		if recovered := recover(); recovered != nil {
			log.Printf("ERROR: public page render panic: %v\n%s", recovered, debug.Stack())
			writePageFallbackError(w, r, status)
		}
	}()
	locale := i18n.ResolveWithDefault(r, s.currentLanguage())
	data.ContainerClass = pageContainerClass(data.Page)
	data.Lang = locale.Meta.Language
	data.Dir = locale.Meta.Direction
	data.T = locale.Messages
	preferredLanguage := strings.TrimSpace(r.URL.Query().Get("lang"))
	if preferredLanguage == "" {
		if cookie, err := r.Cookie("lang"); err == nil {
			preferredLanguage = strings.TrimSpace(cookie.Value)
		}
	}
	automaticLanguage := preferredLanguage == ""
	automaticLabel := strings.ReplaceAll(locale.Messages["preferences.language.automatic"], "{language}", locale.Meta.NativeName)
	data.LanguageOptions = append(data.LanguageOptions, languageOption{NativeName: automaticLabel, Tag: locale.Meta.Language, Selected: automaticLanguage})
	for _, supported := range i18n.Supported() {
		data.LanguageOptions = append(data.LanguageOptions, languageOption{
			Code: supported.Language, NativeName: supported.NativeName, Tag: supported.Language,
			Selected: strings.EqualFold(preferredLanguage, supported.Language),
		})
	}
	data.Pages = s.currentPageSettings()
	data.TextBrowser = isTextBrowser(r)
	data.OpenAPIOperations = s.openAPIOperationSummaries(locale.Meta.Language)
	data.Theme, data.OfflineVariant = offlineVariant(r, data.Lang, data.Pages.Theme)
	data.ThemeClass = data.Theme
	if data.ThemeClass == "" {
		data.ThemeClass = "auto"
	}
	data.NextTheme = nextTheme(data.Theme)
	data.CSRFToken = s.csrfToken(w, r)
	data.ReturnTo = r.URL.RequestURI()
	data.AssetStamp = buildAssetStamp(s.AssetStamp)
	data.RuntimeStamp = runtimeAssetStamp(data.Pages, data.AssetStamp)
	data.BaseURL = s.requestBasePath(r)
	data.Version = s.Version
	data.AppName = s.AppName
	data.MetaDescription = s.AppDescription
	s.databaseHealthMu.RLock()
	data.TorEnabled = s.torHealth.Enabled
	data.TorRunning = s.torHealth.Running
	if data.TorRunning {
		data.OnionAddress = strings.TrimSpace(s.torHealth.Hostname)
	}
	data.I2PEnabled = s.i2pHealth.Enabled
	data.I2PRunning = s.i2pHealth.Running
	data.I2PExpose = s.i2pExpose
	if data.I2PRunning && data.I2PExpose {
		data.I2PAddress = strings.TrimSpace(s.i2pHealth.Hostname)
	}
	s.databaseHealthMu.RUnlock()
	if data.AppName == "" {
		data.AppName = "dict"
	}
	settings := data.Pages
	data.LanguageName = locale.Meta.NativeName
	data.MetaDescription = localizedBrandingValue(s.AppDescription, settings.SEODescriptionByLanguage, data.Lang, "en")
	if description := strings.TrimSpace(settings.SEODescription); description != "" {
		data.MetaDescription = description
	}
	if strings.TrimSpace(data.MetaDescription) == "" {
		data.MetaDescription = locale.Messages["home.tagline"]
	}
	separator := settings.SEOTitleSeparator
	if separator == "" {
		separator = " - "
	}
	pageTitle := locale.Messages[data.Title]
	if pageTitle == "" {
		pageTitle = data.Title
	}
	brandTitle := localizedBrandingValue(settings.BrandingTagline, settings.BrandingTaglineByLanguage, data.Lang, "en")
	if strings.TrimSpace(brandTitle) == "" {
		brandTitle = data.AppName
	}
	data.MetaTitle = pageTitle + separator + brandTitle
	if len(settings.SEOKeywords) > 0 {
		data.MetaKeywords = strings.Join(settings.SEOKeywords, ", ")
	}
	data.MetaAuthor = strings.TrimSpace(settings.SEOAuthor)
	data.CanonicalURL = s.BuildURL(r, r.URL.Path)
	if strings.TrimSpace(settings.SEOCanonical) != "" {
		if canonical, err := url.Parse(strings.TrimSpace(settings.SEOCanonical)); err == nil && canonical.IsAbs() && canonical.Host != "" {
			canonical.Path = strings.TrimRight(canonical.Path, "/") + prefixURLPath(data.BaseURL, r.URL.Path)
			canonical.RawPath = ""
			data.CanonicalURL = canonical.String()
		}
	}
	data.Robots = "index,follow"
	if settings.SEOForceNoIndex || data.Page == "contact" || data.Page == "preferences" || data.Page == "mcp-help" || data.Page == "csrf-error" {
		data.Robots = "noindex,nofollow"
	}
	data.OpenGraphEnabled = settings.SEOOpenGraphEnabled
	data.TwitterEnabled = settings.SEOTwitterEnabled
	data.OGType = settings.SEOOpenGraphType
	if data.OGType == "" {
		data.OGType = "website"
	}
	data.OGSiteName = settings.SEOOpenGraphSiteName
	if data.OGSiteName == "" {
		data.OGSiteName = data.AppName
	}
	data.TwitterCard = settings.SEOTwitterCard
	if data.TwitterCard == "" {
		data.TwitterCard = "summary_large_image"
	}
	data.TwitterSite = settings.SEOTwitterHandle
	data.TwitterCreator = settings.SEOTwitterCreator
	if image, ok := s.resolvedOGImageURL(r); ok {
		data.OGImage = image
	}
	if strings.TrimSpace(settings.BrandingLogo) != "" {
		data.BrandingLogoURL = prefixURLPath(data.BaseURL, "/static/branding/logo/200w")
	}
	data.BrandingFaviconURL = s.BuildURL(r, "/static/branding/favicon/180")
	data.BrandingFaviconType = "image/png"
	data.HeaderContent = s.operatorHTML(r, "header")
	data.FooterContent = s.operatorHTML(r, "footer")
	trackingHTML, trackingNoscript := s.trackingMarkup(r, data.BaseURL)
	data.TrackingHTML = template.HTML(trackingHTML)
	data.TrackingNoscript = template.HTML(trackingNoscript)
	data.OpenAPISpecURL = s.BuildURL(r, "/api/"+apiVersion+"/server/swagger")
	data.GraphQLEndpointURL = s.BuildURL(r, "/api/"+apiVersion+"/server/graphql")
	if data.Source.Key != "" {
		data.SourceArchiveURL = s.BuildURL(r, "/api/"+apiVersion+"/sources/"+url.PathEscape(data.Source.Key)+"/archive")
	}
	_, data.HasConsentCookie = decodeCookieConsent(r)
	data.ConsentShowUntilAcknowledged = settings.ConsentShowUntilAcknowledged
	data.ConsentMessage = localizedConsentText(settings.ConsentMessage, "privacy.consent.message", locale.Messages)
	if settings.DataSold {
		data.ConsentMessage = localizedConsentText(settings.ConsentMessageIfSold, "privacy.consent.message_sold", locale.Messages)
	}
	data.PolicyURL = settings.ConsentPolicyURL
	if strings.TrimSpace(data.PolicyURL) == "" {
		data.PolicyURL = "/server/privacy"
	}
	data.PolicyText = localizedConsentText(settings.ConsentPolicyText, "privacy.consent.policy_label", locale.Messages)
	data.DeclineText = localizedConsentText(settings.ConsentButtonsDecline, "privacy.consent.decline", locale.Messages)
	data.AcceptText = localizedConsentText(settings.ConsentButtonsAccept, "privacy.consent.accept", locale.Messages)
	data.ShowPreferences = settings.ConsentShowPreferences
	data.PreferencesText = localizedConsentText(settings.ConsentPreferencesText, "privacy.consent.preferences", locale.Messages)
	data.HasBannerDock = data.ConsentShowUntilAcknowledged && !data.HasConsentCookie && data.Page != "preferences"
	data.ConsentRequired = r.URL.Query().Get("consent_required") == "1"
	privacySignal := s.privacySignalForRequest(r)
	data.CCPAOptOut = privacySignal.gpcOptOut || cookieCCPAOptOut(r)
	data.PrivacySignal = privacySignal.notice()
	if data.PrivacySignal != "" {
		data.PrivacySignalMessage = locale.Messages["privacy.signal.notice"]
		if data.PrivacySignalMessage == "" {
			data.PrivacySignalMessage = "Privacy signal received:"
		}
	}
	if structured, err := json.Marshal(map[string]string{"@context": "https://schema.org", "@type": "WebSite", "name": data.AppName, "description": data.MetaDescription, "url": data.CanonicalURL}); err == nil {
		data.StructuredData = template.JS(structured)
	}
	data.ExtraMeta = s.seoExtraMeta(settings)
	data.VerificationMeta = s.seoVerificationMeta(settings)
	if data.BuildDate == "" {
		if epoch := parseBuildEpoch(s.BuildEpoch); epoch > 0 {
			data.BuildDate = s.requestDisplayTime(r, time.Unix(epoch, 0).UTC().Format(time.RFC3339), locale.Meta.Language)
		}
	}
	if data.Title == "" {
		data.Title = data.Page + ".title"
	}
	if data.Title == ".title" {
		data.Title = "home.title"
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if w.Header().Get("Cache-Control") == "" {
		w.Header().Set("Cache-Control", "no-store")
	}
	if data.Page == "preferences" || data.Page == "contact" || data.PrivacySignal != "" {
		w.Header().Set("Cache-Control", "private, no-store")
	}
	if offlineEligible(data.Page) && r.Method == http.MethodGet && !hasOwnerTokenCookie(r) {
		w.Header().Set("X-Offline-Cache", "public")
		w.Header().Set("X-Offline-Variant", data.OfflineVariant)
		w.Header().Add("Vary", "Cookie")
		w.Header().Add("Vary", "Accept-Language")
	}
	s.setConsentedLanguageCookie(w, r, locale.Meta.Language)
	if data.Robots == "noindex,nofollow" {
		w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	}
	var rendered strings.Builder
	if err := pageTemplate.Execute(&rendered, data); err != nil {
		log.Printf("ERROR: render public page %q: %v", data.Page, err)
		writePageFallbackError(w, r, status)
		return
	}
	body := insertOperatorHeader(rendered.String(), data.HeaderContent)
	if data.StatusCode > 0 {
		w.WriteHeader(data.StatusCode)
	}
	_, _ = w.Write([]byte(body))
}

func writePageFallbackError(w http.ResponseWriter, r *http.Request, status int) {
	if status < http.StatusBadRequest {
		status = http.StatusInternalServerError
	}
	w.Header().Set("Cache-Control", "no-store")
	if isAPIPath(r.URL.Path) || strings.Contains(r.Header.Get("Accept"), "application/json") {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(status)
		_, _ = fmt.Fprintf(w, "{\"ok\":false,\"error\":\"SERVER_ERROR\",\"message\":%q}\n", http.StatusText(status))
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w, "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>%d %s</title></head><body><main><h1>%d %s</h1><p><a href=\"/\">Home</a></p></main></body></html>", status, http.StatusText(status), status, http.StatusText(status))
}

func pageContainerClass(page string) string {
	switch page {
	case "home", "search", "dictionaries", "entry":
		return "container-lg"
	case "owner-tokens":
		return "container-sm"
	case "source", "health":
		return ""
	default:
		return "container-md"
	}
}

func localizedConsentText(value, key string, messages map[string]string) string {
	if value = strings.TrimSpace(value); value != "" {
		return value
	}
	return messages[key]
}

func cookieCCPAOptOut(r *http.Request) bool {
	cookie, err := r.Cookie("ccpa_opt_out")
	if err != nil {
		return false
	}
	value, err := config.ParseBool(cookie.Value, false)
	return err == nil && value
}

func hasOwnerTokenCookie(r *http.Request) bool {
	if ownerTokenCookieCredential(r) != "" {
		return true
	}
	for _, cookie := range r.Cookies() {
		if strings.HasPrefix(cookie.Name, "dict_owner_token_") {
			return true
		}
	}
	return false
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

func (s *Server) requestDisplayTime(r *http.Request, value, language string) string {
	parsed, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return value
	}
	zone := s.requestTimeZone(r)
	requestHost := strings.TrimSpace(s.resolveRequestURL(r).fqdn)
	overlayAddress := strings.TrimSpace(s.overlayAddressForRequest(r))
	if overlayAddress != "" && strings.EqualFold(requestHost, overlayAddress) {
		zone = time.UTC
	}
	return i18n.FormatTimeInZone(parsed, language, zone)
}

func offlineVariant(r *http.Request, language, defaultTheme string) (string, string) {
	theme := defaultTheme
	if theme != "dark" && theme != "light" && theme != "auto" {
		theme = "dark"
	}
	if cookie, err := r.Cookie("theme"); err == nil && (cookie.Value == "dark" || cookie.Value == "light" || cookie.Value == "auto") {
		theme = cookie.Value
	}
	class := theme
	if theme == "auto" {
		class = ""
	}
	consent, hasConsent := decodeCookieConsent(r)
	preferences := "p0"
	if hasConsent && consent.Preferences {
		preferences = "p1"
	}
	analytics := "a0"
	if hasConsent && consent.Analytics {
		analytics = "a1"
	}
	return class, theme + "." + language + "." + preferences + analytics
}

func (s *Server) setConsentedLanguageCookie(w http.ResponseWriter, r *http.Request, language string) {
	if r.Method != http.MethodGet || !r.URL.Query().Has("lang") || !s.currentPageSettings().PreferencesCookiesEnabled || s.privacySignalForRequest(r).optOut() {
		return
	}
	consent, ok := decodeCookieConsent(r)
	if !ok || !consent.Preferences {
		return
	}
	language, ok = canonicalPreferenceLanguage(language)
	if !ok {
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: "lang", Value: language, Path: prefixURLPath(s.requestBasePath(r), "/"),
		MaxAge: 31536000, HttpOnly: true, Secure: s.ownerCookieSecure(r), SameSite: http.SameSiteLaxMode,
	})
}

func buildAssetStamp(configured string) string {
	configured = strings.TrimSpace(configured)
	if configured == "" {
		return "development"
	}
	return strings.Map(func(character rune) rune {
		if character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z' || character >= '0' && character <= '9' || character == '.' || character == '_' || character == '-' {
			return character
		}
		return '-'
	}, configured)
}

func (s *Server) seoExtraMeta(settings PageSettings) template.HTML {
	reserved := map[string]struct{}{
		"charset": {}, "viewport": {}, "description": {}, "author": {}, "robots": {},
		"keywords": {}, "theme-color": {}, "referrer": {},
	}
	keys := make([]string, 0, len(settings.SEOExtraMeta))
	for key := range settings.SEOExtraMeta {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var output strings.Builder
	for _, key := range keys {
		name := strings.ToLower(strings.TrimSpace(key))
		value := strings.TrimSpace(settings.SEOExtraMeta[key])
		if !seoMetaNamePattern.MatchString(name) || value == "" {
			continue
		}
		if _, exists := reserved[name]; exists {
			continue
		}
		output.WriteString(`<meta name="` + template.HTMLEscapeString(name) + `" content="` + template.HTMLEscapeString(value) + `">`)
	}
	return template.HTML(output.String())
}

func (s *Server) seoVerificationMeta(settings PageSettings) template.HTML {
	providers := []struct {
		key      string
		name     string
		property string
		pattern  *regexp.Regexp
	}{
		{key: "google", name: "google-site-verification", pattern: regexp.MustCompile(`^[A-Za-z0-9_-]+$`)},
		{key: "bing", name: "msvalidate.01", pattern: regexp.MustCompile(`^[A-Fa-f0-9]+$`)},
		{key: "yandex", name: "yandex-verification", pattern: regexp.MustCompile(`^[A-Za-z0-9_-]+$`)},
		{key: "facebook", property: "fb:domain_verification", pattern: regexp.MustCompile(`^[A-Za-z0-9_-]+$`)},
	}
	var output strings.Builder
	for _, provider := range providers {
		value := strings.TrimSpace(settings.SEOVerification[provider.key])
		if value == "" || !provider.pattern.MatchString(value) {
			continue
		}
		attribute := "name"
		key := provider.name
		if key == "" {
			attribute, key = "property", provider.property
		}
		output.WriteString(`<meta ` + attribute + `="` + key + `" content="` + template.HTMLEscapeString(value) + `">`)
	}
	for _, tag := range settings.SEOVerificationCustom {
		name := strings.ToLower(strings.TrimSpace(tag.Name))
		property := strings.ToLower(strings.TrimSpace(tag.Property))
		content := strings.TrimSpace(tag.Content)
		if content == "" || name != "" && !seoMetaNamePattern.MatchString(name) || property != "" && !seoVerificationMetaPattern.MatchString(property) || (name == "") == (property == "") {
			continue
		}
		if name != "" {
			output.WriteString(`<meta name="` + name + `" content="` + template.HTMLEscapeString(content) + `">`)
		} else {
			output.WriteString(`<meta property="` + property + `" content="` + template.HTMLEscapeString(content) + `">`)
		}
	}
	return template.HTML(output.String())
}

func (s *Server) requestBasePath(r *http.Request) string {
	if r == nil || r.URL == nil {
		return ""
	}
	return s.resolveRequestURL(r).baseURL
}

func (s *Server) serviceWorker(w http.ResponseWriter, r *http.Request) {
	contents, err := fs.ReadFile(staticContent, "sw.js")
	if err != nil {
		http.NotFound(w, r)
		return
	}
	stamp := buildAssetStamp(s.AssetStamp)
	etag := `"` + stamp + `"`
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("ETag", etag)
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	_, _ = w.Write([]byte(strings.ReplaceAll(string(contents), "__ASSET_STAMP__", buildAssetStamp(s.AssetStamp))))
}

func isHeadRequest(r *http.Request) bool {
	return r != nil && r.Method == http.MethodHead
}

func renderMCPMarkdown(source string) (template.HTML, error) {
	rendered, err := markdown.Render(source)
	if err != nil {
		return "", err
	}
	return template.HTML(rendered), nil
}

func (s *Server) resolvedMCPHelpURL(r *http.Request) string {
	return s.BuildURL(r, "/api/"+apiVersion+"/server/mcp")
}

func publicDictionary(source dictionary.Source) dictionaryResponse {
	return dictionaryResponse{
		Key: source.Key, Name: source.Name, Description: source.Description,
		Languages: source.Languages, ContentTypes: source.ContentTypes,
		Publisher: source.Publisher, Attribution: source.Attribution,
		Version: source.Version, License: source.License, LicenseURL: source.LicenseURL,
		Origin: source.Origin, Retrieved: source.Retrieved, Modifications: source.Modifications,
		ArchiveURL: "/api/v1/sources/" + url.PathEscape(source.Key) + "/archive",
	}
}

func (s *Server) homepage(messages map[string]string, language string) homepageData {
	return homepageData{
		Title: messages["homepage.title"], Description: messages["homepage.description"],
		Actions: []homepageAction{{
			ID: "search", Label: messages["homepage.actions.search.label"],
			URL: "/search?lang=" + url.QueryEscape(language), Primary: true,
		}},
		Stats: []homepageStat{}, Sections: []homepageSection{},
	}
}

func (s *Server) apiHomepage(w http.ResponseWriter, r *http.Request) {
	locale := i18n.ResolveWithDefault(r, s.currentLanguage())
	writeJSON(w, http.StatusOK, homepageResponse{OK: true, Data: s.homepage(locale.Messages, locale.Meta.Language)})
}

func (s *Server) healthPage(w http.ResponseWriter, r *http.Request) {
	if preferredFrontendHealthFormat(r) != "html" {
		if preferredFrontendHealthFormat(r) == "text" {
			s.writeFrontendHealthText(w, r)
			return
		}
		s.healthAPI(w, r)
		return
	}
	locale := i18n.ResolveWithDefault(r, s.currentLanguage())
	response := s.healthSnapshot(r)
	settings := s.currentPageSettings()
	requestHost := s.resolveRequestURL(r).fqdn
	appName := s.AppName
	if appName == "" {
		appName = "dict"
	}
	metaTitle := locale.Messages["health.title"]
	if metaTitle == "" {
		metaTitle = "Health status"
	}
	metaTitle += " - " + appName
	metaDescription := localizedBrandingValue(s.AppDescription, settings.SEODescriptionByLanguage, locale.Meta.Language, "en")
	if strings.TrimSpace(settings.SEODescription) != "" {
		metaDescription = settings.SEODescription
	}
	if strings.TrimSpace(metaDescription) == "" {
		metaDescription = locale.Messages["home.tagline"]
	}
	canonicalURL := s.BuildURL(r, "/server/healthz")
	ogImage, _ := s.resolvedOGImageURL(r)
	ogSiteName := strings.TrimSpace(settings.SEOOpenGraphSiteName)
	if ogSiteName == "" {
		ogSiteName = appName
	}
	ogType := settings.SEOOpenGraphType
	if ogType == "" {
		ogType = "website"
	}
	twitterCard := settings.SEOTwitterCard
	if twitterCard == "" {
		twitterCard = "summary_large_image"
	}
	structuredData, _ := json.Marshal(map[string]string{
		"@context": "https://schema.org", "@type": "WebPage", "name": metaTitle,
		"description": metaDescription, "url": canonicalURL,
	})
	consentMessage := localizedConsentText(settings.ConsentMessage, "privacy.consent.message", locale.Messages)
	if settings.DataSold {
		consentMessage = localizedConsentText(settings.ConsentMessageIfSold, "privacy.consent.message_sold", locale.Messages)
	}
	policyURL := strings.TrimSpace(settings.ConsentPolicyURL)
	if policyURL == "" {
		policyURL = "/server/privacy"
	}
	data := healthPageData{
		Response: response, AppName: appName, Messages: locale.Messages, Lang: locale.Meta.Language, Dir: locale.Meta.Direction, LanguageName: locale.Meta.NativeName,
		ThemeClass: healthThemeClass(r, settings.Theme), BaseURL: s.requestBasePath(r),
		MetaTitle: metaTitle, MetaDescription: metaDescription, Robots: "noindex, nofollow",
		MetaKeywords: strings.Join(settings.SEOKeywords, ", "), MetaAuthor: settings.SEOAuthor,
		StructuredData: template.JS(structuredData), ExtraMeta: s.seoExtraMeta(settings), VerificationMeta: s.seoVerificationMeta(settings),
		CanonicalURL: canonicalURL, OpenGraphEnabled: settings.SEOOpenGraphEnabled,
		OGImage: ogImage, OGType: ogType, OGSiteName: ogSiteName,
		TwitterEnabled: settings.SEOTwitterEnabled, AssetStamp: buildAssetStamp(s.AssetStamp),
		TwitterCard: twitterCard, TwitterSite: settings.SEOTwitterHandle, TwitterCreator: settings.SEOTwitterCreator,
		RuntimeStamp: runtimeAssetStamp(settings, s.AssetStamp), RequestHost: requestHost,
		OverlayAddress: s.overlayAddressForRequest(r), StatusClass: healthStatusClass(response.Status),
		StatusIcon: healthStatusIcon(response.Status), StatusLabel: locale.Messages["health.status."+response.Status],
		BuildDateHuman: s.requestDisplayTime(r, response.Build.Date, locale.Meta.Language),
		UptimeHuman:    humanUptime(response.UptimeDuration, locale.Meta.Language), ModeLabel: locale.Messages["health.mode."+response.Mode],
		CheckedHuman: s.requestDisplayTime(r, response.Timestamp, locale.Meta.Language), ReturnTo: s.BuildURL(r, "/server/healthz"),
		FooterContent: s.operatorHTML(r, "footer"), FooterBuildDate: s.requestDisplayTime(r, response.Build.Date, locale.Meta.Language),
		ToastDuration: settings.ToastDuration, ToastWarning: settings.ToastWarning, NextTheme: nextTheme(healthThemeClass(r, settings.Theme)),
		CSRFToken:                    s.csrfToken(w, r),
		ConsentShowUntilAcknowledged: settings.ConsentShowUntilAcknowledged,
		ConsentMessage:               consentMessage,
		PolicyURL:                    policyURL, PolicyText: localizedConsentText(settings.ConsentPolicyText, "privacy.consent.policy_label", locale.Messages),
		DeclineText:     localizedConsentText(settings.ConsentButtonsDecline, "privacy.consent.decline", locale.Messages),
		AcceptText:      localizedConsentText(settings.ConsentButtonsAccept, "privacy.consent.accept", locale.Messages),
		ShowPreferences: settings.ConsentShowPreferences,
		PreferencesText: localizedConsentText(settings.ConsentPreferencesText, "privacy.consent.preferences", locale.Messages),
	}
	_, data.HasConsentCookie = decodeCookieConsent(r)
	data.HasBannerDock = data.ConsentShowUntilAcknowledged && !data.HasConsentCookie
	for name, status := range response.Checks {
		data.Checks = append(data.Checks, healthPageCheck{Name: name, Status: string(status), StatusClass: healthStatusClass(string(status)), StatusIcon: healthStatusIcon(string(status))})
	}
	sort.Slice(data.Checks, func(i, j int) bool { return data.Checks[i].Name < data.Checks[j].Name })
	data.Stats = []string{formatUint(response.Stats.RequestsTotal), formatUint(response.Stats.Requests24h), formatUint(response.Stats.ActiveConnections)}
	data.Features = healthPageFeatures(response.Features, locale.Messages)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	s.setConsentedLanguageCookie(w, r, locale.Meta.Language)
	if settings.SEOForceNoIndex {
		w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	}
	w.WriteHeader(healthHTTPStatus(response.Status))
	var rendered strings.Builder
	if err := healthPageTemplate.ExecuteTemplate(&rendered, "health", data); err != nil {
		log.Printf("ERROR: render health page: %v", err)
		http.Error(w, "page rendering failed", http.StatusInternalServerError)
		return
	}
	_, _ = w.Write([]byte(insertOperatorHeader(rendered.String(), s.operatorHTML(r, "header"))))
}

func (s *Server) writeFrontendHealthText(w http.ResponseWriter, r *http.Request) {
	response := s.healthSnapshot(r)
	locale := i18n.ResolveWithDefault(r, s.currentLanguage())
	messages := locale.Messages
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(healthHTTPStatus(response.Status))
	_, _ = fmt.Fprintf(w, "%s: %s\n", messages["health.status"], messages["health.status."+response.Status])
	_, _ = fmt.Fprintf(w, "%s: %s\n", messages["health.version"], response.Version)
	_, _ = fmt.Fprintf(w, "%s: %s\n", messages["health.checked"], s.requestDisplayTime(r, response.Timestamp, locale.Meta.Language))
	if response.Maintenance != nil {
		_, _ = fmt.Fprintf(w, "%s: %s\n", messages["health.maintenance.title"], messages["health.maintenance.message."+response.Maintenance.Reason])
		_, _ = fmt.Fprintf(w, "%s: %s\n", messages["health.maintenance.reason"], messages["health.degraded_reasons."+response.Maintenance.Reason])
		_, _ = fmt.Fprintf(w, "%s: %s\n", messages["health.maintenance.since"], s.requestDisplayTime(r, response.Maintenance.Since, locale.Meta.Language))
		if response.Maintenance.SelfHealing.Exhausted {
			_, _ = fmt.Fprintln(w, messages["health.maintenance.exhausted"])
		} else if response.Maintenance.SelfHealing.Enabled {
			_, _ = fmt.Fprintln(w, messages["health.maintenance.retrying"])
			if response.Maintenance.SelfHealing.NextAttempt != nil {
				_, _ = fmt.Fprintf(w, "%s: %s\n", messages["health.maintenance.next_attempt"], s.requestDisplayTime(r, *response.Maintenance.SelfHealing.NextAttempt, locale.Meta.Language))
			}
		}
	}
	if response.PendingRestart {
		_, _ = fmt.Fprintf(w, "%s\n", messages["health.restart.title"])
		for _, reason := range response.RestartReason {
			_, _ = fmt.Fprintln(w, healthRestartReasonLabel(messages, reason))
		}
	}
}

type healthPageData struct {
	Response                     healthResponse
	AppName                      string
	Messages                     map[string]string
	Lang                         string
	Dir                          string
	ContainerClass               string
	LanguageName                 string
	ThemeClass                   string
	BaseURL                      string
	MetaTitle                    string
	MetaDescription              string
	Robots                       string
	CanonicalURL                 string
	MetaKeywords                 string
	MetaAuthor                   string
	StructuredData               template.JS
	ExtraMeta                    template.HTML
	VerificationMeta             template.HTML
	OpenGraphEnabled             bool
	OGImage                      string
	OGType                       string
	OGSiteName                   string
	TwitterEnabled               bool
	TwitterCard                  string
	TwitterSite                  string
	TwitterCreator               string
	BrandingLogoURL              string
	StatusClass                  string
	StatusIcon                   string
	StatusLabel                  string
	BuildDateHuman               string
	UptimeHuman                  string
	ModeLabel                    string
	CheckedHuman                 string
	ReturnTo                     string
	Features                     []healthPageFeature
	Checks                       []healthPageCheck
	Stats                        []string
	RequestHost                  string
	OverlayAddress               string
	FooterContent                template.HTML
	FooterBuildDate              string
	AssetStamp                   string
	RuntimeStamp                 string
	ToastDuration                int
	ToastWarning                 int
	CSRFToken                    string
	NextTheme                    string
	HasConsentCookie             bool
	HasBannerDock                bool
	ConsentShowUntilAcknowledged bool
	ConsentMessage               string
	PolicyURL                    string
	PolicyText                   string
	DeclineText                  string
	AcceptText                   string
	ShowPreferences              bool
	PreferencesText              string
}

type healthPageFeature struct {
	ID          string
	Name        string
	Enabled     bool
	Status      string
	StatusClass string
	StatusIcon  string
	Hostname    string
}

type healthPageCheck struct {
	Name        string
	Status      string
	StatusClass string
	StatusIcon  string
}

func healthPageFeatures(features healthFeatures, messages map[string]string) []healthPageFeature {
	items := []healthPageFeature{{ID: "geoip", Name: messages["health.geoip"], Enabled: features.GeoIP == "enabled", Status: features.GeoIP}}
	if features.Database != nil {
		items = append(items, healthPageFeature{ID: "database", Name: messages["health.database"], Enabled: true, Status: "ok"})
	}
	for _, item := range []struct {
		id      string
		overlay healthOverlay
	}{{"tor", features.Tor}, {"i2p", features.I2P}} {
		items = append(items, healthPageFeature{ID: item.id, Name: messages["health."+item.id], Enabled: item.overlay.Enabled, Status: item.overlay.Status, StatusClass: healthStatusClass(item.overlay.Status), StatusIcon: healthStatusIcon(item.overlay.Status), Hostname: item.overlay.Hostname})
	}
	return items
}

func healthThemeClass(r *http.Request, configured string) string {
	class, _ := offlineVariant(r, "", configured)
	if class == "" {
		return "auto"
	}
	return class
}

func healthStatusClass(status string) string {
	switch status {
	case "healthy", "ok", "enabled":
		return "success"
	case "degraded", "starting", "building":
		return "warning"
	default:
		return "error"
	}
}

func healthStatusIcon(status string) string {
	switch healthStatusClass(status) {
	case "success":
		return "✓"
	case "warning":
		return "⚠"
	default:
		return "✕"
	}
}

func formatUint(value uint64) string {
	return strconv.FormatUint(value, 10)
}

func (s *Server) healthAPI(w http.ResponseWriter, r *http.Request) {
	response := s.healthSnapshot(r)
	w.Header().Set("Cache-Control", "private, no-store")
	writeJSON(w, healthHTTPStatus(response.Status), response)
}

func healthReasonLabel(messages map[string]string, reason string) string {
	if label := messages["health.degraded_reasons."+reason]; label != "" {
		return label
	}
	return messages["health.reason"]
}

func healthRestartReasonLabel(messages map[string]string, reason string) string {
	category := "settings"
	switch {
	case strings.Contains(reason, "address") || strings.Contains(reason, "port"):
		category = "listener"
	case strings.Contains(reason, "mode"):
		category = "mode"
	case strings.HasPrefix(reason, "ssl.") || strings.Contains(reason, "tls"):
		category = "security"
	case strings.HasPrefix(reason, "db.") || strings.Contains(reason, "database"):
		category = "database"
	case strings.Contains(reason, "audit") || strings.Contains(reason, "log"):
		category = "audit"
	case strings.Contains(reason, "service"):
		category = "service"
	case strings.Contains(reason, "path"):
		category = "paths"
	}
	if label := messages["health.restart.reason."+category]; label != "" {
		return label
	}
	return messages["health.restart.settings"]
}

func healthDisplayTime(value string, messages map[string]string) string {
	if epoch, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64); err == nil && epoch > 0 {
		value = time.Unix(epoch, 0).UTC().Format(time.RFC3339)
	}
	return healthDisplayTimeForHost(value, messages, "", "")
}

func healthDisplayTimeForHost(value string, _ map[string]string, requestHost, overlayAddress string) string {
	parsed, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return value
	}
	if requestHost != "" && overlayAddress != "" && strings.EqualFold(requestHost, overlayAddress) {
		return parsed.UTC().Format("January 02, 2006 at 15:04:05 MST")
	}
	return parsed.Local().Format("January 02, 2006 at 15:04:05 MST")
}
