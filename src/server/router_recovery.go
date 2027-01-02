package server

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"
)

func (s *Server) registerRoutes(router chi.Router) {
	router.NotFound(func(w http.ResponseWriter, r *http.Request) {
		if isAPIPath(r.URL.Path) {
			apiError(w, r, http.StatusNotFound, "error.unknown_page")
			return
		}
		s.renderFrontendError(w, r, "error.unknown_page", http.StatusNotFound)
	})
	registry := NewRouteRegistry(s.DebugEnabled)
	add := func(route Route) {
		if route.Kind == "" {
			route.Kind = expectedRouteKind(route.Path)
		}
		route.Internal = route.Kind == "internal"
		if route.Auth == "" {
			route.Auth = "none"
		}
		if err := registry.Add(router, route); err != nil {
			panic(err)
		}
	}
	page := func(method, path, id, summary string, handler http.HandlerFunc, params any) {
		if method == http.MethodPost && (path == "/server/contact" || path == "/server/preferences" || path == "/server/preferences/sync" || path == "/server/consent" || path == "/server/ccpa" || path == "/server/ccpa-opt-out" || path == "/server/announcements/dismiss" || strings.HasPrefix(path, "/server/preferences/token")) {
			handler = s.csrfMiddleware(handler)
		}
		add(Route{Method: method, Path: path, PathParams: params, OperationID: id, Summary: summary, Handler: handler})
		if method == http.MethodGet {
			router.Head(path, headHandler(handler))
		}
	}
	api := func(method, path, id, summary, auth string, request, response, params any, handler http.HandlerFunc) {
		add(Route{Method: method, Kind: "api", Path: path, PathParams: params, OperationID: id, Summary: summary, Auth: auth, Listed: auth == "none", Request: request, Response: response, Handler: handler})
		if method == http.MethodGet {
			router.Head(path, headHandler(handler))
		}
	}
	textAlias := func(path, id, summary string, params, request, response any, handler http.HandlerFunc) {
		add(Route{Method: http.MethodGet, Kind: "api", Path: path + ".txt", PathParams: params, OperationID: id + "Text", Summary: summary + " as plain text", Auth: "none", Listed: true, Request: request, Response: response, Handler: handler})
	}

	page(http.MethodGet, "/", "getHomepagePage", "Render the public homepage", s.home, nil)
	page(http.MethodGet, "/search", "getSearchPage", "Render dictionary search results", s.searchPage, nil)
	page(http.MethodPost, "/search", "submitSearch", "Submit dictionary search", s.searchSubmit, nil)
	page(http.MethodGet, "/dictionaries", "getDictionariesPage", "Render the dictionary catalog", s.dictionariesPage, nil)
	page(http.MethodPost, "/dictionaries", "filterDictionaries", "Filter the dictionary catalog", s.dictionariesSubmit, nil)
	page(http.MethodGet, "/entry", "getEntryPage", "Render one dictionary entry", s.entryPage, nil)
	page(http.MethodGet, "/dictionaries/{database}/source", "getSourcePage", "Render source provenance", s.sourcePage, databaseRoutePathParams{})
	page(http.MethodGet, "/server/about", "getAboutPageHTML", "Render the about page", func(w http.ResponseWriter, r *http.Request) { s.renderPublicContent(w, r, "about") }, nil)
	page(http.MethodGet, "/server/help", "getHelpPageHTML", "Render the help page", func(w http.ResponseWriter, r *http.Request) { s.renderPublicContent(w, r, "help") }, nil)
	page(http.MethodGet, "/server/help/mcp", "getMCPHelpPage", "Render MCP connection help", s.mcpHelpPage, nil)
	page(http.MethodGet, "/server/privacy", "getPrivacyPageHTML", "Render the privacy page", func(w http.ResponseWriter, r *http.Request) { s.renderPublicContent(w, r, "privacy") }, nil)
	page(http.MethodGet, "/server/terms", "getTermsPageHTML", "Render the terms page", func(w http.ResponseWriter, r *http.Request) { s.renderPublicContent(w, r, "terms") }, nil)
	page(http.MethodGet, "/server/contact", "getContactPage", "Render the public report form", s.contactPage, nil)
	page(http.MethodPost, "/server/contact", "submitContactForm", "Submit a public report", s.contactSubmitPage, nil)
	page(http.MethodGet, "/server/dpo", "getDpoPage", "Render the data protection contact page", s.dpoPage, nil)
	page(http.MethodGet, "/server/healthz", "getHealthPage", "Render the health page", s.healthPage, nil)
	if s.HealthzRootEnabled {
		page(http.MethodGet, "/healthz", "getHealthRootAlias", "Render the configured health page alias", s.healthPage, nil)
	}
	page(http.MethodGet, "/server/security", "getSecurityPage", "Render the security overview", s.securityPage, nil)
	page(http.MethodGet, "/server/security/policy", "getSecurityPolicyPage", "Render the security policy", s.securityPolicyPage, nil)
	page(http.MethodGet, "/server/security/thanks", "getSecurityThanksPage", "Render security report acknowledgements", s.securityThanksPage, nil)
	page(http.MethodGet, "/server/security/report/{tracking_id}", "getSecurityReportStatus", "Read a security report status", s.securityReportStatusPage, securityReportPathParams{})
	page(http.MethodGet, "/server/preferences", "getPreferencesPage", "Render browser preferences", s.preferencesPage, nil)
	page(http.MethodPost, "/server/preferences", "savePreferencesPage", "Save browser preferences", s.savePreferences, nil)
	page(http.MethodGet, "/server/preferences/sync", "getPreferencesSyncPage", "Render preference synchronization", s.preferencesSyncPage, nil)
	page(http.MethodPost, "/server/preferences/sync", "savePreferencesSync", "Save preference synchronization", s.preferencesSyncPost, nil)
	page(http.MethodGet, "/server/preferences/sync/import", "importPreferencesPage", "Import shared browser preferences", s.preferencesSyncImport, nil)
	page(http.MethodGet, "/server/preferences/tokens", "getOwnerTokensPage", "Render owner token management", s.ownerTokensPage, nil)
	page(http.MethodPost, "/server/preferences/tokens", "createOwnerTokenForBrowser", "Create a linked owner token from the browser", s.createLinkedOwnerTokenForBrowser, nil)
	page(http.MethodPost, "/server/preferences/token/reveal", "revealPrimaryOwnerTokenForBrowser", "Reveal the primary owner token in the browser", s.revealPrimaryOwnerTokenForBrowser, nil)
	page(http.MethodPost, "/server/preferences/token/rotate", "rotatePrimaryOwnerTokenForBrowser", "Rotate the primary owner token in the browser", s.rotatePrimaryOwnerTokenForBrowser, nil)
	page(http.MethodPost, "/server/preferences/token/revoke", "revokePrimaryOwnerTokenForBrowser", "Revoke the primary owner token in the browser", s.revokePrimaryOwnerTokenForBrowser, nil)
	page(http.MethodPost, "/server/preferences/token/restore", "restoreOwnerTokenForBrowser", "Restore an owner token in the browser", s.restoreOwnerTokenForBrowser, nil)
	page(http.MethodPost, "/server/preferences/token/create", "createPrimaryOwnerTokenForBrowser", "Create the primary owner token in the browser", s.createOwnerTokenForBrowser, nil)
	page(http.MethodPost, "/server/preferences/token/forget", "forgetOwnerTokenBrowser", "Forget the owner token in this browser", s.forgetOwnerTokenBrowser, nil)
	page(http.MethodPost, "/server/preferences/tokens/{token_id}/reveal", "revealLinkedOwnerTokenForBrowser", "Reveal a linked owner token in the browser", s.revealLinkedOwnerTokenForBrowser, tokenRoutePathParams{})
	page(http.MethodPost, "/server/preferences/tokens/{token_id}/rotate", "rotateLinkedOwnerTokenForBrowser", "Rotate a linked owner token in the browser", s.rotateLinkedOwnerTokenForBrowser, tokenRoutePathParams{})
	page(http.MethodPost, "/server/preferences/tokens/{token_id}/update", "updateLinkedOwnerTokenForBrowser", "Update a linked owner token in the browser", s.updateLinkedOwnerTokenForBrowser, tokenRoutePathParams{})
	page(http.MethodPost, "/server/preferences/tokens/{token_id}/revoke", "revokeLinkedOwnerTokenForBrowser", "Revoke a linked owner token in the browser", s.revokeLinkedOwnerTokenForBrowser, tokenRoutePathParams{})
	page(http.MethodGet, "/favicon.ico", "getFavicon", "Serve the configured favicon", func(w http.ResponseWriter, r *http.Request) { s.serveBrandingImage(w, r, "favicon") }, nil)
	page(http.MethodGet, "/feed.xml", "getAtomFeed", "Serve the public Atom feed", s.atom, nil)
	page(http.MethodGet, "/rss.xml", "getRSSFeed", "Serve the public RSS feed", s.rss, nil)
	page(http.MethodGet, "/robots.txt", "getRobots", "Serve crawler rules", s.robots, nil)
	page(http.MethodGet, "/sitemap.xml", "getSitemap", "Serve the sitemap index", s.sitemap, nil)
	page(http.MethodGet, "/manifest.json", "getManifest", "Serve the web app manifest", s.manifest, nil)
	page(http.MethodGet, "/sw.js", "getServiceWorker", "Serve the service worker", s.serviceWorker, nil)
	page(http.MethodGet, "/server/tracking.js", "getTrackingScript", "Serve the privacy-aware tracking script", s.trackingJavaScript, nil)
	page(http.MethodPost, "/server/consent", "saveCookieConsent", "Save cookie consent choices", s.saveCookieConsent, nil)
	page(http.MethodPost, "/server/ccpa", "saveCCPAOptOutAlias", "Save CCPA opt-out choice", s.saveCCPAOptOut, nil)
	page(http.MethodPost, "/server/announcements/dismiss", "dismissAnnouncement", "Dismiss a server announcement", s.dismissAnnouncement, nil)
	page(http.MethodGet, "/.well-known/security.txt", "getSecurityTxt", "Serve the security contact file", s.securityTxt, nil)
	page(http.MethodGet, "/.well-known/llms.txt", "getWellKnownLLMS", "Serve AI agent discovery", s.llmsText, nil)
	page(http.MethodGet, "/llms.txt", "getLLMS", "Serve AI agent discovery", s.llmsText, nil)
	page(http.MethodGet, "/.well-known/pgp-key.asc", "getSecurityPGPKey", "Serve the security public key", s.securityPGPKey, nil)
	page(http.MethodGet, "/static/css/runtime.css", "getRuntimeCSS", "Serve generated runtime styles", s.runtimeCSS, nil)
	page(http.MethodGet, "/static/css/swagger-theme.css", "getSwaggerThemeCSS", "Serve generated Swagger theme styles", func(w http.ResponseWriter, r *http.Request) {
		s.generatedDocumentationThemeCSS(w, r, "swagger-theme.css")
	}, nil)
	page(http.MethodGet, "/static/css/graphql-theme.css", "getGraphQLThemeCSS", "Serve generated GraphiQL theme styles", func(w http.ResponseWriter, r *http.Request) {
		s.generatedDocumentationThemeCSS(w, r, "graphql-theme.css")
	}, nil)
	page(http.MethodGet, "/server/docs/swagger", "getSwaggerPage", "Render the OpenAPI documentation", s.swaggerPage, nil)
	page(http.MethodGet, "/server/docs/graphql", "getGraphQLPage", "Render the GraphQL documentation", s.graphqlPage, nil)
	page(http.MethodGet, "/sitemap-{n}.xml", "getSitemapChild", "Serve a sitemap child document", s.sitemapChild, struct {
		N string `json:"n"`
	}{})
	router.Handle("/static/branding/*", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { s.staticAssetHandler(w, r, http.NotFoundHandler()) }))
	router.Handle("/static/*", http.StripPrefix("/static/", http.FileServer(http.FS(staticContent))))

	api(http.MethodGet, "/api/autodiscover", "getAutodiscover", "Identify this server for compatible clients", "none", nil, autodiscoverResponse{}, nil, s.apiAutodiscover)
	api(http.MethodGet, "/api/"+apiVersion, "getVersionedAPIRoot", "Read the current API version root", "none", nil, autodiscoverResponse{}, nil, s.apiRoot)
	api(http.MethodGet, "/api/"+apiVersion+"/homepage", "getHomepage", "Read localized homepage content", "none", pageContentRequest{}, homepageResponse{}, nil, s.apiHomepage)
	textAlias("/api/"+apiVersion+"/homepage", "getHomepage", "Read localized homepage content", nil, pageContentRequest{}, homepageResponse{}, s.apiHomepage)
	api(http.MethodGet, "/api/"+apiVersion+"/server/about", "getAboutPage", "Read localized about content", "none", pageContentRequest{}, pageContentResponse{}, nil, s.apiPage("about"))
	textAlias("/api/"+apiVersion+"/server/about", "getAboutPage", "Read localized about content", nil, pageContentRequest{}, pageContentResponse{}, s.apiPage("about"))
	api(http.MethodGet, "/api/"+apiVersion+"/server/help", "getHelpPage", "Read localized help content", "none", pageContentRequest{}, pageContentResponse{}, nil, s.apiPage("help"))
	textAlias("/api/"+apiVersion+"/server/help", "getHelpPage", "Read localized help content", nil, pageContentRequest{}, pageContentResponse{}, s.apiPage("help"))
	api(http.MethodGet, "/api/"+apiVersion+"/server/help/mcp", "getMCPHelp", "Read MCP connection instructions", "none", nil, mcpHelpResponse{}, nil, s.apiMCPHelp)
	textAlias("/api/"+apiVersion+"/server/help/mcp", "getMCPHelp", "Read MCP connection instructions", nil, nil, mcpHelpResponse{}, s.apiMCPHelp)
	add(Route{Method: http.MethodPost, Kind: "api", Path: "/api/" + apiVersion + "/server/mcp", OperationID: "postVersionedMCP", Summary: "Call the authenticated Model Context Protocol endpoint", Auth: "token", Listed: true, Request: mcpRequest{}, Handler: s.mcpHandler})
	api(http.MethodGet, "/api/"+apiVersion+"/server/privacy", "getPrivacyPage", "Read localized privacy disclosures", "none", pageContentRequest{}, pageContentResponse{}, nil, s.apiPage("privacy"))
	textAlias("/api/"+apiVersion+"/server/privacy", "getPrivacyPage", "Read localized privacy disclosures", nil, pageContentRequest{}, pageContentResponse{}, s.apiPage("privacy"))
	api(http.MethodGet, "/api/"+apiVersion+"/server/terms", "getTermsPage", "Read localized service terms", "none", pageContentRequest{}, pageContentResponse{}, nil, s.apiPage("terms"))
	textAlias("/api/"+apiVersion+"/server/terms", "getTermsPage", "Read localized service terms", nil, pageContentRequest{}, pageContentResponse{}, s.apiPage("terms"))
	api(http.MethodGet, "/api/"+apiVersion+"/dictionaries", "listDictionaries", "List dictionaries and source licenses", "none", dictionaryListRequest{}, dictionaryListResponse{}, nil, s.apiDictionaries)
	textAlias("/api/"+apiVersion+"/dictionaries", "listDictionaries", "List dictionaries and source licenses", nil, dictionaryListRequest{}, dictionaryListResponse{}, s.apiDictionaries)
	api(http.MethodGet, "/api/"+apiVersion+"/definitions", "getDefinitions", "Find definitions and lexical entries", "none", definitionListRequest{}, definitionListResponse{}, nil, s.apiDefinitions)
	textAlias("/api/"+apiVersion+"/definitions", "getDefinitions", "Find definitions and lexical entries", nil, definitionListRequest{}, definitionListResponse{}, s.apiDefinitions)
	api(http.MethodGet, "/api/"+apiVersion+"/matches", "getMatches", "Find matching headwords", "none", matchListRequest{}, matchListResponse{}, nil, s.apiMatches)
	textAlias("/api/"+apiVersion+"/matches", "getMatches", "Find matching headwords", nil, matchListRequest{}, matchListResponse{}, s.apiMatches)
	api(http.MethodGet, "/api/"+apiVersion+"/entries", "getEntries", "Retrieve an exact dictionary entry", "none", entryListRequest{}, definitionListResponse{}, nil, s.apiEntry)
	textAlias("/api/"+apiVersion+"/entries", "getEntries", "Retrieve an exact dictionary entry", nil, entryListRequest{}, definitionListResponse{}, s.apiEntry)
	api(http.MethodGet, "/api/"+apiVersion+"/sources", "getDictionarySource", "Read source provenance", "none", dictionarySourceRequest{}, dictionarySourceResponse{}, nil, s.apiDictionarySource)
	textAlias("/api/"+apiVersion+"/sources", "getDictionarySource", "Read source provenance", nil, dictionarySourceRequest{}, dictionarySourceResponse{}, s.apiDictionarySource)
	add(Route{Method: http.MethodGet, Kind: "api", Path: "/api/" + apiVersion + "/sources/{source}/archive", PathParams: sourceRoutePathParams{}, OperationID: "getSourceArchive", Summary: "Download an original source archive", Class: "download", Auth: "none", Listed: true, Response: map[string]any{}, Binary: "application/gzip", Handler: s.apiArchive})
	api(http.MethodGet, "/api/"+apiVersion+"/server/contact", "getContactForm", "Read a fresh report form descriptor", "none", contactAPIRequest{}, contactAPIResponse{}, nil, s.contactAPI)
	textAlias("/api/"+apiVersion+"/server/contact", "getContactForm", "Read a fresh report form descriptor", nil, contactAPIRequest{}, contactAPIResponse{}, s.contactAPI)
	api(http.MethodPost, "/api/"+apiVersion+"/server/contact", "submitContactFormAPI", "Submit a report for review", "none", contactSubmitRequest{}, contactSubmitResponse{}, nil, s.contactSubmitAPI)
	api(http.MethodGet, "/api/"+apiVersion+"/server/preferences", "getPreferences", "Read browser preferences", "none", nil, preferencesSyncData{}, nil, s.apiPreferences)
	textAlias("/api/"+apiVersion+"/server/preferences", "getPreferences", "Read browser preferences", nil, nil, preferencesSyncData{}, s.apiPreferences)
	api(http.MethodPost, "/api/"+apiVersion+"/server/preferences", "savePreferencesAPI", "Save browser preferences", "none", preferencesSyncData{}, preferencesSyncData{}, nil, s.apiPreferences)
	api(http.MethodGet, "/api/"+apiVersion+"/server/preferences/sync", "exportPreferences", "Export browser preferences", "none", nil, preferencesSyncData{}, nil, s.apiPreferencesSync)
	textAlias("/api/"+apiVersion+"/server/preferences/sync", "exportPreferences", "Export browser preferences", nil, nil, preferencesSyncData{}, s.apiPreferencesSync)
	api(http.MethodGet, "/api/"+apiVersion+"/server/preferences/sync/import", "importPreferencesAPI", "Import browser preferences", "none", nil, preferencesSyncData{}, nil, s.apiPreferencesImport)
	textAlias("/api/"+apiVersion+"/server/preferences/sync/import", "importPreferencesAPI", "Import browser preferences", nil, nil, preferencesSyncData{}, s.apiPreferencesImport)
	api(http.MethodGet, "/api/"+apiVersion+"/server/auth/check", "checkAPIToken", "Check an API token", "token", nil, authCheckResponse{}, nil, s.authCheckAPI)
	api(http.MethodGet, "/api/"+apiVersion+"/server/dpo", "getDpo", "Read data protection contact details", "none", nil, dpoResponse{}, nil, s.dpoAPI)
	textAlias("/api/"+apiVersion+"/server/dpo", "getDpo", "Read data protection contact details", nil, nil, dpoResponse{}, s.dpoAPI)
	api(http.MethodGet, "/api/"+apiVersion+"/server/security", "getSecurityOverview", "Read the security overview", "none", nil, securityOverviewResponse{}, nil, s.securityOverviewAPI)
	textAlias("/api/"+apiVersion+"/server/security", "getSecurityOverview", "Read the security overview", nil, nil, securityOverviewResponse{}, s.securityOverviewAPI)
	api(http.MethodGet, "/api/"+apiVersion+"/server/security/policy", "getSecurityPolicy", "Read the security policy", "none", nil, securityPolicyResponse{}, nil, s.securityPolicyAPI)
	textAlias("/api/"+apiVersion+"/server/security/policy", "getSecurityPolicy", "Read the security policy", nil, nil, securityPolicyResponse{}, s.securityPolicyAPI)
	api(http.MethodGet, "/api/"+apiVersion+"/server/security/thanks", "getSecurityThanks", "Read security report acknowledgements", "none", nil, securityThanksResponse{}, nil, s.securityThanksAPI)
	textAlias("/api/"+apiVersion+"/server/security/thanks", "getSecurityThanks", "Read security report acknowledgements", nil, nil, securityThanksResponse{}, s.securityThanksAPI)
	api(http.MethodPost, "/api/"+apiVersion+"/server/reports/{name}", "postBrowserReport", "Submit a browser security report", "none", nil, nil, reportRoutePathParams{}, s.browserReport)
	api(http.MethodGet, "/api/"+apiVersion+"/geoip/{database}", "getGeoIPDatabaseStatus", "Read GeoIP database status", "token", nil, geoIPDetailResponse{}, geoIPRoutePathParams{}, s.geoIPDetailAPI)
	add(Route{Method: http.MethodGet, Kind: "api", Path: "/api/" + apiVersion + "/geoip/{database}.txt", PathParams: geoIPRoutePathParams{}, OperationID: "getGeoIPDatabaseStatusText", Summary: "Read GeoIP database status as plain text", Auth: "token", Request: nil, Response: geoIPDetailResponse{}, Handler: s.geoIPDetailAPI})
	api(http.MethodPost, "/api/"+apiVersion+"/security/blocklists/{id}/refresh", "refreshBlocklistSource", "Refresh a blocklist source", "token", nil, blocklistDetailResponse{}, blocklistRoutePathParams{}, s.blocklistRefreshAPI)
	api(http.MethodGet, "/api/"+apiVersion+"/security/blocklists/{id}", "getBlocklistSourceStatus", "Read blocklist source status", "token", nil, blocklistDetailResponse{}, blocklistRoutePathParams{}, s.blocklistDetailAPI)
	add(Route{Method: http.MethodGet, Kind: "api", Path: "/api/" + apiVersion + "/security/blocklists/{id}.txt", PathParams: blocklistRoutePathParams{}, OperationID: "getBlocklistSourceStatusText", Summary: "Read blocklist source status as plain text", Auth: "token", Request: nil, Response: blocklistDetailResponse{}, Handler: s.blocklistDetailAPI})
	add(Route{Method: http.MethodGet, Kind: "api", Path: "/api/" + apiVersion + "/cli/binaries/{filename}", PathParams: struct {
		Filename string `json:"filename"`
	}{}, OperationID: "downloadCLIBinary", Summary: "Download a CLI binary", Auth: "none", Listed: true, Binary: "application/octet-stream", Handler: s.downloadCLIBinary})
	api(http.MethodGet, "/api/"+apiVersion+"/server/swagger", "getVersionedOpenAPI", "Read the OpenAPI document", "none", nil, map[string]any{}, nil, s.openapiHandler)
	textAlias("/api/"+apiVersion+"/server/swagger", "getVersionedOpenAPI", "Read the OpenAPI document", nil, nil, map[string]any{}, s.openapiHandler)
	api(http.MethodGet, "/api/swagger", "getOpenAPIAlias", "Read the OpenAPI document alias", "none", nil, map[string]any{}, nil, s.openapiHandler)
	textAlias("/api/swagger", "getOpenAPIAlias", "Read the OpenAPI document alias", nil, nil, map[string]any{}, s.openapiHandler)
	api(http.MethodGet, "/api/"+apiVersion+"/server/healthz", "getHealth", "Read server health", "none", nil, healthResponse{}, nil, s.healthAPI)
	textAlias("/api/"+apiVersion+"/server/healthz", "getHealth", "Read server health", nil, nil, healthResponse{}, s.healthTextAPI)
	api(http.MethodGet, "/api/healthz", "getHealthAlias", "Read health through the API alias", "none", nil, healthResponse{}, nil, s.healthAPI)
	textAlias("/api/healthz", "getHealthAlias", "Read health through the API alias", nil, nil, healthResponse{}, s.healthAPI)
	api(http.MethodGet, "/api/"+apiVersion+"/server/graphql", "getVersionedGraphQL", "Read the GraphQL endpoint", "none", nil, nil, nil, s.graphqlHandler)
	api(http.MethodPost, "/api/"+apiVersion+"/server/graphql", "postVersionedGraphQL", "Execute a GraphQL query", "none", nil, nil, nil, s.graphqlHandler)
	api(http.MethodGet, "/api/graphql", "getCurrentGraphQL", "Read the GraphQL endpoint alias", "none", nil, nil, nil, s.graphqlHandler)
	api(http.MethodPost, "/api/graphql", "postCurrentGraphQL", "Execute GraphQL through the alias", "none", nil, nil, nil, s.graphqlHandler)
	api(http.MethodPost, "/api/mcp", "postMCPAlias", "Invoke MCP through the API alias", "token", mcpRequest{}, nil, nil, s.mcpHandler)
	api(http.MethodPost, "/mcp", "postRootMCPAlias", "Invoke MCP through the root alias", "token", mcpRequest{}, nil, nil, s.mcpHandler)
	textAlias("/api/"+apiVersion, "getVersionedAPIRoot", "Read the current API version root", nil, nil, autodiscoverResponse{}, s.apiRoot)

	s.registerPreferenceTokenRoutes(api)
	s.registerMetricsRoutes(add)
	s.registerTorRoutes(add)
	s.registerI2PRoutes(add)
	if err := s.registerDebugRoutes(registry, router); err != nil {
		panic(err)
	}
	s.routesMu.Lock()
	s.routes = registry
	s.routesMu.Unlock()
}

func headHandler(handler http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		request := r.Clone(r.Context())
		response := httptest.NewRecorder()
		handler(response, request)
		result := response.Result()
		defer result.Body.Close()
		for key, values := range result.Header {
			if strings.EqualFold(key, "Set-Cookie") {
				continue
			}
			for _, value := range values {
				w.Header().Add(key, value)
			}
		}
		body, err := io.ReadAll(result.Body)
		if err != nil {
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}
		if w.Header().Get("Content-Length") == "" {
			w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		}
		w.WriteHeader(result.StatusCode)
	}
}

func (s *Server) apiRoot(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, autodiscoverResponse{OK: true, Data: s.autodiscoverData(r)})
}

func (s *Server) mountBasePath(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		base := s.resolveRequestURL(r).baseURL
		if base == "" {
			next.ServeHTTP(w, r)
			return
		}
		if r.URL.Path != base && !strings.HasPrefix(r.URL.Path, base+"/") {
			http.NotFound(w, r)
			return
		}
		clone := r.Clone(r.Context())
		urlCopy := *r.URL
		urlCopy.Path = strings.TrimPrefix(urlCopy.Path, base)
		if urlCopy.Path == "" {
			urlCopy.Path = "/"
		}
		urlCopy.RawPath = ""
		clone.URL = &urlCopy
		next.ServeHTTP(w, clone)
	})
}
