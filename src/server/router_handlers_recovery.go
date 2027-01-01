package server

import (
	"net/http"
	"net/url"
	"strings"
)

func (s *Server) searchSubmit(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		s.renderFrontendError(w, r, "error.invalid_request", http.StatusBadRequest)
		return
	}
	values := url.Values{}
	for _, key := range []string{"q", "term", "database", "strategy", "lang", "page", "limit"} {
		if value := strings.TrimSpace(r.Form.Get(key)); value != "" {
			if key == "term" {
				if values.Get("q") == "" {
					values.Set("q", value)
				}
				continue
			}
			values.Set(key, value)
		}
	}
	target := prefixURLPath(s.requestBasePath(r), "/search")
	if encoded := values.Encode(); encoded != "" {
		target += "?" + encoded
	}
	http.Redirect(w, r, target, http.StatusSeeOther)
}

func (s *Server) dictionariesSubmit(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		s.renderFrontendError(w, r, "error.invalid_request", http.StatusBadRequest)
		return
	}
	values := url.Values{}
	for _, key := range []string{"language", "content_type", "lang"} {
		if value := strings.TrimSpace(r.Form.Get(key)); value != "" {
			values.Set(key, value)
		}
	}
	target := prefixURLPath(s.requestBasePath(r), "/dictionaries")
	if encoded := values.Encode(); encoded != "" {
		target += "?" + encoded
	}
	http.Redirect(w, r, target, http.StatusSeeOther)
}

func (s *Server) mcpHelpPage(w http.ResponseWriter, r *http.Request) {
	data := s.mcpHelpData(r)
	view := &mcpHelpView{Endpoint: s.resolvedMCPHelpURL(r), Project: ""}
	if value, ok := data["project"].(string); ok {
		view.Project = value
		view.ProjectHTML, _ = renderMCPMarkdown(value)
	}
	if values, ok := data["aliases"].([]string); ok && len(values) > 0 {
		view.AliasAPI = values[0]
		if len(values) > 1 {
			view.AliasRoot = values[1]
		}
	}
	if values, ok := data["tools"].([]map[string]string); ok {
		for _, item := range values {
			description, _ := renderMCPMarkdown(item["description"])
			view.Tools = append(view.Tools, mcpHelpToolView{Name: item["name"], Description: description})
		}
	}
	s.render(w, r, pageData{Page: "mcp-help", Title: "mcp.help.title", MCPHelp: view})
}

func (s *Server) preferencesPage(w http.ResponseWriter, r *http.Request) {
	redirect := strings.TrimSpace(r.URL.Query().Get("redirect"))
	if !validPreferenceRedirect(redirect) || preferenceRedirectLoop(redirect, s.requestBasePath(r)) {
		redirect = "/"
	}
	s.render(w, r, pageData{Page: "preferences", Title: "preferences.title", PreferenceRedirect: redirect})
}

func (s *Server) savePreferences(w http.ResponseWriter, r *http.Request) {
	if !s.validPreferenceCSRF(w, r) {
		return
	}
	if r.PostForm.Get("action") == "reset" {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Clear-Site-Data", `"storage"`)
		secure := r.TLS != nil
		cookieNames := map[string]struct{}{"theme": {}, "lang": {}, "cookie_consent": {}, "ccpa_opt_out": {}, "dict_build": {}, "dismissed_announcements": {}, "dict_flash": {}}
		for _, cookie := range r.Cookies() {
			if strings.HasPrefix(cookie.Name, "dict_pref_") {
				cookieNames[cookie.Name] = struct{}{}
			}
		}
		for name := range cookieNames {
			http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: secure, SameSite: http.SameSiteLaxMode})
		}
		writePreferenceRedirect(w, s.preferenceRedirectTarget(r, "/"))
		return
	}
	_, _, _, consentRequired, _, _ := s.applyPreferenceRequestWithConsentForm(w, r, false, true)
	if r.PostForm.Get("consent_form") == "1" && !s.applyCookieConsentChoice(w, r, "save") {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	redirect := s.preferenceRedirectTarget(r, "/")
	if consentRequired {
		redirect = preferenceRedirectWithConsentNotice(redirect)
	}
	writePreferenceRedirect(w, redirect)
}

func (s *Server) renderPublicContent(w http.ResponseWriter, r *http.Request, name string) {
	page, ok := s.publicPage(r, name)
	if !ok {
		s.renderFrontendError(w, r, "error.unknown_page", http.StatusNotFound)
		return
	}
	data := pageData{Page: name, Title: page.Title, PublicPage: page}
	if name == "about" && s.Catalog != nil {
		data.Dictionaries = s.Catalog.Sources()
	}
	s.render(w, r, data)
}

func (s *Server) registerPreferenceTokenRoutes(api func(string, string, string, string, string, any, any, any, http.HandlerFunc)) {
	path := "/api/" + apiVersion + "/server/preferences/tokens"
	api(http.MethodGet, path, "listOwnerTokens", "List owner tokens", "owner", nil, ownerTokensAPIResponse{}, nil, s.listOwnerTokensAPI)
	api(http.MethodPost, path, "createLinkedOwnerToken", "Create a linked owner token", "owner", linkedTokenCreateRequest{}, linkedTokenCreateResponse{}, nil, s.createLinkedOwnerTokenAPI)
	api(http.MethodGet, path+".txt", "listOwnerTokensText", "List owner tokens as plain text", "owner", nil, ownerTokensAPIResponse{}, nil, s.listOwnerTokensAPI)
	api(http.MethodPost, path+"/primary", "issuePrimaryOwnerToken", "Issue the primary owner token", "owner", nil, ownerTokenIssueResponse{}, nil, s.issueOwnerTokenAPI)
	api(http.MethodDelete, path+"/primary", "revokePrimaryOwnerToken", "Revoke the primary owner token", "owner", ownerRevokeRequest{}, ownerRevokeResponse{}, nil, s.revokePrimaryOwnerTokenAPI)
	api(http.MethodPost, path+"/primary/reveal", "revealPrimaryOwnerToken", "Reveal the primary owner token", "owner", nil, ownerTokenRevealResponse{}, nil, s.revealOwnerTokenAPI)
	api(http.MethodPost, path+"/primary/rotate", "rotatePrimaryOwnerToken", "Rotate the primary owner token", "owner", ownerRevokeRequest{}, ownerTokenIssueResponse{}, nil, s.rotateOwnerTokenAPI)
	api(http.MethodPatch, path+"/{token_id}", "updateLinkedOwnerToken", "Update a linked owner token", "owner", linkedTokenUpdateRequest{}, linkedTokenCreateResponse{}, tokenRoutePathParams{}, s.updateLinkedOwnerTokenAPI)
	api(http.MethodDelete, path+"/{token_id}", "revokeLinkedOwnerToken", "Revoke a linked owner token", "owner", nil, ownerTokenRevokedResponse{}, tokenRoutePathParams{}, s.revokeLinkedOwnerTokenAPI)
	api(http.MethodPost, path+"/{token_id}/reveal", "revealLinkedOwnerToken", "Reveal a linked owner token", "owner", nil, ownerTokenRevealResponse{}, tokenRoutePathParams{}, s.revealOwnerTokenAPI)
	api(http.MethodPost, path+"/{token_id}/rotate", "rotateLinkedOwnerToken", "Rotate a linked owner token", "owner", nil, ownerTokenIssueResponse{}, tokenRoutePathParams{}, s.rotateOwnerTokenAPI)
}
