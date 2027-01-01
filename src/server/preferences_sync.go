package server

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"github.com/apimgr/dict/src/common/i18n"
)

const preferenceCookiePrefix = "dict_pref_"

type preferencesSyncData struct {
	Theme string            `json:"theme"`
	Lang  string            `json:"lang"`
	Prefs map[string]string `json:"prefs"`
	URL   string            `json:"url,omitempty"`
	Code  string            `json:"code,omitempty"`
}

type preferencesUpdateData struct {
	Theme           string            `json:"theme"`
	Lang            string            `json:"lang"`
	Prefs           map[string]string `json:"prefs"`
	Applied         []string          `json:"applied"`
	Ignored         []string          `json:"ignored"`
	ConsentRequired bool              `json:"consent_required,omitempty"`
}

func (s *Server) preferenceValues(r *http.Request) (preferencesSyncData, url.Values) {
	if s.privacySignalForRequest(r).optOut() {
		r = withoutNonEssentialCookies(r)
	}
	settings := s.currentPageSettings()
	defaultTheme := settings.Theme
	if !validPreferenceTheme(defaultTheme) {
		defaultTheme = "dark"
	}
	defaultLang := s.Language
	if defaultLang == "" {
		defaultLang = i18n.Resolve(r).Meta.Language
	}
	data := preferencesSyncData{Theme: defaultTheme, Lang: defaultLang, Prefs: map[string]string{}}
	values := url.Values{}
	if cookie, err := r.Cookie("theme"); err == nil && validPreferenceTheme(cookie.Value) {
		data.Theme = cookie.Value
	}
	if cookie, err := r.Cookie("lang"); err == nil {
		if lang, ok := canonicalPreferenceLanguage(cookie.Value); ok {
			data.Lang = lang
		}
	}
	values.Set("theme", data.Theme)
	values.Set("lang", data.Lang)
	for _, cookie := range r.Cookies() {
		if !strings.HasPrefix(cookie.Name, preferenceCookiePrefix) {
			continue
		}
		key := strings.TrimPrefix(cookie.Name, preferenceCookiePrefix)
		if !validPreferenceKey(key) || !validPreferenceValue(cookie.Value) {
			continue
		}
		data.Prefs[key] = cookie.Value
		values.Set(cookie.Name, cookie.Value)
	}
	return data, values
}

func (s *Server) exportPreferences(w http.ResponseWriter, r *http.Request, includeURL bool) {
	data, values := s.preferenceValues(r)
	query := values.Encode()
	data.Code = base64.RawURLEncoding.EncodeToString([]byte(query))
	if includeURL {
		if base, ok := s.BuildAbsoluteURL(r, "/server/preferences/sync/import"); ok {
			data.URL = base + "?" + query
		}
	}
	if apiResponseFormat(r) == "text" {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("URL: " + data.URL + "\nCode: " + data.Code + "\n"))
		return
	}
	if includeURL {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{
			"theme": data.Theme, "lang": data.Lang, "prefs": data.Prefs, "url": data.URL, "code": data.Code,
		}})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": data})
}

func (s *Server) apiPreferences(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		data, _ := s.preferenceValues(r)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": data})
		return
	}
	data, applied, ignored, consentRequired, validCount, err := s.applyPreferenceRequest(w, r, false)
	if err != nil || validCount == 0 {
		apiError(w, r, http.StatusBadRequest, "error.invalid_request")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": preferencesUpdateData{Theme: data.Theme, Lang: data.Lang, Prefs: data.Prefs, Applied: applied, Ignored: ignored, ConsentRequired: consentRequired}})
}

func (s *Server) apiPreferencesSync(w http.ResponseWriter, r *http.Request) {
	s.exportPreferences(w, r, true)
}

func (s *Server) apiPreferencesImport(w http.ResponseWriter, r *http.Request) {
	data, applied, ignored, consentRequired, _, _ := s.applyPreferenceRequest(w, r, true)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": preferencesUpdateData{Theme: data.Theme, Lang: data.Lang, Prefs: data.Prefs, Applied: applied, Ignored: ignored, ConsentRequired: consentRequired}})
}

func (s *Server) preferencesSyncPage(w http.ResponseWriter, r *http.Request) {
	if acceptsExplicit(r.Header.Get("Accept"), "application/json") {
		s.exportPreferences(w, r, true)
		return
	}
	if apiResponseFormat(r) == "text" {
		s.exportPreferences(w, r, true)
		return
	}
	data, values := s.preferenceValues(r)
	data.Code = base64.RawURLEncoding.EncodeToString([]byte(values.Encode()))
	if base, ok := s.BuildAbsoluteURL(r, "/server/preferences/sync/import?"+values.Encode()); ok {
		data.URL = base
	}
	s.render(w, r, pageData{Page: "preferences-sync", Title: "preferences.sync.title", PreferencesSync: data})
}

func (s *Server) preferencesSyncPost(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	if !s.validPreferenceCSRF(w, r) {
		return
	}
	_, _, _, consentRequired, _, _ := s.applyPreferenceRequest(w, r, true)
	w.Header().Set("Cache-Control", "no-store")
	redirect := s.preferenceRedirectTarget(r, "/server/preferences/sync")
	if consentRequired {
		redirect = preferenceRedirectWithConsentNotice(redirect)
	}
	writePreferenceRedirect(w, redirect)
}

func (s *Server) preferencesSyncImport(w http.ResponseWriter, r *http.Request) {
	_, _, _, consentRequired, _, _ := s.applyPreferenceRequest(w, r, true)
	w.Header().Set("Cache-Control", "no-store")
	redirect := s.preferenceRedirectTarget(r, "/server/preferences/sync")
	if consentRequired {
		redirect = preferenceRedirectWithConsentNotice(redirect)
	}
	writePreferenceRedirect(w, redirect)
}

func writePreferenceRedirect(w http.ResponseWriter, target string) {
	w.Header().Set("Location", target)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusSeeOther)
}

func preferenceRedirectWithConsentNotice(target string) string {
	parsed, err := url.Parse(target)
	if err != nil {
		return target
	}
	query := parsed.Query()
	query.Set("consent_required", "1")
	parsed.RawQuery = query.Encode()
	return parsed.String()
}

func (s *Server) applyPreferenceRequest(w http.ResponseWriter, r *http.Request, importCode bool) (preferencesSyncData, []string, []string, bool, int, error) {
	return s.applyPreferenceRequestWithConsentForm(w, r, importCode, false)
}

func (s *Server) applyPreferenceRequestWithConsentForm(w http.ResponseWriter, r *http.Request, importCode, allowConsentForm bool) (preferencesSyncData, []string, []string, bool, int, error) {
	values := url.Values{}
	invalidJSONFields := make(map[string]struct{})
	if r.Method == http.MethodGet || r.Method == http.MethodHead || isHeadRequest(r) {
		values = r.URL.Query()
		if importCode {
			values = mergeImportValues(values, values)
		}
	} else if strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") && !importCode {
		var submitted map[string]any
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
		if err := decoder.Decode(&submitted); err != nil {
			return preferencesSyncData{}, nil, nil, false, 0, err
		}
		for key, raw := range submitted {
			if value, ok := raw.(string); ok {
				values.Set(key, value)
			} else if !preferenceControlField(key) {
				invalidJSONFields[key] = struct{}{}
			}
		}
	} else {
		r.Body = http.MaxBytesReader(w, r.Body, 8192)
		if err := r.ParseForm(); err != nil {
			return preferencesSyncData{}, nil, nil, false, 0, err
		}
		values = r.PostForm
		if importCode {
			values = mergeImportValues(r.URL.Query(), r.PostForm)
		}
	}
	consent, hasConsent := decodeCookieConsent(r)
	settings := s.currentPageSettings()
	if allowConsentForm && values.Get("consent_form") == "1" {
		consent = cookieConsent{
			Essential: true,
			Preferences: settings.PreferencesCookiesEnabled && values.Has("consent_preferences"),
			Analytics:   settings.AnalyticsCookiesEnabled && values.Has("consent_analytics"),
		}
		hasConsent = true
	}
	allowed := !s.privacySignalForRequest(r).optOut() && hasConsent && consent.Preferences && settings.PreferencesCookiesEnabled
	keys := make([]string, 0, len(values))
	for key := range values {
		if preferenceControlField(key) {
			continue
		}
		keys = append(keys, key)
	}
	for key := range invalidJSONFields {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	if len(keys) > 32 {
		keys = keys[:32]
	}
	applied, ignored := make([]string, 0), make([]string, 0)
	validCount := 0
	for _, key := range keys {
		if _, invalid := invalidJSONFields[key]; invalid {
			ignored = append(ignored, key)
			continue
		}
		items := values[key]
		if len(items) == 0 || len(items[0]) > 64 || !validPreferenceField(key, items[0]) {
			ignored = append(ignored, key)
			continue
		}
		validCount++
		if !allowed {
			ignored = append(ignored, key)
			continue
		}
		if key == "lang" && items[0] == "" {
			if !isHeadRequest(r) {
				http.SetCookie(w, &http.Cookie{Name: "lang", Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: s.ownerCookieSecure(r), SameSite: http.SameSiteLaxMode})
			}
			applied = append(applied, key)
			continue
		}
		cookieName, value := key, items[0]
		if key == "lang" {
			value, _ = canonicalPreferenceLanguage(value)
		}
		if strings.HasPrefix(key, preferenceCookiePrefix) {
			cookieName = key
		}
		if !isHeadRequest(r) {
			http.SetCookie(w, &http.Cookie{Name: cookieName, Value: value, Path: "/", MaxAge: 31536000, HttpOnly: true, Secure: s.ownerCookieSecure(r), SameSite: http.SameSiteLaxMode})
		}
		applied = append(applied, key)
	}
	data, _ := s.preferenceValues(r)
	if allowed {
		for _, key := range applied {
			value := values.Get(key)
			switch key {
			case "theme":
				data.Theme = value
			case "lang":
				data.Lang, _ = canonicalPreferenceLanguage(value)
			default:
				if strings.HasPrefix(key, preferenceCookiePrefix) {
					data.Prefs[strings.TrimPrefix(key, preferenceCookiePrefix)] = value
				}
			}
		}
	}
	return data, applied, ignored, validCount > 0 && !allowed, validCount, nil
}

func mergeImportValues(direct, submitted url.Values) url.Values {
	merged := make(url.Values)
	code := strings.TrimSpace(submitted.Get("code"))
	if len(code) <= 2048 && code != "" {
		if index := strings.IndexByte(code, '?'); index >= 0 {
			code = code[index+1:]
		}
		query := code
		if !strings.Contains(strings.TrimRight(code, "="), "=") {
			decoded, err := base64.URLEncoding.DecodeString(code)
			if err != nil {
				decoded, err = base64.RawURLEncoding.DecodeString(strings.TrimRight(code, "="))
			}
			if err == nil {
				query = string(decoded)
			} else {
				query = ""
			}
		}
		if parsed, err := url.ParseQuery(query); err == nil {
			for key, values := range parsed {
				merged[key] = append([]string(nil), values...)
			}
		}
	}
	for key, values := range direct {
		if key == "code" {
			continue
		}
		merged[key] = append([]string(nil), values...)
	}
	return merged
}

func validPreferenceField(key, value string) bool {
	switch key {
	case "theme":
		return validPreferenceTheme(value)
	case "lang":
		if value == "" {
			return true
		}
		_, ok := canonicalPreferenceLanguage(value)
		return ok
	default:
		return strings.HasPrefix(key, preferenceCookiePrefix) && validPreferenceKey(strings.TrimPrefix(key, preferenceCookiePrefix)) && validPreferenceValue(value)
	}
}

func validPreferenceTheme(value string) bool {
	return value == "dark" || value == "light" || value == "auto"
}

func canonicalPreferenceLanguage(value string) (string, bool) {
	for _, option := range i18n.Supported() {
		if strings.EqualFold(option.Language, value) {
			return option.Language, true
		}
	}
	if separator := strings.IndexByte(value, '-'); separator > 0 {
		return canonicalPreferenceLanguage(value[:separator])
	}
	return "", false
}

func validPreferenceKey(value string) bool {
	if len(value) < 1 || len(value) > 64 || value[0] < 'a' || value[0] > 'z' {
		return false
	}
	for _, char := range value[1:] {
		if char >= 'a' && char <= 'z' || char >= '0' && char <= '9' || char == '_' {
			continue
		}
		return false
	}
	return true
}

func validPreferenceValue(value string) bool {
	if len(value) < 1 || len(value) > 64 {
		return false
	}
	for _, char := range value {
		if char >= 'A' && char <= 'Z' || char >= 'a' && char <= 'z' || char >= '0' && char <= '9' || strings.ContainsRune("_.-", char) {
			continue
		}
		return false
	}
	return true
}

func preferenceControlField(key string) bool {
	switch key {
	case "csrf_token", "code", "redirect", "action", "consent_form", "consent_preferences", "consent_analytics", "ccpa_opt_out":
		return true
	default:
		return false
	}
}

func (s *Server) preferenceRedirectTarget(r *http.Request, defaultPath string) string {
	baseURL := s.resolveRequestURL(r).baseURL
	fallback := prefixURLPath(baseURL, defaultPath)
	if value := r.FormValue("redirect"); validPreferenceRedirect(value) && !preferenceRedirectLoop(value, baseURL) {
		return value
	}
	if referer, err := url.Parse(r.Header.Get("Referer")); err == nil && referer.Scheme != "" && referer.Host != "" &&
		strings.EqualFold(referer.Host, r.Host) && (referer.Scheme == "http" || referer.Scheme == "https") &&
		validPreferenceRedirect(referer.RequestURI()) && !preferenceRedirectLoop(referer.RequestURI(), baseURL) {
		return referer.RequestURI()
	}
	return fallback
}

func validPreferenceRedirect(value string) bool {
	if !strings.HasPrefix(value, "/") || strings.HasPrefix(value, "//") || strings.HasPrefix(value, "/\\") || strings.ContainsAny(value, "\r\n") {
		return false
	}
	parsed, err := url.Parse(value)
	return err == nil && !parsed.IsAbs() && parsed.Host == "" && parsed.User == nil && parsed.Fragment == "" && parsed.Path != ""
}

func preferenceRedirectLoop(value, baseURL string) bool {
	parsed, err := url.Parse(value)
	if err != nil {
		return true
	}
	for _, route := range []string{"/server/preferences", "/server/preferences/sync", "/server/preferences/sync/import"} {
		if parsed.Path == route || baseURL != "" && parsed.Path == prefixURLPath(baseURL, route) {
			return true
		}
	}
	return false
}

func (s *Server) validPreferenceCSRF(w http.ResponseWriter, r *http.Request) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	var err error
	if strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "multipart/form-data") {
		err = r.ParseMultipartForm(8 << 10)
	} else {
		err = r.ParseForm()
	}
	if err != nil {
		localizedHTTPError(w, r, "error.invalid_request", http.StatusBadRequest)
		return false
	}
	return true
}
