package server

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

var announcementIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

func (s *Server) dismissAnnouncement(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	if err := r.ParseForm(); err != nil {
		localizedHTTPError(w, r, "error.invalid_request", http.StatusBadRequest)
		return
	}
	id := strings.TrimSpace(r.FormValue("id"))
	if !announcementIDPattern.MatchString(id) {
		localizedHTTPError(w, r, "error.invalid_request", http.StatusBadRequest)
		return
	}
	baseURL := s.resolveRequestURL(r).baseURL
	returnTo := announcementRedirectTarget(r.FormValue("return_to"), baseURL)
	ids := make([]string, 0, 8)
	seen := make(map[string]struct{})
	if existing, err := r.Cookie("dismissed_announcements"); err == nil {
		for _, existingID := range strings.Split(existing.Value, ",") {
			if announcementIDPattern.MatchString(existingID) {
				if _, found := seen[existingID]; !found {
					seen[existingID] = struct{}{}
					ids = append(ids, existingID)
				}
			}
		}
	}
	if _, found := seen[id]; !found {
		ids = append(ids, id)
	}
	http.SetCookie(w, &http.Cookie{
		Name: "dismissed_announcements", Value: strings.Join(ids, ","),
		Path: prefixURLPath(baseURL, "/"), HttpOnly: true, Secure: s.ownerCookieSecure(r),
		SameSite: http.SameSiteLaxMode, MaxAge: 86400 * 365,
	})
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, returnTo, http.StatusSeeOther)
}

func announcementRedirectTarget(value, baseURL string) string {
	fallback := prefixURLPath(baseURL, "/")
	if value == "" || !strings.HasPrefix(value, "/") || strings.HasPrefix(value, "//") || strings.ContainsAny(value, "\\\r\n") {
		return fallback
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.IsAbs() || parsed.Host != "" || parsed.User != nil || parsed.Fragment != "" || parsed.Path == "" || strings.HasPrefix(parsed.EscapedPath(), "//") {
		return fallback
	}
	return value
}
