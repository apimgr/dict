package server

import (
	"net/http"
	"strings"
)

func normalizeRobotsPaths(paths []string) []string {
	result := make([]string, 0, len(paths))
	seen := make(map[string]struct{}, len(paths))
	for _, path := range paths {
		path = strings.TrimSpace(path)
		if path == "" || path[0] != '/' || strings.ContainsAny(path, " \t\r\n#") {
			continue
		}
		if _, exists := seen[path]; exists {
			continue
		}
		seen[path] = struct{}{}
		result = append(result, path)
	}
	return result
}

func robotsPathAllowed(path string, settings RobotsSettings) bool {
	if len(normalizeRobotsPaths(settings.Allow)) == 0 {
		settings.Allow = []string{"/", "/api"}
	}
	allowed := false
	for _, rule := range settings.Allow {
		if robotsRuleMatches(path, rule) {
			allowed = true
			break
		}
	}
	if !allowed {
		return false
	}
	for _, rule := range settings.Deny {
		if robotsRuleMatches(path, rule) {
			return false
		}
	}
	return true
}

func robotsRuleMatches(path, rule string) bool {
	rule = strings.TrimSpace(rule)
	if rule == "" {
		return false
	}
	if rule == "/" {
		return strings.HasPrefix(path, "/")
	}
	if strings.HasSuffix(rule, "/") {
		return strings.HasPrefix(path, rule)
	}
	return path == rule || strings.HasPrefix(path, rule+"/")
}

func (s *Server) robots(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/robots.txt" {
		http.NotFound(w, r)
		return
	}
	settings := s.currentRobotsSettings()
	allow := normalizeRobotsPaths(settings.Allow)
	deny := normalizeRobotsPaths(settings.Deny)
	sitemapURL, ok := s.BuildAbsoluteURL(r, "/sitemap.xml")
	if !ok {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte(robotsText(allow, deny, sitemapURL)))
}

func robotsText(allow, deny []string, sitemapURL string) string {
	var output strings.Builder
	output.WriteString("User-agent: *\n")
	for _, rule := range allow {
		output.WriteString("Allow: ")
		output.WriteString(rule)
		output.WriteByte('\n')
	}
	for _, rule := range deny {
		output.WriteString("Disallow: ")
		output.WriteString(rule)
		output.WriteByte('\n')
	}
	output.WriteString("Sitemap: ")
	output.WriteString(sitemapURL)
	output.WriteByte('\n')
	return output.String()
}
