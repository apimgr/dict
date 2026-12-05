package server

import (
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

func (s *Server) apiAutodiscover(w http.ResponseWriter, r *http.Request) {
	urls := make([]string, 0, len(s.PublicDomains)+1)
	host := strings.TrimSpace(r.Host)
	if !isOverlayHost(host) {
		scheme := "http"
		if r.TLS != nil {
			scheme = "https"
		}
		if origin, ok := discoveryOrigin(scheme, host); ok && s.allowsDiscoveryHost(origin.Hostname()) {
			urls = appendUniqueURL(urls, origin.String())
		}
		for _, domain := range s.PublicDomains {
			domain = strings.TrimSpace(domain)
			if domain == "" {
				continue
			}
			domainScheme := scheme
			if strings.Contains(domain, "://") {
				parsed, err := url.Parse(domain)
				if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" || parsed.User != nil || parsed.Path != "" && parsed.Path != "/" || parsed.RawQuery != "" || parsed.Fragment != "" {
					continue
				}
				domainScheme = parsed.Scheme
				domain = parsed.Host
			}
			if origin, ok := discoveryOrigin(domainScheme, domain); ok {
				urls = appendUniqueURL(urls, origin.String())
			}
		}
	}
	data := map[string]any{
		"name":            "dict",
		"version":         s.Version,
		"api":             map[string]string{"current_version": apiVersion},
		"cli_versions":    map[string]map[string]string{},
		"cli_min_version": "",
		"urls":            urls,
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": data})
}

func (s *Server) allowsDiscoveryHost(host string) bool {
	if len(s.PublicDomains) == 0 {
		return true
	}
	for _, domain := range s.PublicDomains {
		domain = strings.TrimSpace(domain)
		if strings.Contains(domain, "://") {
			parsedURL, err := url.Parse(domain)
			if err != nil || (parsedURL.Scheme != "http" && parsedURL.Scheme != "https") || parsedURL.Host == "" || parsedURL.User != nil || parsedURL.Path != "" && parsedURL.Path != "/" || parsedURL.RawQuery != "" || parsedURL.Fragment != "" {
				continue
			}
			domain = parsedURL.Host
		}
		parsed, ok := discoveryOrigin("http", domain)
		if ok && strings.EqualFold(parsed.Hostname(), host) {
			return true
		}
	}
	return false
}

func discoveryOrigin(scheme, host string) (*url.URL, bool) {
	if scheme != "http" && scheme != "https" {
		return nil, false
	}
	parsed, err := url.Parse(scheme + "://" + strings.TrimSpace(host))
	if err != nil || parsed.Host == "" || parsed.User != nil || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, false
	}
	hostname := parsed.Hostname()
	if !validDiscoveryHostname(hostname) {
		return nil, false
	}
	if port := parsed.Port(); port != "" {
		value, err := strconv.Atoi(port)
		if err != nil || value < 1 || value > 65535 {
			return nil, false
		}
	}
	parsed.Host = strings.ToLower(parsed.Host)
	if scheme == "http" && parsed.Port() == "80" || scheme == "https" && parsed.Port() == "443" {
		parsed.Host = parsed.Hostname()
		if strings.Contains(parsed.Hostname(), ":") {
			parsed.Host = "[" + parsed.Hostname() + "]"
		}
	}
	return parsed, true
}

func validDiscoveryHostname(host string) bool {
	if host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") || strings.HasSuffix(strings.ToLower(host), ".localhost") {
		return false
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsGlobalUnicast() && !ip.IsPrivate() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast()
	}
	if len(host) > 253 || strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") {
		return false
	}
	for _, label := range strings.Split(strings.ToLower(host), ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, char := range label {
			if char < '0' && char != '-' || char > '9' && char < 'a' || char > 'z' {
				return false
			}
		}
	}
	return true
}

func isOverlayHost(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if strings.Contains(host, ":") {
		parsed, err := url.Parse("http://" + host)
		if err == nil {
			host = parsed.Hostname()
		}
	}
	return strings.HasSuffix(host, ".onion") || strings.HasSuffix(host, ".b32.i2p")
}

func appendUniqueURL(urls []string, value string) []string {
	for _, current := range urls {
		if current == value {
			return urls
		}
	}
	return append(urls, value)
}
