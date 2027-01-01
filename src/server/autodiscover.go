package server

import (
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
)

type autodiscoverData struct {
	Name          string                       `json:"name"`
	Version       string                       `json:"version"`
	API           autodiscoverAPI              `json:"api"`
	Onion         string                       `json:"onion,omitempty"`
	I2P           string                       `json:"i2p,omitempty"`
	CLIVersions   map[string]map[string]string `json:"cli_versions"`
	CLIMinVersion string                       `json:"cli_min_version,omitempty"`
	URLs          []string                     `json:"urls"`
}

type autodiscoverAPI struct {
	CurrentVersion string `json:"current_version"`
}

type autodiscoverResponse struct {
	OK   bool             `json:"ok"`
	Data autodiscoverData `json:"data"`
}

func (s *Server) apiAutodiscover(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, autodiscoverResponse{OK: true, Data: s.autodiscoverData(r)})
}

func (s *Server) autodiscoverData(r *http.Request) autodiscoverData {
	cliVersions, _, cliMinVersion := s.publishedCLIBinaries()
	urls := make([]string, 0, len(s.PublicDomains)+1)
	s.databaseHealthMu.RLock()
	torHealth, i2pHealth := s.torHealth, s.i2pHealth
	s.databaseHealthMu.RUnlock()
	host := strings.TrimSpace(r.Host)
	if !s.isOverlayRequest(r) {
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
	return autodiscoverData{
		Name: "dict", Version: s.Version, API: autodiscoverAPI{CurrentVersion: apiVersion},
		Onion: torHealth.Hostname, I2P: i2pHealth.Hostname,
		CLIVersions: cliVersions, CLIMinVersion: cliMinVersion, URLs: urls,
	}
}

func (s *Server) allowsDiscoveryHost(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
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
	for _, learned := range s.learnedOriginSnapshot() {
		if origin, ok := canonicalCORSOrigin(learned); ok {
			parsed, err := url.Parse(origin)
			if err == nil && strings.EqualFold(parsed.Hostname(), host) {
				return true
			}
		}
	}
	if len(s.PublicDomains) == 0 && nodeIdentityHost(host) {
		return true
	}
	return false
}

func nodeIdentityHost(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return true
	}
	if hostname, err := os.Hostname(); err == nil && strings.EqualFold(strings.TrimSuffix(hostname, "."), host) {
		return true
	}
	interfaces, err := net.Interfaces()
	if err != nil {
		return false
	}
	for _, networkInterface := range interfaces {
		addresses, err := networkInterface.Addrs()
		if err != nil {
			continue
		}
		for _, address := range addresses {
			var ip net.IP
			switch value := address.(type) {
			case *net.IPNet:
				ip = value.IP
			case *net.IPAddr:
				ip = value.IP
			}
			if ip != nil && ip.String() == host {
				return true
			}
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

func appendUniqueURL(urls []string, value string) []string {
	for _, current := range urls {
		if current == value {
			return urls
		}
	}
	return append(urls, value)
}
