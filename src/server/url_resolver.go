package server

import (
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"

	"golang.org/x/net/publicsuffix"
)

type resolvedURL struct {
	proto   string
	fqdn    string
	port    string
	baseURL string
}

func (s *Server) GetURLVars(r *http.Request) (proto, fqdn, port string) {
	resolved := s.resolveRequestURL(r)
	return resolved.proto, resolved.fqdn, resolved.port
}

func (s *Server) BuildURL(r *http.Request, path string) string {
	resolved := s.resolveRequestURL(r)
	path = prefixURLPath(resolved.baseURL, path)
	if resolved.fqdn == "" {
		return path
	}
	host := resolved.fqdn
	if resolved.port != "" {
		host = net.JoinHostPort(strings.Trim(host, "[]"), resolved.port)
	} else if strings.Contains(host, ":") {
		host = "[" + strings.Trim(host, "[]") + "]"
	}
	return resolved.proto + "://" + host + path
}

func (s *Server) BuildAbsoluteURL(r *http.Request, path string) (string, bool) {
	resolved := s.resolveRequestURL(r)
	if resolved.fqdn == "" {
		return "", false
	}
	return s.BuildURL(r, path), true
}

func (s *Server) BuildStartupURL(path string) (string, bool) {
	settings := s.currentCORSSettings()
	if len(settings.PublicDomains) == 0 {
		settings.PublicDomains = s.PublicDomains
	}
	resolved := resolvedURL{proto: "http", baseURL: normalizeBaseURL(settings.BaseURL)}
	if settings.TLSOnly || settings.ListenPort == 443 {
		resolved.proto = "https"
	}
	if len(settings.PublicDomains) > 0 {
		if configuredScheme := configuredDomainScheme(settings.PublicDomains[0]); configuredScheme != "" {
			resolved.proto = configuredScheme
		}
		resolved.fqdn = configuredDomainHost(settings.PublicDomains[0])
	}
	if resolved.fqdn == "" {
		resolved.fqdn = s.firstSafeNodeHostname()
	}
	if resolved.fqdn == "" {
		return "", false
	}
	resolved.port = formatPort(strconv.Itoa(settings.ListenPort), resolved.proto)
	return buildResolvedURL(resolved, path), true
}

func (s *Server) resolveRequestURL(r *http.Request) resolvedURL {
	settings := s.currentCORSSettings()
	if len(settings.PublicDomains) == 0 {
		settings.PublicDomains = s.PublicDomains
	}
	resolved := resolvedURL{proto: "http", baseURL: normalizeBaseURL(settings.BaseURL)}
	if settings.TLSOnly {
		resolved.proto = "https"
	}
	if r == nil {
		return resolved
	}
	if s.isOverlayRequest(r) {
		resolved.proto = "http"
		resolved.fqdn = s.overlayAddressForRequest(r)
		return resolved
	}
	trustedPeer := trustedProxyPeer(r.RemoteAddr, settings)
	if trustedPeer {
		resolved.proto = forwardedScheme(r)
		resolved.baseURL = forwardedBaseURL(r, settings.BaseURL)
		if host := forwardedHost(r); host != "" {
			resolved.fqdn, resolved.port = parseRequestHost(host)
			if resolved.fqdn != "" {
				port := forwardedPort(r)
				if port != "" {
					resolved.port = port
				}
			}
		}
	}
	if r.TLS != nil && !trustedPeer {
		resolved.proto = "https"
	}
	if resolved.fqdn == "" {
		if host, hostPort := parseRequestHost(r.Host); host != "" && s.isOwnURLHost(host) {
			resolved.fqdn = host
			resolved.port = hostPort
		}
	}
	if resolved.fqdn == "" && len(settings.PublicDomains) > 0 {
		if configuredScheme := configuredDomainScheme(settings.PublicDomains[0]); configuredScheme != "" {
			resolved.proto = configuredScheme
		}
		resolved.fqdn = configuredDomainHost(settings.PublicDomains[0])
	}
	if resolved.fqdn == "" {
		resolved.fqdn = s.firstSafeNodeHostname()
	}
	if resolved.port == "" {
		listenPort := settings.ListenPort
		if resolved.proto == "https" && settings.HTTPSListenPort > 0 {
			listenPort = settings.HTTPSListenPort
		}
		resolved.port = formatPort(strconv.Itoa(listenPort), resolved.proto)
	}
	resolved.port = formatPort(resolved.port, resolved.proto)
	return resolved
}

func (s *Server) resolvedOrigin(r *http.Request) (string, bool) {
	resolved := s.resolveRequestURL(r)
	if resolved.fqdn == "" {
		return "", false
	}
	host := resolved.fqdn
	if resolved.port != "" {
		host = net.JoinHostPort(strings.Trim(host, "[]"), resolved.port)
	} else if strings.Contains(host, ":") {
		host = "[" + strings.Trim(host, "[]") + "]"
	}
	return resolved.proto + "://" + host, true
}

func (s *Server) isOwnURLHost(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if s.isOverlayHost(host) {
		return true
	}
	domains := s.PublicDomains
	if len(s.currentCORSSettings().PublicDomains) > 0 {
		domains = s.currentCORSSettings().PublicDomains
	}
	for _, domain := range domains {
		if strings.EqualFold(configuredDomainHost(domain), host) {
			return true
		}
	}
	if wildcard := inferredWildcardDomain(domainHosts(domains)); wildcard != "" && strings.HasSuffix(host, "."+strings.TrimPrefix(wildcard, "*.")) {
		return true
	}
	for _, origin := range s.learnedOriginSnapshot() {
		parsed, err := url.Parse(origin)
		if err == nil && strings.EqualFold(parsed.Hostname(), host) {
			return true
		}
	}
	if wildcard := s.learnedWildcardDomain(domains); wildcard != "" && strings.HasSuffix(host, "."+strings.TrimPrefix(wildcard, "*.")) {
		return true
	}
	return len(domains) == 0 && nodeIdentityHost(host) && !strings.EqualFold(host, "localhost") && !strings.HasSuffix(host, ".localhost")
}

// HTTPSRedirectHandler redirects clearnet HTTP requests to the configured HTTPS listener.
func (s *Server) HTTPSRedirectHandler(next http.Handler, httpsPort int) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		if host == "" {
			host = strings.Trim(r.RemoteAddr, "[]")
		}
		if peer, err := netip.ParseAddr(host); err == nil && peer.IsLoopback() {
			next.ServeHTTP(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/.well-known/acme-challenge/") || s.isOverlayRequest(r) {
			next.ServeHTTP(w, r)
			return
		}
		resolved := s.resolveRequestURL(r)
		requestHost, _ := parseRequestHost(r.Host)
		if requestHost == "" || !s.isOwnURLHost(requestHost) {
			requestHost = resolved.fqdn
		}
		if requestHost == "" {
			http.Error(w, "HTTPS host is unavailable", http.StatusBadRequest)
			return
		}
		targetHost := requestHost
		if httpsPort != 443 {
			targetHost = net.JoinHostPort(strings.Trim(requestHost, "[]"), strconv.Itoa(httpsPort))
		} else if strings.Contains(requestHost, ":") {
			targetHost = "[" + strings.Trim(requestHost, "[]") + "]"
		}
		location := "https://" + targetHost + r.URL.RequestURI()
		http.Redirect(w, r, location, http.StatusPermanentRedirect)
	})
}

func domainHosts(domains []string) []string {
	hosts := make([]string, 0, len(domains))
	for _, domain := range domains {
		if host := configuredDomainHost(domain); host != "" {
			hosts = append(hosts, host)
		}
	}
	return hosts
}

func inferredWildcardDomain(hosts []string) string {
	unique := make(map[string]struct{}, len(hosts))
	base := ""
	for _, host := range hosts {
		host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
		if host == "" || net.ParseIP(host) != nil {
			continue
		}
		registrable, err := publicsuffix.EffectiveTLDPlusOne(host)
		if err != nil {
			continue
		}
		if base == "" {
			base = registrable
		} else if base != registrable {
			return ""
		}
		unique[host] = struct{}{}
	}
	if len(unique) < 2 || base == "" {
		return ""
	}
	return "*." + base
}

func (s *Server) GetWildcardDomain() string {
	settings := s.currentCORSSettings()
	domains := settings.PublicDomains
	if len(domains) == 0 {
		domains = s.PublicDomains
	}
	return s.learnedWildcardDomain(domains)
}

func (s *Server) learnedWildcardDomain(domains []string) string {
	hosts := domainHosts(domains)
	s.originMu.Lock()
	for host := range s.learnedHosts {
		hosts = append(hosts, host)
	}
	s.originMu.Unlock()
	return inferredWildcardDomain(hosts)
}

func configuredDomainHost(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	if strings.Contains(value, "://") {
		parsed, err := url.Parse(value)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.User != nil {
			return ""
		}
		value = parsed.Host
	}
	host, _ := parseRequestHost(value)
	return strings.ToLower(strings.TrimSuffix(host, "."))
}

func configuredDomainScheme(value string) string {
	parsed, err := url.Parse(strings.TrimSpace(value))
	if err == nil && (parsed.Scheme == "http" || parsed.Scheme == "https") && parsed.Host != "" && parsed.User == nil {
		return parsed.Scheme
	}
	return ""
}

func forwardedHost(r *http.Request) string {
	for _, name := range []string{"X-Forwarded-Host", "X-Real-Host", "X-Original-Host"} {
		if value := firstForwardedValue(r.Header.Get(name)); value != "" {
			return value
		}
	}
	return ""
}

func forwardedScheme(r *http.Request) string {
	for _, value := range []string{
		firstForwardedValue(r.Header.Get("X-Forwarded-Proto")),
	} {
		if value == "http" || value == "https" {
			return value
		}
	}
	ssl := strings.ToLower(strings.TrimSpace(firstForwardedValue(r.Header.Get("X-Forwarded-Ssl"))))
	if ssl == "on" || ssl == "1" || strings.EqualFold(firstForwardedValue(r.Header.Get("Front-End-Https")), "on") {
		return "https"
	}
	if value := strings.ToLower(firstForwardedValue(r.Header.Get("X-Url-Scheme"))); value == "http" || value == "https" {
		return value
	}
	if r.TLS != nil {
		return "https"
	}
	return "http"
}

func forwardedPort(r *http.Request) string {
	for _, name := range []string{"X-Forwarded-Port", "X-Real-Port"} {
		value := firstForwardedValue(r.Header.Get(name))
		port, err := strconv.Atoi(value)
		if err == nil && port >= 1 && port <= 65535 {
			return strconv.Itoa(port)
		}
	}
	return ""
}

func forwardedBaseURL(r *http.Request, fallback string) string {
	for _, name := range []string{"X-Forwarded-Prefix", "X-Forwarded-Path", "X-Script-Name"} {
		if value := firstForwardedValue(r.Header.Get(name)); validBaseURL(value) {
			return normalizeBaseURL(value)
		}
	}
	return normalizeBaseURL(fallback)
}

func normalizeBaseURL(value string) string {
	value = strings.TrimSpace(value)
	if value == "" || value == "/" {
		return ""
	}
	if !validBaseURL(value) {
		return ""
	}
	return "/" + strings.Trim(value, "/")
}

func validBaseURL(value string) bool {
	if value == "" || value == "/" {
		return true
	}
	if !strings.HasPrefix(value, "/") || strings.HasPrefix(value, "//") || strings.ContainsAny(value, "\\?#\r\n") {
		return false
	}
	for _, segment := range strings.Split(value, "/") {
		if segment == "." || segment == ".." {
			return false
		}
	}
	return true
}

func prefixURLPath(prefix, value string) string {
	if value == "" {
		value = "/"
	}
	if !strings.HasPrefix(value, "/") {
		value = "/" + value
	}
	if prefix == "" || value == prefix || strings.HasPrefix(value, prefix+"/") {
		return value
	}
	return prefix + value
}

func templatePath(prefix, value string) string {
	if value == "" || strings.HasPrefix(value, "#") {
		return value
	}
	if parsed, err := url.Parse(value); err == nil && parsed.IsAbs() {
		return value
	}
	if !strings.HasPrefix(value, "/") {
		return value
	}
	return prefixURLPath(normalizeBaseURL(prefix), value)
}

func parseRequestHost(value string) (host, port string) {
	value = strings.TrimSpace(value)
	if value == "" || strings.ContainsAny(value, " /\\\t\r\n") {
		return "", ""
	}
	parsed, err := url.Parse("//" + value)
	if err != nil || parsed.Host == "" || parsed.User != nil {
		return "", ""
	}
	host = strings.TrimSuffix(parsed.Hostname(), ".")
	if !validDiscoveryHostname(host) {
		return "", ""
	}
	port = parsed.Port()
	if port != "" {
		value, err := strconv.Atoi(port)
		if err != nil || value < 1 || value > 65535 {
			return "", ""
		}
	}
	return strings.ToLower(host), port
}

func formatPort(port, proto string) string {
	if proto == "http" && port == "80" || proto == "https" && port == "443" {
		return ""
	}
	if value, err := strconv.Atoi(port); err == nil && value >= 1 && value <= 65535 {
		return port
	}
	return ""
}

func buildResolvedURL(resolved resolvedURL, value string) string {
	path := prefixURLPath(resolved.baseURL, value)
	host := resolved.fqdn
	if resolved.port != "" {
		host = net.JoinHostPort(strings.Trim(host, "[]"), resolved.port)
	} else if strings.Contains(host, ":") {
		host = "[" + strings.Trim(host, "[]") + "]"
	}
	return resolved.proto + "://" + host + path
}

func firstSafeNodeHostname() string {
	if hostname, err := os.Hostname(); err == nil && validDiscoveryHostname(hostname) {
		return strings.ToLower(hostname)
	}
	if hostname := os.Getenv("HOSTNAME"); validDiscoveryHostname(hostname) {
		return strings.ToLower(hostname)
	}
	return ""
}

func (s *Server) firstSafeNodeHostname() string {
	if hostname := firstSafeNodeHostname(); hostname != "" {
		return hostname
	}
	if address := s.GlobalIP(); address != "" {
		return address
	}
	return GlobalPublicIP()
}
