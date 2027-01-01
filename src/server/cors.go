package server

import (
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/rs/cors"
)

const corsAllowedHeaders = "Content-Type, Accept, X-Requested-With, Authorization, X-CSRF-Token, X-XSRF-Token, MCP-Protocol-Version, Mcp-Method, Mcp-Name"

// CORSSettings contains the effective cross-origin and trusted-proxy policy.
type CORSSettings struct {
	Policy            string
	PublicDomains     []string
	TrustedProxies    []string
	ListenAddress     string
	ListenPort        int
	HTTPSListenPort   int
	TLSOnly           bool
	BaseURL           string
	HSTSEnabled       bool
	HSTSMaxAge        int
	HSTSSubdomains    bool
	HSTSPreload       bool
	ReportsEnabled    bool
	ReportsSampleRate float64
	ReportsPerMinute  int
	ReportsBurst      int
	CSPEnabled        bool
	CSPMode           string
	Development       bool
	CSPDirectives     map[string]string
	NELEnabled        bool
	NELMaxAge         int
	NELSubdomains     bool
	NELSampleRate     float64
	HeaderProfile     HeaderProfile
	COOP              string
	COEP              string
	CORP              string
	ReferrerPolicy    string
	HonorSecGPC       *bool
	HonorDNT          bool
	Learning          bool
	MinSamples        int
	SampleWindow      time.Duration
	IPHeader          string
	LogChanges        bool
	LiveReload        bool
}

func (s *Server) SetCORSSettings(settings CORSSettings) {
	validateHeaderProfile(settings.HeaderProfile)
	if settings.Policy == "" && settings.MinSamples == 0 {
		settings.Policy = "*"
	}
	if settings.MinSamples < 1 {
		settings.MinSamples = 3
	}
	if settings.CSPMode == "" {
		settings.CSPMode = "enforce"
	}
	if settings.Development {
		settings.CSPMode = "report-only"
	}
	if settings.NELSampleRate < 0 || settings.NELSampleRate > 1 {
		settings.NELSampleRate = 1
	}
	if settings.HSTSMaxAge < 0 {
		settings.HSTSMaxAge = 0
	}
	if settings.ReportsPerMinute < 1 {
		settings.ReportsPerMinute = 60
	}
	if settings.ReportsBurst < 1 {
		settings.ReportsBurst = 10
	}
	if settings.ReportsSampleRate < 0 || settings.ReportsSampleRate > 1 {
		settings.ReportsSampleRate = 1
	}
	if settings.SampleWindow < time.Minute {
		settings.SampleWindow = 5 * time.Minute
	}
	settings.PublicDomains = append([]string(nil), settings.PublicDomains...)
	settings.TrustedProxies = append([]string(nil), settings.TrustedProxies...)
	settings.CSPDirectives = cloneStringMap(settings.CSPDirectives)
	settings.HeaderProfile.Compliance = append([]string(nil), settings.HeaderProfile.Compliance...)
	settings.HeaderProfile.DataClass = append([]string(nil), settings.HeaderProfile.DataClass...)
	if settings.HonorSecGPC != nil {
		honorSecGPC := *settings.HonorSecGPC
		settings.HonorSecGPC = &honorSecGPC
	}
	s.corsMu.Lock()
	s.corsSettings = settings
	s.corsMu.Unlock()
	s.responseCacheGeneration.Add(1)
	if settings.LiveReload {
		s.originMu.Lock()
		for host := range s.learnedHosts {
			for origin := range s.hostOrigins[host] {
				s.learnedOrigins[origin] = struct{}{}
			}
		}
		s.originMu.Unlock()
	}
}

func validateHeaderProfile(profile HeaderProfile) {
	if audience := strings.ToLower(strings.TrimSpace(profile.Audience)); audience != "" && audience != "everyone" && audience != "children" && audience != "financial" {
		log.Printf("unknown IDEA.md header profile audience %q ignored", profile.Audience)
	}
	for _, label := range profile.Compliance {
		value := strings.ToLower(strings.TrimSpace(label))
		if value == "coppa" || value == "hipaa" || value == "pci-dss" || value == "gdpr" || value == "ccpa" || value == "ukgdpr" || value == "lgpd" || value == "glba" || value == "ferpa" {
			continue
		}
		log.Printf("unknown IDEA.md header profile compliance label %q ignored", label)
	}
	for _, label := range profile.DataClass {
		value := strings.ToLower(strings.TrimSpace(label))
		if value == "phi" || value == "cardholder" || value == "education_records" {
			continue
		}
		log.Printf("unknown IDEA.md header profile data_class label %q ignored", label)
	}
}

func (s *Server) currentCORSSettings() CORSSettings {
	s.corsMu.RLock()
	settings := s.corsSettings
	s.corsMu.RUnlock()
	if settings.Policy == "" && settings.MinSamples == 0 {
		settings.Policy = "*"
		settings.MinSamples = 3
		settings.SampleWindow = 5 * time.Minute
		settings.CSPEnabled = true
		settings.CSPMode = "enforce"
		settings.ReportsEnabled = true
		settings.ReportsSampleRate = 1
		settings.ReportsPerMinute = 60
		settings.ReportsBurst = 10
		settings.NELEnabled = true
		settings.NELMaxAge = 2592000
		settings.NELSubdomains = true
		settings.NELSampleRate = 1
	}
	if settings.HSTSMaxAge == 0 {
		settings.HSTSMaxAge = 63072000
	}
	return settings
}

func (s *Server) observeProxyOrigin(r *http.Request, settings CORSSettings) {
	if !settings.Learning || !trustedProxyPeer(r.RemoteAddr, settings) {
		return
	}
	origin, ok := forwardedOrigin(r)
	if !ok {
		return
	}
	parsed, err := url.Parse(origin)
	if err != nil {
		return
	}
	host := strings.ToLower(parsed.Hostname())
	domains := settings.PublicDomains
	if len(domains) == 0 {
		domains = s.PublicDomains
	}
	if len(domains) > 1 {
		return
	}
	if len(domains) == 1 {
		base := configuredDomainHost(domains[0])
		if base == "" || host == base || !strings.HasSuffix(host, "."+base) {
			return
		}
	}
	now := time.Now()
	cutoff := now.Add(-settings.SampleWindow)
	s.originMu.Lock()
	if s.originSamples == nil {
		s.originSamples = make(map[string][]time.Time)
	}
	if s.learnedHosts == nil {
		s.learnedHosts = make(map[string]struct{})
	}
	if s.learnedOrigins == nil {
		s.learnedOrigins = make(map[string]struct{})
	}
	for candidate, candidateSamples := range s.originSamples {
		keptSamples := candidateSamples[:0]
		for _, sample := range candidateSamples {
			if !sample.Before(cutoff) {
				keptSamples = append(keptSamples, sample)
			}
		}
		if len(keptSamples) == 0 {
			delete(s.originSamples, candidate)
		} else {
			s.originSamples[candidate] = keptSamples
		}
	}
	samples := s.originSamples[host]
	samples = append(samples, now)
	s.originSamples[host] = samples
	_, learned := s.learnedHosts[host]
	if !learned && len(samples) >= settings.MinSamples {
		s.learnedHosts[host] = struct{}{}
		learned = true
		if settings.LogChanges {
			log.Printf("learned trusted proxy host %s", host)
		}
	}
	if learned {
		if s.hostOrigins == nil {
			s.hostOrigins = make(map[string]map[string]struct{})
		}
		if s.hostOrigins[host] == nil {
			s.hostOrigins[host] = make(map[string]struct{})
		}
		s.hostOrigins[host][origin] = struct{}{}
		if settings.LiveReload {
			s.learnedOrigins[origin] = struct{}{}
		}
	}
	s.originMu.Unlock()
}

func (s *Server) learnedOriginSnapshot() []string {
	s.originMu.Lock()
	origins := make([]string, 0, len(s.learnedOrigins))
	for origin := range s.learnedOrigins {
		origins = append(origins, origin)
	}
	s.originMu.Unlock()
	return origins
}

func (s *Server) cspConnectSources() string {
	sources := map[string]struct{}{"'self'": {}}
	domains := s.currentCORSSettings().PublicDomains
	if len(domains) == 0 {
		domains = s.PublicDomains
	}
	for _, domain := range domains {
		domain = strings.TrimSpace(domain)
		if domain == "" {
			continue
		}
		if strings.Contains(domain, "://") {
			parsed, err := url.Parse(domain)
			if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" || parsed.User != nil || parsed.Path != "" && parsed.Path != "/" || parsed.RawQuery != "" || parsed.Fragment != "" {
				continue
			}
			domain = parsed.Host
		}
		if origin, ok := discoveryOrigin("https", domain); ok {
			sources[origin.String()] = struct{}{}
		}
	}
	for _, learned := range s.learnedOriginSnapshot() {
		if origin, ok := canonicalCORSOrigin(learned); ok {
			sources[origin] = struct{}{}
		}
	}
	ordered := make([]string, 0, len(sources))
	for source := range sources {
		ordered = append(ordered, source)
	}
	sort.Strings(ordered)
	return strings.Join(ordered, " ")
}

func (s *Server) contentSecurityPolicy(r *http.Request) string {
	settings := s.currentCORSSettings()
	defaults := map[string]string{
		"default-src": "'self'", "script-src": "'self'", "style-src": "'self' 'unsafe-inline'",
		"img-src": "'self' data: blob: https:", "font-src": "'self' data: https:", "connect-src": "'self'",
		"media-src": "'self' blob:", "worker-src": "'self' blob:", "manifest-src": "'self'",
		"frame-src": "'self'", "frame-ancestors": "'self'", "base-uri": "'self'",
		"form-action": "'self'", "object-src": "'none'",
	}
	for directive, value := range settings.CSPDirectives {
		if validCSPDirectiveValue(directive, value) {
			defaults[directive] = value
		}
	}
	defaults["connect-src"] = mergeCSPSourceValues(defaults["connect-src"], s.cspConnectSources())
	if s.trackingAllowed(r) && trackingPageRequest(r, s.resolveRequestURL(r).baseURL) {
		tracking, ok := trackerFor(s.currentTracker())
		if ok {
			defaults["script-src"] = mergeCSPSourceValues(defaults["script-src"], strings.Join(tracking.scriptSources, " "))
			defaults["connect-src"] = mergeCSPSourceValues(defaults["connect-src"], strings.Join(tracking.connectSources, " "))
			defaults["img-src"] = mergeCSPSourceValues(defaults["img-src"], strings.Join(tracking.imageSources, " "))
		}
	}
	if contactPageRequest(r, s.resolveRequestURL(r).baseURL) {
		if provider, _ := s.contactCaptchaProvider(r); provider == "recaptcha" {
			defaults["script-src"] = mergeCSPSourceValues(defaults["script-src"], "https://www.google.com/recaptcha/ https://www.gstatic.com/recaptcha/")
			defaults["frame-src"] = mergeCSPSourceValues(defaults["frame-src"], "https://www.google.com/recaptcha/")
			defaults["connect-src"] = mergeCSPSourceValues(defaults["connect-src"], "https://www.google.com/recaptcha/")
		} else if provider == "hcaptcha" {
			providerSources := "https://hcaptcha.com https://*.hcaptcha.com"
			defaults["script-src"] = mergeCSPSourceValues(defaults["script-src"], providerSources)
			defaults["frame-src"] = mergeCSPSourceValues(defaults["frame-src"], providerSources)
			defaults["connect-src"] = mergeCSPSourceValues(defaults["connect-src"], providerSources)
		}
	}
	defaults["frame-ancestors"] = mergeCSPSourceValues(defaults["frame-ancestors"], s.cspConnectSources())
	defaults["form-action"] = mergeCSPSourceValues(defaults["form-action"], s.cspConnectSources())
	order := []string{"default-src", "script-src", "style-src", "img-src", "font-src", "connect-src", "media-src", "worker-src", "manifest-src", "frame-src", "frame-ancestors", "base-uri", "form-action", "object-src"}
	directives := make([]string, 0, len(order)+3)
	for _, directive := range order {
		directives = append(directives, directive+" "+defaults[directive])
	}
	if s.httpsRequest(r) {
		directives = append(directives, "upgrade-insecure-requests")
	}
	if settings.ReportsEnabled {
		reportURL := s.BuildURL(r, "/api/"+apiVersion+"/server/reports/csp")
		directives = append(directives, "report-to default", "report-uri "+reportURL)
	}
	return strings.Join(directives, "; ")
}

func contactPageRequest(r *http.Request, baseURL string) bool {
	path := strings.TrimSuffix(r.URL.Path, "/")
	if baseURL != "" && baseURL != "/" && strings.HasPrefix(path, baseURL+"/") {
		path = strings.TrimPrefix(path, baseURL)
	}
	return path == "/server/contact"
}

func mergeCSPSourceValues(values ...string) string {
	sources := make(map[string]struct{})
	for _, value := range values {
		for _, source := range strings.Fields(value) {
			sources[source] = struct{}{}
		}
	}
	ordered := make([]string, 0, len(sources))
	for source := range sources {
		ordered = append(ordered, source)
	}
	sort.Strings(ordered)
	return strings.Join(ordered, " ")
}

func cloneStringMap(values map[string]string) map[string]string {
	if len(values) == 0 {
		return nil
	}
	copy := make(map[string]string, len(values))
	for key, value := range values {
		copy[key] = value
	}
	return copy
}

func validCSPDirectiveValue(name, value string) bool {
	switch name {
	case "default-src", "script-src", "style-src", "img-src", "font-src", "connect-src", "media-src", "worker-src", "manifest-src", "frame-src", "frame-ancestors", "base-uri", "form-action", "object-src":
	default:
		return false
	}
	return !strings.ContainsAny(value, ";\r\n\x00") && strings.TrimSpace(value) == value
}

func (s *Server) httpsRequest(r *http.Request) bool {
	if s.isOverlayRequest(r) {
		return false
	}
	if r.TLS != nil {
		return true
	}
	settings := s.currentCORSSettings()
	if !trustedProxyPeer(r.RemoteAddr, settings) {
		return false
	}
	origin, ok := forwardedOrigin(r)
	return ok && strings.HasPrefix(origin, "https://")
}

func trustedProxyPeer(remoteAddress string, settings CORSSettings) bool {
	return trustedProxyAddress(normalizedClientAddress(remoteAddress), settings)
}

func trustedProxyAddress(address netip.Addr, settings CORSSettings) bool {
	if !address.IsValid() {
		return false
	}
	address = address.Unmap()
	for _, network := range alwaysTrustedProxyRanges {
		if network.Contains(address) {
			return true
		}
	}
	listenAddress := normalizedClientAddress(settings.ListenAddress)
	if listenAddress.IsValid() && !listenAddress.IsUnspecified() && listenAddress.Is4() == address.Is4() {
		prefixLength := 64
		if address.Is4() {
			prefixLength = 24
		}
		if netip.PrefixFrom(listenAddress, prefixLength).Masked().Contains(address) {
			return true
		}
	}
	for _, value := range settings.TrustedProxies {
		value = strings.TrimSpace(value)
		if network, err := netip.ParseAddr(value); err == nil && network.Unmap() == address {
			return true
		}
		if network, err := netip.ParsePrefix(value); err == nil && network.Masked().Contains(address) {
			return true
		}
	}
	return false
}

var alwaysTrustedProxyRanges = []netip.Prefix{
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
}

func forwardedOrigin(r *http.Request) (string, bool) {
	host := firstForwardedValue(r.Header.Get("X-Forwarded-Host"))
	if host == "" {
		host = firstForwardedValue(r.Header.Get("X-Real-Host"))
	}
	if host == "" {
		host = firstForwardedValue(r.Header.Get("X-Original-Host"))
	}
	if host == "" {
		return "", false
	}
	scheme := strings.ToLower(firstForwardedValue(r.Header.Get("X-Forwarded-Proto")))
	if scheme == "" {
		ssl := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Forwarded-Ssl")))
		if ssl == "on" || ssl == "1" || strings.EqualFold(r.Header.Get("Front-End-Https"), "on") {
			scheme = "https"
		} else {
			scheme = strings.ToLower(firstForwardedValue(r.Header.Get("X-Url-Scheme")))
		}
	}
	if scheme == "" {
		scheme = "https"
	}
	if scheme != "http" && scheme != "https" {
		return "", false
	}
	if parsed, err := url.Parse("//" + host); err == nil && parsed.Host != "" && parsed.Port() == "" {
		port := firstForwardedValue(r.Header.Get("X-Forwarded-Port"))
		if port == "" {
			port = firstForwardedValue(r.Header.Get("X-Real-Port"))
		}
		if port != "" {
			portNumber, parseErr := strconv.Atoi(port)
			if parseErr != nil || portNumber < 1 || portNumber > 65535 {
				return "", false
			}
			host = net.JoinHostPort(parsed.Hostname(), port)
		}
	}
	return canonicalCORSOrigin(scheme + "://" + host)
}

func firstForwardedValue(value string) string {
	first, _, _ := strings.Cut(value, ",")
	return strings.TrimSpace(first)
}

func canonicalCORSOrigin(value string) (string, bool) {
	origin, err := url.Parse(strings.TrimSpace(value))
	if err != nil || (origin.Scheme != "http" && origin.Scheme != "https") || origin.Host == "" || origin.User != nil || origin.Path != "" || origin.RawQuery != "" || origin.Fragment != "" {
		return "", false
	}
	if port := origin.Port(); port != "" {
		portNumber, err := strconv.Atoi(port)
		if err != nil || portNumber < 1 || portNumber > 65535 {
			return "", false
		}
	}
	host := strings.ToLower(origin.Hostname())
	if host == "" || strings.ContainsAny(host, " /\\\t\r\n") {
		return "", false
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	port := origin.Port()
	if origin.Scheme == "http" && port == "80" || origin.Scheme == "https" && port == "443" {
		port = ""
	}
	if port != "" {
		host += ":" + port
	}
	return origin.Scheme + "://" + host, true
}

func (s *Server) allowedCORSOrigin(r *http.Request, settings CORSSettings) (string, bool, bool) {
	origin, ok := canonicalCORSOrigin(r.Header.Get("Origin"))
	if !ok {
		return "", false, false
	}
	if settings.Policy == "*" {
		return "*", false, true
	}
	if settings.Policy == "" {
		return "", false, false
	}
	allowed := make(map[string]struct{})
	for _, item := range strings.Split(settings.Policy, ",") {
		item = strings.TrimSpace(item)
		if item == "fqdn" || item == "remote" {
			continue
		}
		if canonical, valid := canonicalCORSOrigin(item); valid {
			allowed[canonical] = struct{}{}
		}
	}
	for _, domain := range settings.PublicDomains {
		if canonical, valid := canonicalCORSOrigin("https://" + strings.TrimSpace(domain)); valid {
			allowed[canonical] = struct{}{}
		}
	}
	if settings.Learning {
		for _, learned := range s.learnedOriginSnapshot() {
			allowed[learned] = struct{}{}
		}
	}
	if _, exists := allowed[origin]; exists {
		return origin, true, true
	}
	return "", false, false
}

func corsMiddleware(server *Server, router chi.Routes, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		settings := server.currentCORSSettings()
		server.observeProxyOrigin(r, settings)
		preflight := r.Method == http.MethodOptions && r.Header.Get("Access-Control-Request-Method") != ""
		methods := allowedRouteMethods(router, r.URL.Path)
		if preflight {
			if len(methods) == 0 {
				next.ServeHTTP(w, r)
				return
			}
			methods = append(methods, http.MethodOptions)
		}
		options := cors.Options{
			AllowedMethods:       methods,
			AllowedHeaders:       strings.Split(corsAllowedHeaders, ", "),
			MaxAge:               86400,
			AllowCredentials:     settings.Policy != "*" && settings.Policy != "",
			OptionsSuccessStatus: http.StatusNoContent,
		}
		if settings.Policy == "*" {
			options.AllowedOrigins = []string{"*"}
		} else {
			options.AllowOriginVaryRequestFunc = func(request *http.Request, origin string) (bool, []string) {
				requestOrigin := request.Header.Get("Origin")
				if requestOrigin == "" {
					request = request.Clone(request.Context())
					request.Header = request.Header.Clone()
					request.Header.Set("Origin", origin)
				}
				_, _, allowed := server.allowedCORSOrigin(request, settings)
				if allowed {
					return true, []string{"Origin"}
				}
				return false, nil
			}
		}
		responseWriter := http.ResponseWriter(w)
		if preflight {
			responseWriter = corsPreflightWriter{ResponseWriter: w, methods: methods, headers: corsAllowedHeaders}
		}
		cors.New(options).Handler(next).ServeHTTP(responseWriter, r)
	})
}

type corsPreflightWriter struct {
	http.ResponseWriter
	methods []string
	headers string
}

func (w corsPreflightWriter) WriteHeader(status int) {
	if status == http.StatusNoContent {
		w.Header().Set("Access-Control-Allow-Methods", strings.Join(w.methods, ", "))
		w.Header().Set("Access-Control-Allow-Headers", w.headers)
	}
	w.ResponseWriter.WriteHeader(status)
}
