package server

import (
	"encoding/json"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

type trackingConfig struct {
	Type string
	ID   string
	URL  string
}

type tracker struct {
	tags           string
	body           string
	noscript       string
	scriptSources  []string
	connectSources []string
	imageSources   []string
}

var (
	googleTrackingID = regexp.MustCompile(`^(UA-[0-9]+-[0-9]+|G-[A-Z0-9]+)$`)
	trackingDomain   = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$`)
	umamiTrackingID  = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$`)
)

func validTrackingConfig(cfg trackingConfig) bool {
	kind := strings.ToLower(strings.TrimSpace(cfg.Type))
	if kind == "" || kind == "none" {
		return true
	}
	if cfg.URL != "" {
		parsed, err := url.Parse(cfg.URL)
		if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
			return false
		}
	}
	switch kind {
	case "google":
		return googleTrackingID.MatchString(cfg.ID)
	case "matomo", "piwik":
		id, err := strconv.Atoi(cfg.ID)
		return err == nil && id > 0 && cfg.URL != ""
	case "owa", "fathom", "cloudflare":
		return cfg.ID != "" && (kind == "fathom" || kind == "cloudflare" || cfg.URL != "")
	case "plausible":
		return trackingDomain.MatchString(cfg.ID) && (cfg.URL == "" || validTrackingURL(cfg.URL))
	case "umami":
		return umamiTrackingID.MatchString(cfg.ID) && cfg.URL != ""
	case "simple":
		return true
	default:
		return false
	}
}

func validTrackingURL(value string) bool {
	parsed, err := url.Parse(value)
	return err == nil && parsed.Scheme == "https" && parsed.Host != "" && parsed.User == nil && parsed.RawQuery == "" && parsed.Fragment == ""
}

func trackingOrigin(value string) string {
	parsed, err := url.Parse(value)
	if err != nil || parsed.Host == "" {
		return ""
	}
	return parsed.Scheme + "://" + parsed.Host
}

func jsString(value string) string {
	encoded, _ := json.Marshal(value)
	return string(encoded)
}

func trackerFor(cfg trackingConfig) (tracker, bool) {
	cfg.Type = strings.ToLower(strings.TrimSpace(cfg.Type))
	if cfg.Type == "" || cfg.Type == "none" || !validTrackingConfig(cfg) {
		return tracker{}, false
	}
	id := html.EscapeString(cfg.ID)
	base := strings.TrimSuffix(cfg.URL, "/")
	selfHost := trackingOrigin(cfg.URL)
	switch cfg.Type {
	case "google":
		if strings.HasPrefix(cfg.ID, "G-") {
			return tracker{
				tags:           `<script async src="https://www.googletagmanager.com/gtag/js?id=` + url.QueryEscape(cfg.ID) + `"></script>`,
				body:           "window.dataLayer=window.dataLayer||[];function gtag(){dataLayer.push(arguments);}" + "gtag('js',new Date());gtag('config'," + jsString(cfg.ID) + ");",
				scriptSources:  []string{"https://www.googletagmanager.com"},
				connectSources: []string{"https://www.google-analytics.com", "https://region1.google-analytics.com"},
			}, true
		}
		return tracker{
			tags:           `<script async src="https://www.google-analytics.com/analytics.js"></script>`,
			body:           "window.ga=window.ga||function(){(ga.q=ga.q||[]).push(arguments)};ga.l=+new Date;" + "ga('create'," + jsString(cfg.ID) + ",'auto');ga('send','pageview');",
			scriptSources:  []string{"https://www.google-analytics.com"},
			connectSources: []string{"https://www.google-analytics.com"},
		}, true
	case "matomo", "piwik":
		return tracker{
			body:          "var _paq=window._paq=window._paq||[];_paq.push(['trackPageView']);_paq.push(['enableLinkTracking']);" + "_paq.push(['setTrackerUrl'," + jsString(base+"/matomo.php") + "]);_paq.push(['setSiteId'," + jsString(cfg.ID) + "]);" + "var g=document.createElement('script');g.async=true;g.src=" + jsString(base+"/matomo.js") + ";document.head.appendChild(g);",
			scriptSources: []string{selfHost}, connectSources: []string{selfHost},
		}, true
	case "owa":
		return tracker{
			body:          "var owa_baseUrl=" + jsString(base+"/") + ";var owa_cmds=window.owa_cmds=window.owa_cmds||[];" + "owa_cmds.push(['setSiteId'," + jsString(cfg.ID) + "]);owa_cmds.push(['trackPageView']);owa_cmds.push(['trackClicks']);" + "var o=document.createElement('script');o.async=true;o.src=owa_baseUrl+'modules/base/js/owa.tracker-combined-min.js';document.head.appendChild(o);",
			scriptSources: []string{selfHost}, connectSources: []string{selfHost},
		}, true
	case "fathom":
		source, host := "https://cdn.usefathom.com/script.js", "https://cdn.usefathom.com"
		if cfg.URL != "" {
			source, host = base+"/tracker.js", selfHost
		}
		return tracker{tags: `<script src="` + html.EscapeString(source) + `" data-site="` + id + `" defer></script>`, scriptSources: []string{host}, connectSources: []string{host}}, true
	case "plausible":
		source, host := "https://plausible.io/js/script.js", "https://plausible.io"
		if cfg.URL != "" {
			source, host = base+"/js/script.js", selfHost
		}
		return tracker{tags: `<script defer data-domain="` + id + `" src="` + html.EscapeString(source) + `"></script>`, scriptSources: []string{host}, connectSources: []string{host}}, true
	case "umami":
		return tracker{tags: `<script defer src="` + html.EscapeString(base) + `/script.js" data-website-id="` + id + `"></script>`, scriptSources: []string{selfHost}, connectSources: []string{selfHost}}, true
	case "simple":
		return tracker{
			tags:          `<script async defer src="https://scripts.simpleanalyticscdn.com/latest.js"></script>`,
			noscript:      `<noscript><img src="https://queue.simpleanalyticscdn.com/noscript.gif" alt="" referrerpolicy="no-referrer-when-downgrade"></noscript>`,
			scriptSources: []string{"https://scripts.simpleanalyticscdn.com"}, connectSources: []string{"https://queue.simpleanalyticscdn.com"}, imageSources: []string{"https://queue.simpleanalyticscdn.com"},
		}, true
	case "cloudflare":
		return tracker{
			tags:          `<script defer src="https://static.cloudflareinsights.com/beacon.min.js" data-cf-beacon='{"token":"` + id + `"}'></script>`,
			scriptSources: []string{"https://static.cloudflareinsights.com"}, connectSources: []string{"https://cloudflareinsights.com"},
		}, true
	default:
		return tracker{}, false
	}
}

func (s *Server) currentTracker() trackingConfig {
	settings := s.currentPageSettings()
	return trackingConfig{Type: settings.TrackingType, ID: settings.TrackingID, URL: settings.TrackingURL}
}

func (s *Server) trackingAllowed(r *http.Request) bool {
	if s.privacySignalForRequest(r).optOut() || s.isOverlayRequest(r) {
		return false
	}
	if !s.currentPageSettings().AnalyticsCookiesEnabled {
		return false
	}
	consent, ok := decodeCookieConsent(r)
	if !ok || !consent.Analytics {
		return false
	}
	_, configured := trackerFor(s.currentTracker())
	return configured
}

func trackingPageRequest(r *http.Request, baseURL string) bool {
	path := strings.TrimPrefix(r.URL.Path, strings.TrimSuffix(baseURL, "/"))
	if path == "" {
		path = "/"
	}
	return (r.Method == http.MethodGet || r.Method == http.MethodHead) &&
		!strings.HasPrefix(path, "/api/") && !strings.HasPrefix(path, "/static/") && path != "/server/tracking.js"
}

func (s *Server) trackingMarkup(r *http.Request, baseURL string) (string, string) {
	if !s.trackingAllowed(r) {
		return "", ""
	}
	tracking, ok := trackerFor(s.currentTracker())
	if !ok {
		return "", ""
	}
	markup := tracking.tags
	if tracking.body != "" {
		markup += `<script async src="` + html.EscapeString(prefixURLPath(baseURL, "/server/tracking.js")) + `"></script>`
	}
	return markup, tracking.noscript
}

func (s *Server) trackingJavaScript(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-cache")
	if r.Method != http.MethodGet || !s.trackingAllowed(r) {
		http.NotFound(w, r)
		return
	}
	tracking, ok := trackerFor(s.currentTracker())
	if !ok || tracking.body == "" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	_, _ = w.Write([]byte(tracking.body))
}
