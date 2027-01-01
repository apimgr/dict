package main

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/apimgr/dict/src/common/i18n"
)

type serverCandidate struct {
	value    string
	source   string
	explicit bool
}

type discoveredServer struct {
	url      *url.URL
	source   string
	attempts []string
}

func resolveServer(serverFlag string, serverFlagSet bool, configured, officialSite, locale string) (discoveredServer, error) {
	return resolveServerWithCache(serverFlag, serverFlagSet, configured, officialSite, locale, responseCacheConfig{})
}

func resolveServerWithCache(serverFlag string, serverFlagSet bool, configured, officialSite, locale string, cache responseCacheConfig) (discoveredServer, error) {
	var candidates []serverCandidate
	if serverFlagSet {
		candidates = append(candidates, serverCandidate{value: serverFlag, source: "--server", explicit: true})
	}
	if value := strings.TrimSpace(os.Getenv("DICT_SERVER_URL")); value != "" {
		candidates = append(candidates, serverCandidate{value: value, source: "DICT_SERVER_URL", explicit: true})
	}
	if value := domainServerURL(os.Getenv("DOMAIN"), os.Getenv("PORT")); value != "" {
		candidates = append(candidates, serverCandidate{value: value, source: "DOMAIN", explicit: true})
	}
	if strings.TrimSpace(configured) != "" {
		candidates = append(candidates, serverCandidate{value: configured, source: "server.url"})
	}
	if strings.TrimSpace(officialSite) != "" {
		candidates = append(candidates, serverCandidate{value: officialSite, source: "OfficialSite"})
	}
	result := discoveredServer{}
	for _, candidate := range candidates {
		result.attempts = append(result.attempts, candidate.value)
		parsed, err := validateServer(candidate.value, locale)
		if err == nil {
			err = checkAutodiscoverWithCache(parsed, 5*time.Second, cache, locale)
		}
		if err != nil {
			if candidate.explicit {
				message := i18n.Text(locale, "cli.error.server_candidate")
				message = strings.NewReplacer("{source}", candidate.source, "{url}", candidate.value, "{reason}", err.Error()).Replace(message)
				return result, errors.New(message)
			}
			continue
		}
		result.url = parsed
		result.source = candidate.source
		return result, nil
	}
	return result, nil
}

func domainServerURL(domain, port string) string {
	domain = strings.TrimSpace(domain)
	port = strings.TrimSpace(port)
	if domain == "" {
		return ""
	}
	if strings.Contains(domain, "://") {
		return domain
	}
	if strings.Contains(domain, ":") && !strings.HasPrefix(domain, "[") && strings.Count(domain, ":") > 1 {
		domain = "[" + domain + "]"
	}
	scheme := "https"
	ports := strings.Split(port, ",")
	if len(ports) == 2 {
		port = strings.TrimSpace(ports[1])
	} else if len(ports) == 1 {
		port = strings.TrimSpace(ports[0])
	}
	if port == "80" {
		scheme = "http"
	}
	if port != "" && !strings.HasSuffix(domain, ":"+port) {
		domain += ":" + port
	}
	return scheme + "://" + domain
}

func checkAutodiscover(serverURL *url.URL, timeout time.Duration, locales ...string) error {
	return checkAutodiscoverWithCache(serverURL, timeout, responseCacheConfig{}, locales...)
}

func checkAutodiscoverWithCache(serverURL *url.URL, timeout time.Duration, cache responseCacheConfig, locales ...string) error {
	if serverURL == nil {
		return errors.New(clientDiagnostic(clientRequestLocale(locales), "cli.error.discovery_empty_server"))
	}
	requestURL := *serverURL
	requestURL.Path = strings.TrimRight(serverURL.Path, "/") + "/api/autodiscover"
	requestURL.RawQuery = ""
	requestURL.Fragment = ""
	request, err := http.NewRequest(http.MethodGet, requestURL.String(), nil)
	if err != nil {
		return errors.New(clientDiagnostic(clientRequestLocale(locales), "cli.error.discovery_detail", "{action}", "create request", "{detail}", err.Error()))
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Accept-Language", clientRequestLocale(locales))
	request.Header.Set("User-Agent", projectName+"-cli/"+Version)
	client := &http.Client{Timeout: timeout, CheckRedirect: func(request *http.Request, via []*http.Request) error {
		if len(via) > 0 && !strings.EqualFold(request.URL.Host, via[0].URL.Host) {
			return errors.New(clientDiagnostic(clientRequestLocale(locales), "cli.error.discovery_redirect_host"))
		}
		if len(via) >= 3 {
			return errors.New(clientDiagnostic(clientRequestLocale(locales), "cli.error.discovery_redirect_limit"))
		}
		return nil
	}}
	response, err := cache.do(client, request, 0, 0)
	if err != nil {
		return errors.New(clientDiagnostic(clientRequestLocale(locales), "cli.error.discovery_detail", "{action}", "request", "{detail}", err.Error()))
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return errors.New(clientDiagnostic(clientRequestLocale(locales), "cli.error.discovery_status", "{status}", response.Status))
	}
	var document struct {
		OK   bool `json:"ok"`
		Data struct {
			Name string `json:"name"`
		} `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&document); err != nil {
		return errors.New(clientDiagnostic(clientRequestLocale(locales), "cli.error.discovery_invalid", "{detail}", err.Error()))
	}
	if !document.OK || document.Data.Name != projectName {
		return errors.New(clientDiagnostic(clientRequestLocale(locales), "cli.error.discovery_project", "{project}", projectName))
	}
	return nil
}
