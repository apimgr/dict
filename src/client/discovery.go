package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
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

func resolveServer(serverFlag string, serverFlagSet bool, configured, officialSite string) (discoveredServer, error) {
	var candidates []serverCandidate
	if serverFlagSet && strings.TrimSpace(serverFlag) != "" {
		candidates = append(candidates, serverCandidate{value: serverFlag, source: "--server", explicit: true})
	}
	if value := strings.TrimSpace(os.Getenv("DICT_SERVER_PRIMARY")); value != "" {
		candidates = append(candidates, serverCandidate{value: value, source: "DICT_SERVER_PRIMARY", explicit: true})
	}
	if value := domainServerURL(os.Getenv("DOMAIN"), os.Getenv("PORT")); value != "" {
		candidates = append(candidates, serverCandidate{value: value, source: "DOMAIN", explicit: true})
	}
	if strings.TrimSpace(configured) != "" {
		candidates = append(candidates, serverCandidate{value: configured, source: "server.primary"})
	}
	if strings.TrimSpace(officialSite) != "" {
		candidates = append(candidates, serverCandidate{value: officialSite, source: "OfficialSite"})
	}
	result := discoveredServer{}
	for _, candidate := range candidates {
		result.attempts = append(result.attempts, candidate.value)
		parsed, err := validateServer(candidate.value)
		if err == nil {
			err = checkAutodiscover(parsed, 5*time.Second)
		}
		if err != nil {
			if candidate.explicit {
				return result, fmt.Errorf("server candidate %s %q failed autodiscover check: %w", candidate.source, candidate.value, err)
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
	if port == "80" {
		scheme = "http"
	}
	if port != "" && !strings.HasSuffix(domain, ":"+port) {
		domain += ":" + port
	}
	return scheme + "://" + domain
}

func checkAutodiscover(serverURL *url.URL, timeout time.Duration) error {
	if serverURL == nil {
		return errors.New("empty server URL")
	}
	requestURL := *serverURL
	requestURL.Path = strings.TrimRight(serverURL.Path, "/") + "/api/autodiscover"
	requestURL.RawQuery = ""
	requestURL.Fragment = ""
	request, err := http.NewRequest(http.MethodGet, requestURL.String(), nil)
	if err != nil {
		return fmt.Errorf("create autodiscover request: %w", err)
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", projectName+"-cli/"+Version)
	client := &http.Client{Timeout: timeout, CheckRedirect: func(request *http.Request, via []*http.Request) error {
		if len(via) > 0 && !strings.EqualFold(request.URL.Host, via[0].URL.Host) {
			return errors.New("autodiscover redirected to a different host")
		}
		if len(via) >= 3 {
			return errors.New("too many autodiscover redirects")
		}
		return nil
	}}
	response, err := client.Do(request)
	if err != nil {
		return fmt.Errorf("request failed: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("server returned %s", response.Status)
	}
	var document struct {
		OK   bool `json:"ok"`
		Data struct {
			Name string `json:"name"`
		} `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&document); err != nil {
		return fmt.Errorf("invalid discovery document: %w", err)
	}
	if !document.OK || document.Data.Name != projectName {
		return fmt.Errorf("discovery document is not for %s", projectName)
	}
	return nil
}
