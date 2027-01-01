package server

import (
	"encoding/xml"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"
)

type sitemapDocument struct {
	XMLName    xml.Name      `xml:"urlset"`
	XMLNS      string        `xml:"xmlns,attr"`
	XMLNSImage string        `xml:"xmlns:image,attr,omitempty"`
	URLs       []sitemapItem `xml:"url"`
}

type sitemapIndex struct {
	XMLName xml.Name           `xml:"sitemapindex"`
	XMLNS   string             `xml:"xmlns,attr"`
	Files   []sitemapIndexFile `xml:"sitemap"`
}

type sitemapIndexFile struct {
	Location string `xml:"loc"`
}

type sitemapItem struct {
	Location   string         `xml:"loc"`
	Changefreq string         `xml:"changefreq"`
	Priority   string         `xml:"priority"`
	Images     []sitemapImage `xml:"image:image,omitempty"`
}

type sitemapImage struct {
	Location string `xml:"image:loc"`
}

const sitemapMaxURLs = 50000

func (s *Server) sitemap(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/sitemap.xml" {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	paths := s.sitemapPaths()
	ordered := sortedSitemapPaths(paths)
	maxURLs := s.currentSitemapMaxURLs()
	if len(ordered) > maxURLs {
		fileCount := sitemapFileCountWithLimit(len(ordered), maxURLs)
		document := sitemapIndex{XMLNS: "http://www.sitemaps.org/schemas/sitemap/0.9", Files: make([]sitemapIndexFile, 0, fileCount)}
		for number := 1; number <= fileCount; number++ {
			location, ok := s.BuildAbsoluteURL(r, "/sitemap-"+strconv.Itoa(number)+".xml")
			if !ok {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			document.Files = append(document.Files, sitemapIndexFile{Location: location})
		}
		s.writeSitemapXML(w, document)
		return
	}
	s.writeSitemapURLSet(w, r, ordered)
}

func (s *Server) currentSitemapMaxURLs() int {
	settings := s.currentPageSettings()
	if settings.SitemapMaxURLs < 1 || settings.SitemapMaxURLs > sitemapMaxURLs {
		return sitemapMaxURLs
	}
	return settings.SitemapMaxURLs
}

func (s *Server) sitemapPaths() map[string]struct{} {
	paths := map[string]struct{}{
		"/":                    {},
		"/server/docs/swagger": {},
		"/server/docs/graphql": {},
	}
	registry := s.currentRouteRegistry()
	if registry != nil {
		for _, route := range registry.Routes() {
			if route.Method != http.MethodGet || route.Kind != "page" || route.Auth != "none" || strings.Contains(route.Path, "{") {
				continue
			}
			if route.Path == "/robots.txt" || route.Path == "/server/contact" || route.Path == "/server/healthz" || route.Path == "/healthz" || strings.HasPrefix(route.Path, "/server/preferences") || route.Path == "/sitemap.xml" || strings.HasPrefix(route.Path, "/sitemap-") || route.Path == "/feed.xml" || route.Path == "/rss.xml" {
				continue
			}
			paths[route.Path] = struct{}{}
		}
	}
	if s.Catalog != nil {
		for _, source := range s.Catalog.Sources() {
			paths["/dictionaries/"+url.PathEscape(source.Key)+"/source"] = struct{}{}
		}
	}
	settings := s.currentRobotsSettings()
	allow, deny := normalizeRobotsPaths(settings.Allow), normalizeRobotsPaths(settings.Deny)
	for path := range paths {
		if !robotsPathAllowed(path, RobotsSettings{Allow: allow, Deny: deny}) {
			delete(paths, path)
		}
	}
	return paths
}

func sortedSitemapPaths(paths map[string]struct{}) []string {
	ordered := make([]string, 0, len(paths))
	for path := range paths {
		ordered = append(ordered, path)
	}
	sort.Strings(ordered)
	return ordered
}

func (s *Server) writeSitemapURLSet(w http.ResponseWriter, r *http.Request, paths []string) {
	settings := s.currentPageSettings()
	document := sitemapDocument{XMLNS: "http://www.sitemaps.org/schemas/sitemap/0.9", URLs: make([]sitemapItem, 0, len(paths))}
	imageURL := ""
	if settings.SitemapIncludeImages {
		document.XMLNSImage = "http://www.google.com/schemas/sitemap-image/1.1"
		if settings.SEOOpenGraphEnabled {
			var ok bool
			imageURL, ok = s.resolvedOGImageURL(r)
			if !ok {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
		}
	}
	for _, path := range paths {
		priority, frequency := "0.8", "weekly"
		switch path {
		case "/":
			priority, frequency = "1.0", "daily"
		case "/server/docs/swagger", "/server/docs/graphql":
			priority = "0.7"
		default:
			if strings.HasPrefix(path, "/dictionaries/") && strings.HasSuffix(path, "/source") {
				priority = "0.6"
			}
		}
		url, ok := s.BuildAbsoluteURL(r, path)
		if !ok {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		item := sitemapItem{Location: url, Changefreq: frequency, Priority: priority}
		if imageURL != "" {
			item.Images = []sitemapImage{{Location: imageURL}}
		}
		document.URLs = append(document.URLs, item)
	}
	s.writeSitemapXML(w, document)
}

func sitemapFileCount(urlCount int) int {
	return sitemapFileCountWithLimit(urlCount, sitemapMaxURLs)
}

func sitemapFileCountWithLimit(urlCount, limit int) int {
	if urlCount < 1 || limit < 1 {
		return 0
	}
	return (urlCount + limit - 1) / limit
}

func sitemapPathRange(paths []string, number int) ([]string, bool) {
	return sitemapPathRangeWithLimit(paths, number, sitemapMaxURLs)
}

func sitemapPathRangeWithLimit(paths []string, number, limit int) ([]string, bool) {
	if limit < 1 || number < 1 || len(paths) <= limit || number > sitemapFileCountWithLimit(len(paths), limit) {
		return nil, false
	}
	start := (number - 1) * limit
	end := start + limit
	if end > len(paths) {
		end = len(paths)
	}
	return paths[start:end], true
}

func (s *Server) writeSitemapXML(w http.ResponseWriter, document any) {
	data, err := xml.MarshalIndent(document, "", "  ")
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/xml; charset=utf-8")
	_, _ = w.Write(append([]byte(xml.Header), append(data, '\n')...))
}

func (s *Server) sitemapChild(w http.ResponseWriter, r *http.Request) {
	number, err := strconv.Atoi(chi.URLParam(r, "n"))
	if err != nil || number < 1 {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	paths := sortedSitemapPaths(s.sitemapPaths())
	part, ok := sitemapPathRangeWithLimit(paths, number, s.currentSitemapMaxURLs())
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	s.writeSitemapURLSet(w, r, part)
}
