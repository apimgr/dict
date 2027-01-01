package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"net/http"
	"strconv"
	"strings"
	"time"
)

type atomFeed struct {
	XMLName xml.Name     `xml:"feed"`
	XMLNS   string       `xml:"xmlns,attr"`
	Title   string       `xml:"title"`
	ID      string       `xml:"id"`
	Updated string       `xml:"updated"`
	Link    atomFeedLink `xml:"link"`
}

type atomFeedLink struct {
	Href string `xml:"href,attr"`
	Rel  string `xml:"rel,attr"`
}

type rssFeed struct {
	XMLName xml.Name       `xml:"rss"`
	Version string         `xml:"version,attr"`
	Channel rssFeedChannel `xml:"channel"`
}

type rssFeedChannel struct {
	Title       string `xml:"title"`
	Link        string `xml:"link"`
	Description string `xml:"description"`
}

func (s *Server) atom(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/feed.xml" {
		http.NotFound(w, r)
		return
	}
	feedURL, ok := s.BuildAbsoluteURL(r, "/feed.xml")
	if !ok {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	updatedAt := s.feedUpdatedTime()
	data, err := xml.MarshalIndent(atomFeed{
		XMLNS:   "http://www.w3.org/2005/Atom",
		Title:   s.feedTitle(),
		ID:      feedURL,
		Updated: updatedAt.Format(time.RFC3339),
		Link:    atomFeedLink{Href: feedURL, Rel: "self"},
	}, "", "  ")
	if err != nil {
		http.Error(w, "feed unavailable", http.StatusInternalServerError)
		return
	}
	s.writeEmptyFeed(w, r, "application/atom+xml; charset=utf-8", data, updatedAt)
}

func (s *Server) rss(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/rss.xml" {
		http.NotFound(w, r)
		return
	}
	feedURL, ok := s.BuildAbsoluteURL(r, "/rss.xml")
	if !ok {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	data, err := xml.MarshalIndent(rssFeed{
		Version: "2.0",
		Channel: rssFeedChannel{Title: s.feedTitle(), Link: feedURL, Description: s.feedTitle()},
	}, "", "  ")
	if err != nil {
		http.Error(w, "feed unavailable", http.StatusInternalServerError)
		return
	}
	s.writeEmptyFeed(w, r, "application/rss+xml; charset=utf-8", data, s.feedUpdatedTime())
}

func (s *Server) feedUpdatedTime() time.Time {
	s.feedTimeOnce.Do(func() {
		s.feedUpdatedAt = time.Now().UTC().Truncate(time.Second)
	})
	return s.feedUpdatedAt
}

func (s *Server) feedTitle() string {
	if title := strings.TrimSpace(s.currentPageSettings().SEOFeedTitle); title != "" {
		return title
	}
	if s.AppName != "" {
		return s.AppName
	}
	return "dict"
}

func (s *Server) writeEmptyFeed(w http.ResponseWriter, r *http.Request, contentType string, data []byte, modified time.Time) {
	data = append([]byte(xml.Header), append(data, '\n')...)
	digest := sha256.Sum256(data)
	etag := `"` + hex.EncodeToString(digest[:]) + `"`
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.Header().Set("ETag", etag)
	w.Header().Set("Last-Modified", modified.Format(http.TimeFormat))
	if ifNoneMatch(r.Header.Get("If-None-Match"), etag) || (r.Header.Get("If-None-Match") == "" && r.Header.Get("If-Modified-Since") != "" && ifModifiedSince(r.Header.Get("If-Modified-Since"), modified)) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	if r.Method != http.MethodHead {
		_, _ = w.Write(data)
	}
}

func ifNoneMatch(value, etag string) bool {
	for _, candidate := range strings.Split(value, ",") {
		candidate = strings.TrimSpace(candidate)
		if candidate == "*" || strings.TrimPrefix(candidate, "W/") == etag {
			return true
		}
	}
	return false
}

func ifModifiedSince(value string, modified time.Time) bool {
	parsed, err := time.Parse(http.TimeFormat, value)
	return err == nil && !modified.After(parsed)
}
