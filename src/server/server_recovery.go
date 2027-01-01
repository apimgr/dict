package server

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"runtime/debug"
	"strings"
	"time"

	"github.com/apimgr/dict/src/database"
	"github.com/google/uuid"
)

func csrfCookieName(*http.Request) string {
	return csrfTokenCookieName
}

func hasPrivateCookie(request *http.Request) bool {
	return request != nil && len(request.Cookies()) > 0
}

func (s *Server) currentRobotsSettings() RobotsSettings {
	s.robotsMu.RLock()
	settings := RobotsSettings{
		Allow: append([]string(nil), s.robotsSettings.Allow...),
		Deny:  append([]string(nil), s.robotsSettings.Deny...),
	}
	s.robotsMu.RUnlock()
	return settings
}

func (s *Server) SetRobotsSettings(settings RobotsSettings) {
	s.robotsMu.Lock()
	s.robotsSettings = RobotsSettings{
		Allow: append([]string(nil), settings.Allow...),
		Deny:  append([]string(nil), settings.Deny...),
	}
	s.robotsMu.Unlock()
}

func (s *Server) resolvedOGImageURL(request *http.Request) (string, bool) {
	return s.BuildAbsoluteURL(request, "/static/branding/og/1200x630")
}

func localizedBrandingValue(defaultValue string, translations map[string]string, language, defaultLanguage string) string {
	if value := strings.TrimSpace(translations[language]); value != "" {
		return value
	}
	if value := strings.TrimSpace(translations[defaultLanguage]); value != "" {
		return value
	}
	if value := strings.TrimSpace(translations["en"]); value != "" {
		return value
	}
	return defaultValue
}

func healthHTTPStatus(status string) int {
	switch status {
	case "unhealthy", "maintenance", "shutting_down":
		return http.StatusServiceUnavailable
	default:
		return http.StatusOK
	}
}

func (s *Server) healthStatsSnapshot(now time.Time) healthStats {
	s.statsMu.Lock()
	defer s.statsMu.Unlock()
	currentHour := now.UTC().Unix() / 3600
	var recent uint64
	for _, bucket := range s.requestBuckets {
		if bucket.count > 0 && bucket.hour <= currentHour && bucket.hour > currentHour-24 {
			recent += bucket.count
		}
	}
	return healthStats{
		RequestsTotal: s.requestsTotal, Requests24h: recent,
		ActiveConnections: s.activeConnections,
	}
}

func (s *Server) databaseSyncing(ctx context.Context) bool {
	s.databaseHealthMu.RLock()
	probe := s.databaseMirrorStatusProbe
	s.databaseHealthMu.RUnlock()
	if probe != nil {
		status, err := probe(ctx)
		return err == nil && status.Mode == database.MirrorSyncing
	}
	s.operatorTokenMu.RLock()
	store := s.ownerTokenStore
	if store == nil {
		store = s.securityReportStore
	}
	s.operatorTokenMu.RUnlock()
	if store == nil {
		return false
	}
	status, err := store.MirrorStatus(ctx)
	return err == nil && status.Mode == database.MirrorSyncing
}

func (s *Server) requestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		id := ""
		for _, header := range []string{"X-Request-ID", "X-Correlation-ID", "X-Trace-ID"} {
			candidate := strings.TrimSpace(request.Header.Get(header))
			if validRequestID(candidate) {
				id = candidate
				break
			}
		}
		if id == "" {
			id = uuid.NewString()
		}
		writer.Header().Set("X-Request-ID", id)
		request = request.WithContext(context.WithValue(request.Context(), requestIDContextKey{}, id))
		next.ServeHTTP(writer, request)
	})
}

func validRequestID(value string) bool {
	id, err := uuid.Parse(value)
	return err == nil && id.String() == strings.ToLower(value) && id.Version() == 4
}

func (s *Server) requestStats(next http.Handler) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		started := time.Now()
		_, internal := request.Context().Value(internalRequestContextKey{}).(bool)
		s.statsMu.Lock()
		s.activeConnections++
		if !internal && !isHealthRequest(request.URL.Path) {
			s.requestsTotal++
			hour := time.Now().UTC().Unix() / 3600
			bucket := &s.requestBuckets[hour%24]
			if bucket.hour != hour {
				*bucket = requestBucket{hour: hour}
			}
			bucket.count++
		}
		s.statsMu.Unlock()
		recorder := &requestStatsResponseWriter{ResponseWriter: writer, status: http.StatusOK}
		defer func() {
			s.statsMu.Lock()
			if s.activeConnections > 0 {
				s.activeConnections--
			}
			s.statsMu.Unlock()
			duration := time.Since(started)
			if internal {
				return
			}
			s.recordRemoteAccessEvent(request, recorder.status, recorder.size)
			s.recordAccessLogEvent(request, recorder.status, recorder.size, duration)
			_, service := s.metricsSnapshot()
			if service != nil {
				service.Observe(request.Method, request.URL.Path, recorder.status, duration, request.ContentLength, recorder.size)
			}
		}()
		next.ServeHTTP(recorder, request)
	})
}

type requestStatsResponseWriter struct {
	http.ResponseWriter
	status int
	size   int64
	wrote  bool
}

func (writer *requestStatsResponseWriter) WriteHeader(status int) {
	if writer.wrote {
		return
	}
	writer.status = status
	writer.wrote = true
	writer.ResponseWriter.WriteHeader(status)
}

func (writer *requestStatsResponseWriter) Write(body []byte) (int, error) {
	if !writer.wrote {
		writer.WriteHeader(http.StatusOK)
	}
	written, err := writer.ResponseWriter.Write(body)
	writer.size += int64(written)
	return written, err
}

func (writer *requestStatsResponseWriter) Unwrap() http.ResponseWriter {
	return writer.ResponseWriter
}

func (s *Server) serverContextMiddleware(next http.Handler) http.Handler {
	return serverContext(s, s.requestID(s.requestStats(next)))
}

func (s *Server) requestTimeZone(*http.Request) *time.Location {
	if s.TimeZone != nil {
		return s.TimeZone
	}
	return time.UTC
}

func offlineEligible(page string) bool {
	switch page {
	case "home", "entry":
		return true
	default:
		return false
	}
}

func (s *Server) buildStampMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("X-Build", s.AssetStamp)
		next.ServeHTTP(&buildStampResponseWriter{ResponseWriter: writer, server: s, request: request}, request)
	})
}

type buildStampResponseWriter struct {
	http.ResponseWriter
	server  *Server
	request *http.Request
	wrote   bool
}

func (writer *buildStampResponseWriter) WriteHeader(status int) {
	if writer.wrote {
		return
	}
	writer.wrote = true
	request := writer.request
	if writer.server.AssetStamp != "" && request.Method == http.MethodGet && status >= http.StatusOK && status < http.StatusMultipleChoices &&
		strings.Contains(strings.ToLower(writer.Header().Get("Content-Type")), "text/html") &&
		(request.Header.Get("Sec-Fetch-Dest") == "" || request.Header.Get("Sec-Fetch-Dest") == "document") {
		if cookie, err := request.Cookie("dict_build"); err == nil && cookie.Value != writer.server.AssetStamp {
			writer.Header().Set("Clear-Site-Data", `"cache"`)
		}
		http.SetCookie(writer.ResponseWriter, &http.Cookie{
			Name: "dict_build", Value: writer.server.AssetStamp, Path: "/", MaxAge: 31536000,
			SameSite: http.SameSiteLaxMode,
		})
	}
	writer.ResponseWriter.WriteHeader(status)
}

func (writer *buildStampResponseWriter) Write(body []byte) (int, error) {
	if !writer.wrote {
		writer.WriteHeader(http.StatusOK)
	}
	return writer.ResponseWriter.Write(body)
}

func (writer *buildStampResponseWriter) Unwrap() http.ResponseWriter {
	return writer.ResponseWriter
}

type appManifest struct {
	Name        string         `json:"name"`
	ShortName   string         `json:"short_name"`
	Description string         `json:"description"`
	StartURL    string         `json:"start_url"`
	Scope       string         `json:"scope"`
	Display     string         `json:"display"`
	Icons       []manifestIcon `json:"icons"`
}

type manifestIcon struct {
	Src     string `json:"src"`
	Sizes   string `json:"sizes"`
	Type    string `json:"type"`
	Purpose string `json:"purpose,omitempty"`
}

func (s *Server) manifest(w http.ResponseWriter, r *http.Request) {
	stamp := buildAssetStamp(s.AssetStamp)
	etag := `"` + stamp + `"`
	w.Header().Set("Content-Type", "application/manifest+json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("ETag", etag)
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	icon := func(path, sizes, purpose string) manifestIcon {
		return manifestIcon{Src: prefixURLPath(s.requestBasePath(r), path), Sizes: sizes, Type: "image/png", Purpose: purpose}
	}
	icons := []manifestIcon{
		icon("/static/icons/icon-72.png", "72x72", "any"),
		icon("/static/icons/icon-96.png", "96x96", "any"),
		icon("/static/icons/icon-128.png", "128x128", "any"),
		icon("/static/icons/icon-144.png", "144x144", "any"),
		icon("/static/icons/icon-152.png", "152x152", "any"),
		icon("/static/icons/icon-192.png", "192x192", "any"),
		icon("/static/icons/icon-256.png", "256x256", "any"),
		icon("/static/icons/icon-384.png", "384x384", "any"),
		icon("/static/branding/favicon/512", "512x512", "any"),
		icon("/static/icons/icon-maskable-192.png", "192x192", "maskable"),
		icon("/static/icons/icon-maskable-512.png", "512x512", "maskable"),
	}
	manifest := appManifest{
		Name: s.AppName, ShortName: s.AppName, Description: s.AppDescription,
		StartURL: prefixURLPath(s.requestBasePath(r), "/") + "?source=pwa", Scope: prefixURLPath(s.requestBasePath(r), "/"),
		Display: "standalone", Icons: icons,
	}
	w.Header().Set("Content-Type", "application/manifest+json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if err := json.NewEncoder(w).Encode(manifest); err != nil {
		return
	}
}

func (s *Server) SetDebugConfig(config map[string]any) {
	copy := make(map[string]any, len(config))
	for key, value := range config {
		copy[key] = value
	}
	s.debugConfigMu.Lock()
	s.debugConfig = copy
	s.debugConfigMu.Unlock()
}

func recoverRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		defer func() {
			recovered := recover()
			if recovered == nil {
				return
			}
			requestID, _ := request.Context().Value(requestIDContextKey{}).(string)
			log.Printf("ERROR: HTTP handler panic request_id=%s: %v\n%s", requestID, recovered, debug.Stack())
			if server := serverFromRequest(request); server != nil {
				if isAPIPath(request.URL.Path) || strings.Contains(request.Header.Get("Accept"), "application/json") {
					apiError(writer, request, http.StatusInternalServerError, "error.internal")
				} else {
					server.renderFrontendError(writer, request, "error.internal", http.StatusInternalServerError)
				}
				return
			}
			writePageFallbackError(writer, request, http.StatusInternalServerError)
		}()
		next.ServeHTTP(writer, request)
	})
}
