package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/apimgr/dict/src/cache"
	"github.com/apimgr/dict/src/common/i18n"
)

const apiResponseCacheTTL = 30 * time.Second

type cachedHTTPResponse struct {
	Status  int         `json:"status"`
	Headers http.Header `json:"headers"`
	Body    []byte      `json:"body"`
}

func (s *Server) SetResponseCache(backend cache.Backend, prefix string) {
	s.responseCacheMu.Lock()
	s.responseCache = backend
	s.responseCachePrefix = prefix
	s.responseCacheMu.Unlock()
}

func (s *Server) responseCacheMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.responseCacheEligible(r) {
			next.ServeHTTP(w, r)
			return
		}
		backend, prefix := s.responseCacheSnapshot()
		key := ""
		if backend != nil {
			key = responseCacheKey(prefix, r, s.responseCacheGeneration.Load())
			ctx, cancel := context.WithTimeout(r.Context(), time.Second)
			cached, err := backend.Get(ctx, key)
			cancel()
			if err == nil {
				var response cachedHTTPResponse
				if json.Unmarshal([]byte(cached), &response) == nil && response.Status == http.StatusOK && response.Headers != nil {
					s.responseCacheHits.Add(1)
					s.observeCacheHit("items")
					copyHeaders(w.Header(), response.Headers)
					w.Header().Set("Cache-Control", "public, max-age=30")
					w.WriteHeader(response.Status)
					_, _ = w.Write(response.Body)
					return
				}
				s.responseCacheMisses.Add(1)
				s.observeCacheMiss("items")
				deleteContext, deleteCancel := context.WithTimeout(r.Context(), time.Second)
				if deleteErr := backend.Delete(deleteContext, key); deleteErr != nil {
					s.responseCacheErrors.Add(1)
				} else {
					s.observeCacheEviction("items")
				}
				deleteCancel()
				s.recordCacheStats(backend, prefix+"response:v1:")
			} else {
				s.responseCacheMisses.Add(1)
				s.observeCacheMiss("items")
				if !errors.Is(err, cache.ErrMiss) {
					s.responseCacheErrors.Add(1)
				}
				s.recordCacheStats(backend, prefix+"response:v1:")
			}
		}
		buffered := newBufferedResponse()
		next.ServeHTTP(buffered, r)
		status := responseStatus(buffered.status)
		if status != http.StatusOK || len(buffered.header.Values("Set-Cookie")) > 0 || nonPublicCachePolicy(buffered.header.Get("Cache-Control")) {
			copyBufferedResponse(w, buffered)
			return
		}
		buffered.header.Set("Cache-Control", "public, max-age=30")
		if backend != nil {
			payload, err := json.Marshal(cachedHTTPResponse{Status: status, Headers: buffered.header, Body: buffered.body.Bytes()})
			if err == nil {
				storeContext, storeCancel := context.WithTimeout(r.Context(), time.Second)
				if storeErr := backend.Set(storeContext, key, string(payload), apiResponseCacheTTL); storeErr != nil {
					s.responseCacheErrors.Add(1)
				} else {
					s.responseCacheWrites.Add(1)
					s.recordCacheStats(backend, prefix+"response:v1:")
				}
				storeCancel()
			}
		}
		copyBufferedResponse(w, buffered)
	})
}

func (s *Server) observeCacheHit(cachePurpose string) {
	_, service := s.metricsSnapshot()
	if service != nil {
		service.CacheHit(cachePurpose)
	}
}

func (s *Server) observeCacheMiss(cachePurpose string) {
	_, service := s.metricsSnapshot()
	if service != nil {
		service.CacheMiss(cachePurpose)
	}
}

func (s *Server) observeCacheEviction(cachePurpose string) {
	_, service := s.metricsSnapshot()
	if service != nil {
		service.CacheEviction(cachePurpose)
	}
}

func (s *Server) recordCacheStats(backend cache.Backend, prefix string) {
	provider, ok := backend.(cache.StatisticsProvider)
	if !ok {
		return
	}
	if limiter, ok := backend.(cache.StatisticsRefreshLimiter); ok {
		interval := limiter.StatisticsRefreshInterval()
		if interval > 0 {
			now := time.Now().UnixNano()
			last := s.cacheStatsRefresh.Load()
			if now-last < int64(interval) || !s.cacheStatsRefresh.CompareAndSwap(last, now) {
				return
			}
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	stats, err := provider.Statistics(ctx, prefix)
	cancel()
	if err != nil {
		return
	}
	_, service := s.metricsSnapshot()
	if service != nil {
		service.CacheSize("items", stats.Items, stats.Bytes)
		if stats.EvictionsKnown {
			if s.cacheEvictionsObserved.CompareAndSwap(false, true) {
				s.cacheEvictionsPrevious.Store(stats.Evictions)
			} else {
				previous := s.cacheEvictionsPrevious.Swap(stats.Evictions)
				if stats.Evictions > previous {
					service.CacheEvictions("redis", stats.Evictions-previous)
				}
			}
		}
	}
}

func (s *Server) responseCacheEligible(r *http.Request) bool {
	if requestPrivacySignal(r).optOut() || r.Method != http.MethodGet || !isAPIPath(r.URL.Path) || protocolAPIPath(r.URL.Path) ||
		r.Header.Get("Authorization") != "" || hasPrivateCookie(r) {
		return false
	}
	switch r.URL.Path {
	case "/api/autodiscover", "/api/" + apiVersion, "/api/" + apiVersion + "/server/help/mcp", "/api/" + apiVersion + "/server/contact":
		return false
	}
	registry := s.currentRouteRegistry()
	if registry == nil {
		return false
	}
	route, found := registry.Find(http.MethodGet, r.URL.Path)
	return found && route.Kind == "api" && !route.Internal && route.Auth == "none" && route.Binary == ""
}

func (s *Server) responseCacheSnapshot() (cache.Backend, string) {
	s.responseCacheMu.RLock()
	backend, prefix := s.responseCache, s.responseCachePrefix
	s.responseCacheMu.RUnlock()
	return backend, prefix
}

func responseCacheKey(prefix string, r *http.Request, generations ...uint64) string {
	query := r.URL.Query()
	locale := i18n.Resolve(r)
	var generation uint64
	if len(generations) > 0 {
		generation = generations[0]
	}
	identity := strings.Join([]string{strconv.FormatUint(generation, 10), r.Method, r.URL.EscapedPath(), query.Encode(), apiResponseFormat(r), locale.Meta.Language}, "\x00")
	digest := sha256.Sum256([]byte(identity))
	return prefix + "response:v1:" + hex.EncodeToString(digest[:])
}

func nonPublicCachePolicy(policy string) bool {
	for _, directive := range strings.Split(strings.ToLower(policy), ",") {
		directive = strings.TrimSpace(directive)
		if directive == "private" || directive == "no-store" {
			return true
		}
	}
	return false
}
