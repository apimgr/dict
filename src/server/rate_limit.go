package server

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"math"
	"net/http"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	auditlog "github.com/apimgr/dict/src/audit"
	"github.com/apimgr/dict/src/cache"
	"github.com/apimgr/dict/src/database"
)

type RateLimitSettings struct {
	MaxActiveRequests   int
	MaxBodySizeBytes    int64
	RequestReadTimeout  time.Duration
	RequestWriteTimeout time.Duration
	ReadRequests        int
	ReadWindow          time.Duration
	WriteRequests       int
	WriteWindow         time.Duration
	HealthRequests      int
	HealthWindow        time.Duration
	GlobalBurst         int
	StrictRequests      int
	StrictWindow        time.Duration
	AuthFailureRequests int
	AuthFailureWindow   time.Duration
	AuthPrefixRequests  int
	AuthGlobalRequests  int
}

type rateWindow struct {
	start    int64
	current  int
	previous int
	seen     time.Time
}

type rateLimiter struct {
	mu            sync.Mutex
	key           [32]byte
	contactKey    []byte
	contactNonces map[string]int64
	counters      map[string]rateWindow
	store         *database.Store
	cache         cache.RateLimiter
	cachePrefix   string
	cacheFallback atomic.Bool
}

func (s *Server) SetRateLimitCache(backend cache.RateLimiter, prefix string) {
	s.rateLimiter.mu.Lock()
	s.rateLimiter.cache = backend
	s.rateLimiter.cachePrefix = prefix
	s.rateLimiter.mu.Unlock()
}

func (s *Server) RateLimitCacheFallback() bool {
	return s.rateLimiter.cacheFallback.Load()
}

func (s *Server) SetRateLimitSettings(settings RateLimitSettings, secret string) {
	if settings.MaxActiveRequests < 1 {
		settings.MaxActiveRequests = defaultMaxActiveRequests()
	}
	if settings.MaxBodySizeBytes < 1 {
		settings.MaxBodySizeBytes = 10 << 20
	}
	if settings.RequestReadTimeout <= 0 {
		settings.RequestReadTimeout = 30 * time.Second
	}
	if settings.RequestWriteTimeout <= 0 {
		settings.RequestWriteTimeout = 30 * time.Second
	}
	if settings.ReadRequests < 1 {
		settings.ReadRequests = 120
	}
	if settings.ReadWindow < time.Second {
		settings.ReadWindow = time.Minute
	}
	if settings.WriteRequests < 1 {
		settings.WriteRequests = 10
	}
	if settings.WriteWindow < time.Second {
		settings.WriteWindow = time.Minute
	}
	if settings.HealthRequests < 1 {
		settings.HealthRequests = 120
	}
	if settings.HealthWindow < time.Second {
		settings.HealthWindow = time.Minute
	}
	if settings.GlobalBurst < 1 {
		settings.GlobalBurst = 240
	}
	if settings.StrictRequests < 1 {
		settings.StrictRequests = 10
	}
	if settings.StrictWindow < time.Second {
		settings.StrictWindow = 15 * time.Minute
	}
	if settings.AuthFailureRequests < 1 {
		settings.AuthFailureRequests = 5
	}
	if settings.AuthFailureWindow < time.Second {
		settings.AuthFailureWindow = 15 * time.Minute
	}
	if settings.AuthPrefixRequests < 1 {
		settings.AuthPrefixRequests = 20
	}
	if settings.AuthGlobalRequests < 1 {
		settings.AuthGlobalRequests = 1000
	}
	key := sha256.Sum256([]byte(secret))
	s.rateMu.Lock()
	s.rateSettings = settings
	s.rateLimiter.mu.Lock()
	s.rateLimiter.key = key
	s.rateLimiter.contactKey = []byte(secret)
	if s.rateLimiter.contactNonces == nil {
		s.rateLimiter.contactNonces = make(map[string]int64)
	}
	s.rateLimiter.mu.Unlock()
	s.rateMu.Unlock()
}

func defaultMaxActiveRequests() int {
	maximum := runtime.NumCPU() * 64
	if maximum < 32 {
		return 32
	}
	if maximum > 4096 {
		return 4096
	}
	return maximum
}

func (s *Server) SetRateLimitStore(store *database.Store) error {
	if store == nil {
		return nil
	}
	counters, err := store.LoadRateLimitCounters(context.Background(), 100000)
	if err != nil {
		return err
	}
	requestStats, err := store.LoadRequestStats(context.Background())
	if err != nil {
		return err
	}
	s.rateLimiter.restore(counters)
	s.restoreHealthRequestStats(requestStats)
	s.rateLimiter.mu.Lock()
	s.rateLimiter.store = store
	s.rateLimiter.mu.Unlock()
	return nil
}

func (s *Server) FlushRateLimits(ctx context.Context) error {
	s.rateLimiter.mu.Lock()
	store := s.rateLimiter.store
	s.rateLimiter.mu.Unlock()
	if store == nil {
		return nil
	}
	if err := store.SaveRateLimitCounters(ctx, s.rateLimiter.snapshot(), time.Now(), 48*time.Hour); err != nil {
		return err
	}
	return store.SaveRequestStats(ctx, s.healthRequestStatsSnapshot())
}

func (s *Server) healthRequestStatsSnapshot() database.RequestStats {
	s.statsMu.Lock()
	defer s.statsMu.Unlock()
	stats := database.RequestStats{Total: s.requestsTotal}
	for _, bucket := range s.requestBuckets {
		if bucket.count > 0 {
			stats.Buckets = append(stats.Buckets, database.RequestStatsBucket{Hour: bucket.hour, Count: bucket.count})
		}
	}
	return stats
}

func (s *Server) restoreHealthRequestStats(stats database.RequestStats) {
	s.statsMu.Lock()
	defer s.statsMu.Unlock()
	if s.healthStatsLoaded {
		return
	}
	s.requestsTotal += stats.Total
	currentHour := time.Now().UTC().Unix() / 3600
	for _, saved := range stats.Buckets {
		if saved.Hour <= currentHour && saved.Hour > currentHour-24 {
			bucket := &s.requestBuckets[saved.Hour%24]
			if bucket.hour == saved.Hour {
				bucket.count += saved.Count
			} else if bucket.count == 0 || bucket.hour < saved.Hour {
				*bucket = requestBucket{hour: saved.Hour, count: saved.Count}
			}
		}
	}
	s.healthStatsLoaded = true
}

func (limiter *rateLimiter) snapshot() []database.RateLimitCounter {
	limiter.mu.Lock()
	defer limiter.mu.Unlock()
	counters := make([]database.RateLimitCounter, 0, len(limiter.counters))
	for key, counter := range limiter.counters {
		counters = append(counters, database.RateLimitCounter{
			Key: key, Count: int64(counter.current), Previous: int64(counter.previous),
			WindowStart: counter.start, UpdatedAt: counter.seen.Unix(),
		})
	}
	return counters
}

func (limiter *rateLimiter) restore(counters []database.RateLimitCounter) {
	limiter.mu.Lock()
	defer limiter.mu.Unlock()
	limiter.counters = make(map[string]rateWindow, len(counters))
	for _, counter := range counters {
		if len(counter.Key) != 32 || counter.Count < 0 || counter.Previous < 0 {
			continue
		}
		limiter.counters[counter.Key] = rateWindow{
			start: counter.WindowStart, current: int(counter.Count), previous: int(counter.Previous),
			seen: time.Unix(counter.UpdatedAt, 0),
		}
	}
}

func (s *Server) rateLimitMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isAllowlistedRequest(r) {
			next.ServeHTTP(w, r)
			return
		}
		settings := s.currentRateLimitSettings()
		identity := requestClientIP(r, s.currentCORSSettings())
		if circuitID, ok := r.Context().Value(torCircuitContextKey{}).(uint32); ok {
			identity = "tor:" + strconv.FormatUint(uint64(circuitID), 10)
		}
		ipIdentity := identity
		if ipIdentity == "" {
			ipIdentity = "unknown"
		}
		class, limit, window := classifyRateLimit(r, settings)
		if class == "strict" {
			limit, window = settings.StrictRequests, settings.StrictWindow
		}
		validAbuseToken := s.validAbuseToken(r)
		tokenHash := ""
		if validAbuseToken != "" {
			tokenHash = hashAbuseToken(validAbuseToken)
		}
		now := time.Now()
		s.detectAbuse(r, settings, ipIdentity, class, tokenHash, now)
		if tokenHash != "" {
			if retry := s.activeTokenThrottle(tokenHash, now); retry > 0 {
				s.writeRateLimitResponse(w, r, retry, limit)
				return
			}
		}
		if r.Method == http.MethodOptions || strings.HasPrefix(r.URL.Path, "/api/"+apiVersion+"/server/reports/") {
			next.ServeHTTP(w, r)
			return
		}
		if s.rateLimiter.atLimit(ipIdentity, "auth_failures", settings.AuthFailureRequests, settings.AuthFailureWindow, now) {
			s.writeRateLimitResponse(w, r, time.Minute, settings.AuthFailureRequests)
			return
		}
		validToken := s.validOperatorBearerToken(r)
		if isMCPAuthEndpoint(r.URL.Path) {
			validToken = s.mcpAuthorized(r)
		}
		if isMCPAuthEndpoint(r.URL.Path) && !validToken {
			if !s.rateLimiter.record(ipIdentity, "auth_failures", settings.AuthFailureWindow, settings.AuthFailureRequests, now) {
				s.writeRateLimitResponse(w, r, time.Second, settings.AuthFailureRequests)
				return
			}
			configured, _ := s.operatorTokenSnapshot()
			s.operatorTokenMu.RLock()
			store := s.ownerTokenStore
			s.operatorTokenMu.RUnlock()
			credential := bearerCredential(r)
			if s.matchesKnownTokenPrefix(r.Context(), store, configured, credential) {
				if allowed, retry := s.rateLimiter.allow("prefix:"+credential[:8], "auth_prefix", settings.AuthPrefixRequests, settings.AuthFailureWindow, int(^uint(0)>>1), now); !allowed {
					s.writeRateLimitResponse(w, r, time.Duration(retry)*time.Second, settings.AuthPrefixRequests)
					return
				}
			}
			if allowed, retry := s.rateLimiter.allow("all-clients", "auth_global", settings.AuthGlobalRequests, settings.AuthFailureWindow, int(^uint(0)>>1), now); !allowed {
				s.writeRateLimitResponse(w, r, time.Duration(retry)*time.Second, settings.AuthGlobalRequests)
				return
			}
		}
		if validToken {
			identity = "token:" + strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(r.Header.Get("Authorization")), "Bearer "))
		}
		if identity == "" {
			identity = "unknown"
		}
		allowed, retryAfter := s.rateLimiter.allow(identity, class, limit, window, settings.GlobalBurst, time.Now())
		if !allowed {
			s.writeRateLimitResponse(w, r, time.Duration(retryAfter)*time.Second, limit)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func matchesTokenPrefix(configured, candidate string) bool {
	if len(configured) < 8 || len(candidate) < 8 {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(configured[:8]), []byte(candidate[:8])) == 1
}

func (s *Server) matchesKnownTokenPrefix(ctx context.Context, store *database.Store, configured, candidate string) bool {
	if len(candidate) < 8 || !validTokenPrefixCandidate(candidate[:8]) {
		return false
	}
	if matchesTokenPrefix(configured, candidate) {
		return true
	}
	if store == nil || candidate[:4] != "own_" {
		return false
	}
	_, err := store.ResolveOwnerTokenPrefix(ctx, candidate[:8])
	return err == nil
}

func validTokenPrefixCandidate(prefix string) bool {
	if len(prefix) != 8 || prefix[:4] != "adm_" && prefix[:4] != "own_" {
		return false
	}
	for _, character := range prefix[4:] {
		if character < '0' || character > '9' && character < 'A' || character > 'Z' && character < 'a' || character > 'z' {
			return false
		}
	}
	return true
}

func (s *Server) writeRateLimitResponse(w http.ResponseWriter, r *http.Request, retry time.Duration, limit int) {
	seconds := int(math.Ceil(retry.Seconds()))
	if seconds < 1 {
		seconds = 1
	}
	w.Header().Set("Retry-After", strconv.Itoa(seconds))
	s.recordRateLimitAudit(r, limit)
	apiError(w, r, http.StatusTooManyRequests, "error.rate_limited")
}

func (s *Server) recordRateLimitAudit(r *http.Request, limit int) {
	endpoint := requestAuditPath(r, s.resolveRequestURL(r).baseURL)
	s.appendRequestAudit(r, auditlog.Event{
		Name: "security.rate_limit_exceeded", Category: "security", Severity: "warn",
		Result: "failure", Details: map[string]any{"ip": auditClientIdentity(r, s.currentCORSSettings()), "endpoint": endpoint, "limit": limit},
	})
}

func isMCPAuthEndpoint(path string) bool {
	switch path {
	case "/api/" + apiVersion + "/server/mcp", "/api/mcp", "/mcp":
		return true
	default:
		return false
	}
}

func bearerCredential(r *http.Request) string {
	scheme, credential, found := strings.Cut(strings.TrimSpace(r.Header.Get("Authorization")), " ")
	if !found || !strings.EqualFold(scheme, "Bearer") {
		return ""
	}
	return strings.TrimSpace(credential)
}

func (s *Server) currentRateLimitSettings() RateLimitSettings {
	s.rateMu.RLock()
	settings := s.rateSettings
	s.rateMu.RUnlock()
	if settings.ReadRequests == 0 {
		return RateLimitSettings{MaxActiveRequests: defaultMaxActiveRequests(), MaxBodySizeBytes: 10 << 20, RequestReadTimeout: 30 * time.Second, RequestWriteTimeout: 30 * time.Second, ReadRequests: 120, ReadWindow: time.Minute, WriteRequests: 10, WriteWindow: time.Minute, HealthRequests: 120, HealthWindow: time.Minute, GlobalBurst: 240, StrictRequests: 10, StrictWindow: 15 * time.Minute, AuthFailureRequests: 5, AuthFailureWindow: 15 * time.Minute, AuthPrefixRequests: 20, AuthGlobalRequests: 1000}
	}
	return settings
}

func classifyRateLimit(r *http.Request, settings RateLimitSettings) (string, int, time.Duration) {
	if r.URL.Path == "/api/"+apiVersion+"/server/auth/check" {
		return "strict", settings.StrictRequests, settings.StrictWindow
	}
	if r.Method == http.MethodPost && (r.URL.Path == "/server/preferences/token/create" || r.URL.Path == "/server/preferences/token/restore" || r.URL.Path == "/server/preferences/token/reveal" || r.URL.Path == "/server/preferences/token/rotate" || r.URL.Path == "/server/preferences/token/revoke" || strings.HasSuffix(r.URL.Path, "/reveal") || strings.HasSuffix(r.URL.Path, "/rotate")) {
		return "strict", settings.StrictRequests, settings.StrictWindow
	}
	if r.URL.Path == "/api/"+apiVersion+"/server/preferences/tokens/primary" && (r.Method == http.MethodPost || r.Method == http.MethodDelete) {
		return "strict", settings.StrictRequests, settings.StrictWindow
	}
	if strings.HasPrefix(r.URL.Path, "/api/"+apiVersion+"/server/preferences/tokens/") && (strings.HasSuffix(r.URL.Path, "/reveal") || strings.HasSuffix(r.URL.Path, "/rotate")) && r.Method == http.MethodPost {
		return "strict", settings.StrictRequests, settings.StrictWindow
	}
	if strings.Contains(r.URL.Path, "healthz") || strings.HasSuffix(r.URL.Path, "/health") || r.URL.Path == "/healthz" {
		return "health", settings.HealthRequests, settings.HealthWindow
	}
	if r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodPatch || r.Method == http.MethodDelete {
		return "write", settings.WriteRequests, settings.WriteWindow
	}
	return "read", settings.ReadRequests, settings.ReadWindow
}

func (limiter *rateLimiter) allow(identity, class string, limit int, window time.Duration, globalLimit int, now time.Time) (bool, int) {
	if window <= 0 {
		window = time.Minute
	}
	limiter.mu.Lock()
	backend, prefix := limiter.cache, limiter.cachePrefix
	classKey, globalKey := limiter.keyFor(identity, class), limiter.keyFor(identity, "global")
	limiter.mu.Unlock()
	if backend != nil && !limiter.cacheFallback.Load() {
		cacheContext, cancel := context.WithTimeout(context.Background(), time.Second)
		allowed, retry, err := backend.AllowRateLimit(cacheContext, prefix+"rate:"+hex.EncodeToString([]byte(classKey)), prefix+"rate:"+hex.EncodeToString([]byte(globalKey)), window, limit, globalLimit, now)
		cancel()
		if err == nil {
			if allowed {
				limiter.recordAllowed(classKey, globalKey, window, now)
			}
			return allowed, retry
		}
		if err != nil {
			limiter.cacheFallback.Store(true)
		}
	}
	limiter.mu.Lock()
	defer limiter.mu.Unlock()
	if limiter.counters == nil {
		limiter.counters = make(map[string]rateWindow)
	}
	if len(limiter.counters) > 100000 {
		for key, counter := range limiter.counters {
			if now.Sub(counter.seen) > 48*time.Hour {
				delete(limiter.counters, key)
			}
		}
	}
	classKey = limiter.keyFor(identity, class)
	globalKey = limiter.keyFor(identity, "global")
	if len(limiter.counters) >= 100000 {
		if _, classExists := limiter.counters[classKey]; !classExists {
			if _, globalExists := limiter.counters[globalKey]; !globalExists {
				return false, 1
			}
		}
	}
	classCounter := limiter.counters[classKey]
	globalCounter := limiter.counters[globalKey]
	classCount, _ := weightedCount(classCounter, window, now)
	globalCount, _ := weightedCount(globalCounter, time.Minute, now)
	classLimited := classCount+1 > float64(limit)
	globalLimited := globalCount+1 > float64(globalLimit)
	if classLimited || globalLimited {
		retry := time.Second
		if classLimited {
			retry = rateRetryAfter(classCounter, window, limit, now)
		}
		if globalLimited {
			retry = max(retry, rateRetryAfter(globalCounter, time.Minute, globalLimit, now))
		}
		return false, max(1, int(math.Ceil(retry.Seconds())))
	}
	limiter.counters[classKey] = advanceRateWindow(classCounter, window, now)
	limiter.counters[globalKey] = advanceRateWindow(globalCounter, time.Minute, now)
	limiter.counters[classKey] = incrementRateWindow(limiter.counters[classKey], now)
	limiter.counters[globalKey] = incrementRateWindow(limiter.counters[globalKey], now)
	return true, 0
}

func (limiter *rateLimiter) recordAllowed(classKey, globalKey string, window time.Duration, now time.Time) {
	limiter.mu.Lock()
	defer limiter.mu.Unlock()
	if limiter.counters == nil {
		limiter.counters = make(map[string]rateWindow)
	}
	limiter.counters[classKey] = incrementRateWindow(advanceRateWindow(limiter.counters[classKey], window, now), now)
	limiter.counters[globalKey] = incrementRateWindow(advanceRateWindow(limiter.counters[globalKey], time.Minute, now), now)
}

func (limiter *rateLimiter) atLimit(identity, class string, limit int, window time.Duration, now time.Time) bool {
	if limit < 1 {
		return false
	}
	limiter.mu.Lock()
	backend, prefix, key := limiter.cache, limiter.cachePrefix, limiter.keyFor(identity, class)
	limiter.mu.Unlock()
	if backend != nil && !limiter.cacheFallback.Load() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		limited, err := backend.RateLimitAtLimit(ctx, prefix+"rate:"+hex.EncodeToString([]byte(key)), window, limit, now)
		cancel()
		if err == nil {
			return limited
		}
		limiter.cacheFallback.Store(true)
	}
	limiter.mu.Lock()
	defer limiter.mu.Unlock()
	count, _ := weightedCount(limiter.counters[limiter.keyFor(identity, class)], window, now)
	return count >= float64(limit)
}

func (limiter *rateLimiter) record(identity, class string, window time.Duration, limit int, now time.Time) bool {
	limiter.mu.Lock()
	backend, prefix, key := limiter.cache, limiter.cachePrefix, limiter.keyFor(identity, class)
	limiter.mu.Unlock()
	if backend != nil && !limiter.cacheFallback.Load() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		allowed, err := backend.RecordRateLimit(ctx, prefix+"rate:"+hex.EncodeToString([]byte(key)), window, limit, now)
		cancel()
		if err == nil {
			if allowed {
				limiter.recordCounter(key, window, now)
			}
			return allowed
		}
		limiter.cacheFallback.Store(true)
	}
	limiter.mu.Lock()
	defer limiter.mu.Unlock()
	if limiter.counters == nil {
		limiter.counters = make(map[string]rateWindow)
	}
	key = limiter.keyFor(identity, class)
	if _, exists := limiter.counters[key]; !exists && len(limiter.counters) >= 100000 {
		return false
	}
	limiter.counters[key] = incrementRateWindow(advanceRateWindow(limiter.counters[key], window, now), now)
	return true
}

func (limiter *rateLimiter) recordCounter(key string, window time.Duration, now time.Time) {
	limiter.mu.Lock()
	defer limiter.mu.Unlock()
	if limiter.counters == nil {
		limiter.counters = make(map[string]rateWindow)
	}
	limiter.counters[key] = incrementRateWindow(advanceRateWindow(limiter.counters[key], window, now), now)
}

func rateRetryAfter(counter rateWindow, window time.Duration, limit int, now time.Time) time.Duration {
	seconds := int64(window / time.Second)
	if seconds < 1 {
		seconds = 1
	}
	start := now.Unix() / seconds * seconds
	progress := float64(now.Unix()%seconds) / float64(seconds)
	remaining := time.Duration(float64(window) * (1 - progress))
	current := counter.current
	if counter.start == start {
		if current < limit {
			return remaining
		}
		fraction := 1 - float64(limit-1)/float64(current)
		return remaining + time.Duration(float64(window)*fraction)
	}
	if counter.start == start-seconds && current > 0 {
		fraction := 1 - float64(limit-1)/float64(current)
		wait := time.Duration(float64(window)*fraction) - time.Duration(float64(window)*progress)
		if wait > 0 {
			return wait
		}
	}
	return remaining
}

func weightedCount(counter rateWindow, window time.Duration, now time.Time) (float64, time.Duration) {
	seconds := int64(window / time.Second)
	if seconds < 1 {
		seconds = 1
	}
	start := now.Unix() / seconds * seconds
	if counter.start == start {
		progress := float64(now.Unix()%seconds) / float64(seconds)
		return float64(counter.current) + float64(counter.previous)*(1-progress), time.Duration(float64(window) * (1 - progress))
	}
	if counter.start == start-seconds {
		progress := float64(now.Unix()%seconds) / float64(seconds)
		return float64(counter.current) * (1 - progress), time.Duration(float64(window) * (1 - progress))
	}
	return 0, time.Duration(seconds)*time.Second - time.Duration(now.Unix()%seconds)*time.Second
}

func advanceRateWindow(counter rateWindow, window time.Duration, now time.Time) rateWindow {
	seconds := int64(window / time.Second)
	if seconds < 1 {
		seconds = 1
	}
	start := now.Unix() / seconds * seconds
	if counter.start == start {
		counter.seen = now
		return counter
	}
	if counter.start == start-seconds {
		counter.previous = counter.current
	} else {
		counter.previous = 0
	}
	counter.start = start
	counter.current = 0
	counter.seen = now
	return counter
}

func incrementRateWindow(counter rateWindow, now time.Time) rateWindow {
	counter.current++
	counter.seen = now
	return counter
}

func (limiter *rateLimiter) keyFor(identity, class string) string {
	mac := hmac.New(sha256.New, limiter.key[:])
	_, _ = mac.Write([]byte(identity + "\x00" + class))
	return string(mac.Sum(nil))
}
