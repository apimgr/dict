package server

import (
	"bytes"
	"container/list"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	auditlog "github.com/apimgr/dict/src/audit"
	"github.com/apimgr/dict/src/database"
)

const (
	abuseWindowDuration = time.Minute
	abuseMultiplier     = 10
	abuseBlockDuration  = time.Hour
	abuseTokenDuration  = 15 * time.Minute
	abuseAlertInterval  = time.Hour
	abusePruneInterval  = 30 * time.Second
	maxAbuseWindows     = 50000
)

type abuseWindow struct {
	requests []time.Time
	element  *list.Element
}

type SecurityIPEntry struct {
	Prefix      netip.Prefix
	Description string
}

func (s *Server) SetIPBlockStore(store *database.Store) error {
	if store == nil {
		return nil
	}
	blocks, err := store.LoadTemporaryIPBlocks(context.Background(), time.Now().UTC())
	if err != nil {
		return err
	}
	s.abuseMu.Lock()
	s.ipBlockStore = store
	s.temporaryIPBlocks = make(map[string]database.IPBlock, len(blocks))
	allowPrefixes := append([]netip.Prefix(nil), s.allowlistPrefixes...)
	removed := make([]string, 0)
	for _, block := range blocks {
		address, parseErr := netip.ParseAddr(block.IP)
		if parseErr == nil && prefixContainsAny(allowPrefixes, address) {
			removed = append(removed, block.IP)
			continue
		}
		s.temporaryIPBlocks[block.IP] = block
	}
	s.abuseMu.Unlock()
	for _, ip := range removed {
		if err := store.DeleteTemporaryIPBlock(context.Background(), ip); err != nil {
			return err
		}
		s.appendSystemSecurityAudit("security.ip_unblocked", ip, "allowlist precedence")
	}
	return nil
}

func (s *Server) SetSecurityIPEntries(allowlist, blocked []SecurityIPEntry) {
	allowPrefixes := make([]netip.Prefix, 0, len(allowlist))
	newAllowlist := make(map[string]string, len(allowlist))
	for _, entry := range allowlist {
		allowPrefixes = append(allowPrefixes, entry.Prefix)
		newAllowlist[entry.Prefix.String()] = entry.Description
	}
	blockedEntries := append([]SecurityIPEntry(nil), blocked...)
	s.abuseMu.Lock()
	previousAllowlist := make(map[string]struct{}, len(s.allowlistPrefixes))
	for _, prefix := range s.allowlistPrefixes {
		previousAllowlist[prefix.String()] = struct{}{}
	}
	s.allowlistPrefixes = allowPrefixes
	s.permanentIPBlocks = blockedEntries
	store := s.ipBlockStore
	remove := make([]string, 0)
	for ip := range s.temporaryIPBlocks {
		address, err := netip.ParseAddr(ip)
		if err == nil && prefixContainsAny(allowPrefixes, address) {
			delete(s.temporaryIPBlocks, ip)
			remove = append(remove, ip)
		}
	}
	s.abuseMu.Unlock()
	for cidr, description := range newAllowlist {
		if _, exists := previousAllowlist[cidr]; !exists {
			s.appendAllowlistAudit("security.ip_allowlisted", cidr, description)
		}
	}
	for cidr := range previousAllowlist {
		if _, exists := newAllowlist[cidr]; !exists {
			s.appendAllowlistAudit("security.ip_allowlist_removed", cidr, "configuration changed")
		}
	}
	for _, ip := range remove {
		if store != nil {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			if err := store.DeleteTemporaryIPBlock(ctx, ip); err != nil {
				log.Printf("WARN: cannot remove allowlisted temporary IP block")
			}
			cancel()
		}
		s.appendSystemSecurityAudit("security.ip_unblocked", ip, "allowlist precedence")
	}
}

func (s *Server) appendAllowlistAudit(name, cidr, description string) {
	event := auditlog.Event{
		Name: name, Category: "security", Severity: "info", Result: "success",
		Actor: auditlog.Actor{Type: "system"}, Target: map[string]any{"type": "cidr", "id": cidr},
		Details: map[string]any{"cidr": cidr, "description": description},
	}
	s.appendSecurityEvent(event)
}

func (s *Server) SetAbuseNotifier(notifier func(context.Context, string, map[string]string) error) {
	s.abuseMu.Lock()
	s.abuseNotify = notifier
	s.abuseMu.Unlock()
}

func (s *Server) ipBlockMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		address, valid := netip.ParseAddr(requestClientIP(r, s.currentCORSSettings()))
		if valid == nil {
			address = address.Unmap()
		}
		if valid == nil && s.isAllowlisted(address) {
			ctx := context.WithValue(r.Context(), allowlistedContextKey{}, true)
			next.ServeHTTP(w, r.WithContext(ctx))
			return
		}
		s.abuseMu.RLock()
		manager, enabled := s.blocklistManager, s.blocklistEnabled
		action, rejectMessage, logBlocked := s.blocklistAction, s.blocklistRejectMessage, s.blocklistLogBlocked
		s.abuseMu.RUnlock()
		if enabled && manager != nil {
			if valid == nil {
				if source, matched := manager.MatchIP(address); matched {
					if s.rejectBlocklisted(w, r, action, rejectMessage, logBlocked, source) {
						return
					}
				}
			}
			for _, target := range blocklistDomainTargets(r) {
				if source, matched := manager.MatchDomain(target); matched {
					if s.rejectBlocklisted(w, r, action, rejectMessage, logBlocked, source) {
						return
					}
				}
			}
		}
		if valid == nil {
			if block, blocked := s.matchingIPBlock(address, time.Now()); blocked {
				if block.ExpiresAt != nil {
					w.Header().Set("Retry-After", strconv.Itoa(max(1, int(time.Until(*block.ExpiresAt).Seconds()))))
				}
				apiError(w, r, http.StatusForbidden, "error.forbidden")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) rejectBlocklisted(w http.ResponseWriter, r *http.Request, action, message string, logBlocked bool, source string) bool {
	if logBlocked {
		log.Printf("WARN: request blocked by source %s", source)
	}
	if action == "drop" {
		w.Header().Set("Connection", "close")
		if hijacker, ok := w.(http.Hijacker); ok {
			connection, _, err := hijacker.Hijack()
			if err == nil {
				_ = connection.Close()
			}
			return true
		}
		panic(http.ErrAbortHandler)
	}
	if strings.TrimSpace(message) != "" {
		if isAPIPath(r.URL.Path) || apiResponseFormat(r) == "text" {
			if apiResponseFormat(r) == "text" {
				w.Header().Set("Content-Type", "text/plain; charset=utf-8")
				w.Header().Set("X-Content-Type-Options", "nosniff")
				w.WriteHeader(http.StatusForbidden)
				_, _ = fmt.Fprintf(w, "ERROR: FORBIDDEN: %s\n", message)
			} else {
				writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "FORBIDDEN", "message": message})
			}
		} else {
			w.Header().Set("Cache-Control", "no-store")
			s.render(w, r, pageData{Page: "error", Title: "error.forbidden", Error: message, ErrorHeading: "403", StatusText: http.StatusText(http.StatusForbidden), ErrorReturnURL: prefixURLPath(s.resolveRequestURL(r).baseURL, "/"), StatusCode: http.StatusForbidden})
		}
	} else {
		apiError(w, r, http.StatusForbidden, "error.forbidden")
	}
	return true
}

func blocklistDomainTargets(r *http.Request) []string {
	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
		return append([]string{origin}, blocklistRequestValues(r)...)
	}
	if referer := strings.TrimSpace(r.Header.Get("Referer")); referer != "" {
		return append([]string{referer}, blocklistRequestValues(r)...)
	}
	return blocklistRequestValues(r)
}

func blocklistRequestValues(r *http.Request) []string {
	values := make([]string, 0)
	for key, items := range r.URL.Query() {
		lower := strings.ToLower(key)
		if blocklistTargetKey(lower) {
			values = append(values, items...)
		}
	}
	if r.Body == nil {
		return values
	}
	contentType := strings.ToLower(r.Header.Get("Content-Type"))
	if !strings.Contains(contentType, "application/json") && !strings.Contains(contentType, "application/x-www-form-urlencoded") {
		return values
	}
	const maximumScanBody = 10 << 20
	originalBody := r.Body
	body, err := io.ReadAll(io.LimitReader(originalBody, maximumScanBody+1))
	if err != nil || len(body) > maximumScanBody {
		r.Body = &blocklistReplayBody{Reader: io.MultiReader(bytes.NewReader(body), originalBody), closer: originalBody}
		return values
	}
	_ = originalBody.Close()
	r.Body = io.NopCloser(bytes.NewReader(body))
	if strings.Contains(contentType, "application/json") {
		var data any
		if json.Unmarshal(body, &data) == nil {
			collectBlocklistJSON(data, "", &values)
		}
	} else if strings.Contains(contentType, "application/x-www-form-urlencoded") {
		if form, err := url.ParseQuery(string(body)); err == nil {
			for key, items := range form {
				if blocklistTargetKey(strings.ToLower(key)) {
					values = append(values, items...)
				}
			}
		}
	}
	return values
}

func blocklistTargetKey(key string) bool {
	for _, fragment := range []string{"url", "email", "target", "destination", "link", "webhook"} {
		if strings.Contains(key, fragment) {
			return true
		}
	}
	return false
}

type blocklistReplayBody struct {
	io.Reader
	closer io.Closer
}

func (body *blocklistReplayBody) Close() error { return body.closer.Close() }

func collectBlocklistJSON(value any, key string, targets *[]string) {
	switch item := value.(type) {
	case map[string]any:
		for childKey, child := range item {
			collectBlocklistJSON(child, childKey, targets)
		}
	case []any:
		for _, child := range item {
			collectBlocklistJSON(child, key, targets)
		}
	case string:
		lower := strings.ToLower(key)
		if blocklistTargetKey(lower) {
			*targets = append(*targets, item)
		}
	}
}

type allowlistedContextKey struct{}

func isAllowlistedRequest(r *http.Request) bool {
	allowlisted, _ := r.Context().Value(allowlistedContextKey{}).(bool)
	return allowlisted
}

func (s *Server) isAllowlisted(address netip.Addr) bool {
	s.abuseMu.RLock()
	defer s.abuseMu.RUnlock()
	return prefixContainsAny(s.allowlistPrefixes, address)
}

func prefixContainsAny(prefixes []netip.Prefix, address netip.Addr) bool {
	for _, prefix := range prefixes {
		if prefix.Contains(address) {
			return true
		}
	}
	return false
}

func (s *Server) matchingIPBlock(address netip.Addr, now time.Time) (database.IPBlock, bool) {
	s.abuseMu.RLock()
	defer s.abuseMu.RUnlock()
	for _, block := range s.permanentIPBlocks {
		if block.Prefix.Contains(address) {
			return database.IPBlock{IP: address.String(), CIDR: block.Prefix.String(), Type: database.BlockTypePermanent, Reason: block.Description}, true
		}
	}
	block, ok := s.temporaryIPBlocks[address.String()]
	return block, ok && block.ExpiresAt != nil && now.Before(*block.ExpiresAt)
}

func (s *Server) recordAbuseRequest(key string, now time.Time) int {
	s.abuseMu.Lock()
	defer s.abuseMu.Unlock()
	if s.abuseWindows == nil {
		s.abuseWindows = make(map[string]abuseWindow)
		s.abuseLRU = list.New()
	} else if s.abuseLRU == nil {
		s.abuseLRU = list.New()
		for identity := range s.abuseWindows {
			window := s.abuseWindows[identity]
			window.element = s.abuseLRU.PushFront(identity)
			s.abuseWindows[identity] = window
		}
	}
	if s.abusePruneAt.IsZero() || !now.Before(s.abusePruneAt) {
		for identity, tracked := range s.abuseWindows {
			kept := tracked.requests[:0]
			for _, requestAt := range tracked.requests {
				if now.Sub(requestAt) < abuseWindowDuration {
					kept = append(kept, requestAt)
				}
			}
			if len(kept) == 0 {
				if tracked.element != nil {
					s.abuseLRU.Remove(tracked.element)
				}
				delete(s.abuseWindows, identity)
			} else {
				s.abuseWindows[identity] = abuseWindow{requests: kept, element: tracked.element}
			}
		}
		s.abusePruneAt = now.Add(abusePruneInterval)
	}
	window, exists := s.abuseWindows[key]
	if exists {
		s.abuseLRU.MoveToFront(window.element)
	} else {
		if len(s.abuseWindows) >= maxAbuseWindows {
			oldest := s.abuseLRU.Back()
			if oldest != nil {
				delete(s.abuseWindows, oldest.Value.(string))
				s.abuseLRU.Remove(oldest)
			}
		}
		window.element = s.abuseLRU.PushFront(key)
	}
	kept := window.requests[:0]
	for _, requestAt := range window.requests {
		if now.Sub(requestAt) < abuseWindowDuration {
			kept = append(kept, requestAt)
		}
	}
	kept = append(kept, now)
	window.requests = kept
	s.abuseWindows[key] = window
	return len(kept)
}

func (s *Server) requestFloodThreshold(class string, settings RateLimitSettings) int {
	limit, window := settings.ReadRequests, settings.ReadWindow
	switch class {
	case "write", "strict":
		limit, window = settings.WriteRequests, settings.WriteWindow
	case "health":
		limit, window = settings.HealthRequests, settings.HealthWindow
	}
	if window <= 0 {
		window = time.Minute
	}
	perMinute := (int64(limit)*int64(time.Minute) + int64(window) - 1) / int64(window)
	return max(1, int(perMinute)*abuseMultiplier)
}

func (s *Server) detectAbuse(r *http.Request, settings RateLimitSettings, ip string, class string, tokenHash string, now time.Time) {
	classCount := s.recordAbuseRequest("ip:"+ip+":"+class, now)
	globalCount := s.recordAbuseRequest("ip:"+ip+":global", now)
	if classCount > s.requestFloodThreshold(class, settings) || globalCount > abuseMultiplier*settings.GlobalBurst {
		s.blockAbusiveIP(ip, classCount+globalCount, now)
	}
	if tokenHash == "" {
		return
	}
	tokenCount := s.recordAbuseRequest("token:"+tokenHash+":"+class, now)
	if tokenCount > s.requestFloodThreshold(class, settings) {
		s.throttleAbusiveToken(tokenHash, tokenCount, now)
	}
}

func (s *Server) validAbuseToken(r *http.Request) string {
	credential := bearerCredential(r)
	if credential == "" {
		return ""
	}
	if s.validOperatorTokenValue(credential) {
		return credential
	}
	s.operatorTokenMu.RLock()
	store := s.ownerTokenStore
	s.operatorTokenMu.RUnlock()
	if store == nil {
		return ""
	}
	if _, err := s.validateOwnerTokenForAuth(r.Context(), store, credential); err != nil {
		return ""
	}
	return credential
}

func (s *Server) activeTokenThrottle(tokenHash string, now time.Time) time.Duration {
	key := "api-abuse:" + tokenHash
	s.rateLimiter.mu.Lock()
	defer s.rateLimiter.mu.Unlock()
	counter, ok := s.rateLimiter.counters[s.rateLimiter.keyFor(key, "api_abuse")]
	if !ok || counter.start <= now.Unix() {
		return 0
	}
	return time.Unix(counter.start, 0).Sub(now)
}

func (s *Server) throttleAbusiveToken(tokenHash string, count int, now time.Time) {
	key := "api-abuse:" + tokenHash
	s.rateLimiter.mu.Lock()
	if s.rateLimiter.counters == nil {
		s.rateLimiter.counters = make(map[string]rateWindow)
	}
	counterKey := s.rateLimiter.keyFor(key, "api_abuse")
	counter := s.rateLimiter.counters[counterKey]
	if counter.start > now.Unix() {
		s.rateLimiter.mu.Unlock()
		return
	}
	s.rateLimiter.counters[counterKey] = rateWindow{start: now.Add(abuseTokenDuration).Unix(), current: 1, seen: now}
	s.rateLimiter.mu.Unlock()
	if s.recordAbuseAlert("token:"+tokenHash, now) {
		if !s.recordPersistedAbuseAlert(tokenHash, now) {
			return
		}
		s.appendSystemSecurityAudit("abuse.api_abuse", tokenHash, "15-minute token throttle")
		s.sendAbuseAlert("api_abuse", map[string]string{"token_hash": tokenHash, "request_count": strconv.Itoa(count), "reason": "token request rate exceeded", "duration": abuseTokenDuration.String()})
	}
}

func (s *Server) recordPersistedAbuseAlert(tokenHash string, now time.Time) bool {
	key := "api-abuse-alert:" + tokenHash
	s.rateLimiter.mu.Lock()
	defer s.rateLimiter.mu.Unlock()
	if s.rateLimiter.counters == nil {
		s.rateLimiter.counters = make(map[string]rateWindow)
	}
	counterKey := s.rateLimiter.keyFor(key, "api_abuse_alert")
	counter := s.rateLimiter.counters[counterKey]
	if counter.start > now.Unix() {
		return false
	}
	s.rateLimiter.counters[counterKey] = rateWindow{start: now.Add(abuseAlertInterval).Unix(), current: 1, seen: now}
	return true
}

func (s *Server) recordAbuseAlert(key string, now time.Time) bool {
	s.abuseMu.Lock()
	defer s.abuseMu.Unlock()
	if s.abuseAlerts == nil {
		s.abuseAlerts = make(map[string]time.Time)
	}
	if previous := s.abuseAlerts[key]; now.Sub(previous) < abuseAlertInterval {
		return false
	}
	s.abuseAlerts[key] = now
	return true
}

func (s *Server) blockAbusiveIP(ip string, count int, now time.Time) {
	address, err := netip.ParseAddr(ip)
	if err != nil || s.isAllowlisted(address) {
		return
	}
	block := database.IPBlock{IP: address.Unmap().String(), Type: database.BlockTypeTemporary, Reason: "request flood", BlockedAt: now.UTC().Truncate(time.Second), OffenseCount: count, AutoBlocked: true}
	expires := block.BlockedAt.Add(abuseBlockDuration)
	block.ExpiresAt = &expires
	s.abuseMu.Lock()
	if existing, ok := s.temporaryIPBlocks[block.IP]; ok && existing.ExpiresAt != nil && now.Before(*existing.ExpiresAt) {
		s.abuseMu.Unlock()
		return
	}
	store := s.ipBlockStore
	if s.temporaryIPBlocks == nil {
		s.temporaryIPBlocks = make(map[string]database.IPBlock)
	}
	s.temporaryIPBlocks[block.IP] = block
	s.abuseMu.Unlock()
	if store != nil {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		if err := store.UpsertTemporaryIPBlock(ctx, block); err != nil {
			log.Printf("ERROR: persist automatic IP block failed")
		}
		cancel()
	}
	s.appendSecurityEvent(auditlog.Event{
		Name: "abuse.request_flood", Category: "security", Severity: "warn", Result: "failure",
		Actor: auditlog.Actor{Type: "system"}, Target: map[string]any{"type": "ip", "id": block.IP},
		Details: map[string]any{"ip": block.IP, "reason": block.Reason, "duration": abuseBlockDuration.String(), "offense_count": count},
	})
	s.appendSecurityEvent(auditlog.Event{
		Name: "security.ip_blocked", Category: "security", Severity: "warn", Result: "failure",
		Actor: auditlog.Actor{Type: "system"}, Target: map[string]any{"type": "ip", "id": block.IP},
		Details: map[string]any{"ip": block.IP, "reason": block.Reason, "duration": abuseBlockDuration.String()},
	})
	s.sendAbuseAlert("request_flood", map[string]string{"ip": block.IP, "request_count": strconv.Itoa(count), "reason": block.Reason, "duration": abuseBlockDuration.String()})
}

func (s *Server) sendAbuseAlert(name string, values map[string]string) {
	s.abuseMu.RLock()
	notifier := s.abuseNotify
	s.abuseMu.RUnlock()
	if notifier != nil {
		if err := notifier(context.Background(), name, values); err != nil {
			log.Printf("WARN: security abuse notification failed")
		}
	}
}

// IsAllowlisted reports the request context's allowlist state to downstream
// middleware. Authentication must not use this result to skip credential checks.
func IsAllowlisted(ctx context.Context) bool {
	allowlisted, _ := ctx.Value(allowlistedContextKey{}).(bool)
	return allowlisted
}

func (s *Server) appendSystemSecurityAudit(name, target, reason string) {
	s.appendSecurityEvent(auditlog.Event{
		Name: name, Category: "security", Severity: "warn", Result: "failure",
		Actor: auditlog.Actor{Type: "system"}, Target: map[string]any{"type": "ip_or_token_hash", "id": target},
		Details: map[string]any{"reason": reason},
	})
}

func (s *Server) appendSecurityEvent(event auditlog.Event) {
	if s.auditLogger != nil {
		if _, err := s.auditLogger.Append(event); err != nil {
			log.Printf("ERROR: append audit event %s: %v", event.Name, err)
		}
	}
	s.appendSecurityLog(event)
}

func hashAbuseToken(token string) string {
	digest := sha256.Sum256([]byte(token))
	return hex.EncodeToString(digest[:])
}
