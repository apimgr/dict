package server

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"io"
	"log"
	"math"
	"math/big"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	auditlog "github.com/apimgr/dict/src/audit"
	"github.com/go-chi/chi/v5"
)

type reportBucket struct {
	tokens float64
	last   time.Time
}

var reportDirectivePattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,63}$`)

func (s *Server) browserReport(w http.ResponseWriter, r *http.Request) {
	name := chi.URLParam(r, "name")
	if !validReportName(name) {
		apiError(w, r, http.StatusNotFound, "error.not_found")
		return
	}
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || !supportedReportMediaType(name, strings.ToLower(mediaType)) {
		apiError(w, r, http.StatusUnsupportedMediaType, "error.unsupported_media_type")
		return
	}
	settings := s.currentCORSSettings()
	allowed, retryAfter := s.allowReport(r, settings)
	if !allowed {
		w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
		s.recordRateLimitAudit(r, settings.ReportsBurst)
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if name == "csp" {
		if settings.ReportsEnabled && reportSample(settings.ReportsSampleRate) {
			for _, violation := range parseCSPViolations(body, mediaType) {
				s.recordCSPViolationAudit(r, violation)
			}
		}
	} else if count, valid := browserReportCount(body, mediaType); valid && count > 0 {
		cspCount := 0
		if name == "default" {
			violations := parseCSPViolations(body, mediaType)
			cspCount = len(violations)
			if settings.ReportsEnabled && reportSample(settings.ReportsSampleRate) {
				for _, violation := range violations {
					s.recordCSPViolationAudit(r, violation)
				}
			}
		}
		if otherCount := count - cspCount; otherCount > 0 {
			ip := auditClientIdentity(r, s.currentCORSSettings())
			log.Printf("security.browser_report route=%q media_type=%q report_count=%d client_ip=%q", name, mediaType, otherCount, ip)
			s.appendRequestAudit(r, auditlog.Event{
				Name: "security.browser_report", Category: "security", Severity: "info", Result: "success",
				Details: map[string]any{"ip": ip, "route_name": name, "media_type": mediaType, "report_count": otherCount},
			})
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) recordCSPViolationAudit(r *http.Request, violation cspViolation) {
	ip := auditClientIdentity(r, s.currentCORSSettings())
	log.Printf("security.csp_violation blocked_uri=%q violated_directive=%q", violation.blockedURI, violation.directive)
	s.appendRequestAudit(r, auditlog.Event{
		Name: "security.csp_violation", Category: "security", Severity: "warn", Result: "success",
		Details: map[string]any{"ip": ip, "blocked_uri": violation.blockedURI, "violated_directive": violation.directive},
	})
}

func validReportName(name string) bool {
	switch name {
	case "csp", "nel", "default", "deprecation", "intervention", "crash", "error":
		return true
	default:
		return false
	}
}

func supportedReportMediaType(name, mediaType string) bool {
	switch name {
	case "csp":
		return mediaType == "application/csp-report" || mediaType == "application/reports+json"
	case "error":
		return mediaType == "application/json"
	default:
		return mediaType == "application/reports+json"
	}
}

func (s *Server) allowReport(r *http.Request, settings CORSSettings) (bool, int) {
	ip := reportClientIP(r, settings)
	if ip == "" {
		return false, 1
	}
	s.reportKeyOnce.Do(func() {
		if err := initializeReportKey(&s.reportKey, rand.Read); err != nil {
			log.Printf("ERROR: generate browser-report rate-limit key: %v", err)
		}
	})
	if s.reportKey == ([32]byte{}) {
		return false, 1
	}
	mac := hmac.New(sha256.New, s.reportKey[:])
	_, _ = mac.Write([]byte(ip))
	key := string(mac.Sum(nil))
	now := time.Now()
	capacity := float64(settings.ReportsBurst)
	refillPerSecond := float64(settings.ReportsPerMinute) / 60
	s.reportMu.Lock()
	defer s.reportMu.Unlock()
	if s.reportBuckets == nil {
		s.reportBuckets = make(map[string]*reportBucket)
	}
	if len(s.reportBuckets) >= 10000 {
		for existingKey, existing := range s.reportBuckets {
			if now.Sub(existing.last) > time.Hour {
				delete(s.reportBuckets, existingKey)
			}
		}
	}
	bucket := s.reportBuckets[key]
	if bucket == nil {
		if len(s.reportBuckets) >= 10000 {
			return false, 1
		}
		bucket = &reportBucket{tokens: capacity, last: now}
		s.reportBuckets[key] = bucket
	}
	bucket.tokens = math.Min(capacity, bucket.tokens+now.Sub(bucket.last).Seconds()*refillPerSecond)
	bucket.last = now
	if bucket.tokens < 1 {
		retryAfter := int(math.Ceil((1 - bucket.tokens) / refillPerSecond))
		if retryAfter < 1 {
			retryAfter = 1
		}
		return false, retryAfter
	}
	bucket.tokens--
	return true, 0
}

func initializeReportKey(key *[32]byte, read func([]byte) (int, error)) error {
	n, err := read(key[:])
	if err != nil {
		*key = [32]byte{}
		return err
	}
	if n != len(key) {
		*key = [32]byte{}
		return io.ErrUnexpectedEOF
	}
	return nil
}

func reportClientIP(r *http.Request, settings CORSSettings) string {
	peer := normalizedClientAddress(r.RemoteAddr)
	if !peer.IsValid() {
		return ""
	}
	if !trustedProxyPeer(r.RemoteAddr, settings) {
		return peer.String()
	}

	header := strings.ToLower(strings.TrimSpace(settings.IPHeader))
	if header == "" || header == "auto" {
		for _, name := range []string{"X-Forwarded-For", "Forwarded", "CF-Connecting-IP", "True-Client-IP", "X-Real-IP", "X-Client-IP"} {
			if values := r.Header.Values(name); len(values) > 0 {
				if address, valid := resolveClientChain(peer, name, values, settings); valid {
					return address.String()
				}
			}
		}
		return peer.String()
	}
	for name := range r.Header {
		if strings.ToLower(name) == header {
			if address, valid := resolveClientChain(peer, name, r.Header.Values(name), settings); valid {
				return address.String()
			}
			return peer.String()
		}
	}
	return peer.String()
}

func resolveClientChain(peer netip.Addr, name string, values []string, settings CORSSettings) (netip.Addr, bool) {
	var hops []netip.Addr
	joined := strings.Join(values, ",")
	switch strings.ToLower(name) {
	case "x-forwarded-for", "forwarded":
		for _, item := range strings.Split(joined, ",") {
			candidate := strings.TrimSpace(item)
			if strings.EqualFold(name, "Forwarded") {
				candidate = forwardedForValue(candidate)
			}
			address := normalizedClientAddress(candidate)
			if !address.IsValid() {
				hops = append(hops, netip.Addr{})
			} else {
				hops = append(hops, address)
			}
		}
	default:
		address := normalizedClientAddress(firstForwardedValue(joined))
		if address.IsValid() {
			return address, true
		}
		return netip.Addr{}, false
	}
	if len(hops) > 32 {
		hops = hops[len(hops)-32:]
	}
	client := peer
	validHop := false
	for i := len(hops) - 1; i >= 0; i-- {
		hop := hops[i]
		if !hop.IsValid() {
			return client, validHop
		}
		validHop = true
		client = hop
		if !trustedProxyAddress(hop, settings) {
			return client, true
		}
	}
	return client, validHop
}

func forwardedForValue(element string) string {
	for _, field := range strings.Split(element, ";") {
		key, value, found := strings.Cut(strings.TrimSpace(field), "=")
		if !found || !strings.EqualFold(key, "for") {
			continue
		}
		return strings.Trim(strings.TrimSpace(value), "\"")
	}
	return ""
}

func normalizedClientAddress(value string) netip.Addr {
	value = strings.TrimSpace(value)
	if host, _, err := net.SplitHostPort(value); err == nil {
		value = host
	} else if strings.HasPrefix(value, "[") && strings.HasSuffix(value, "]") {
		value = strings.TrimSuffix(strings.TrimPrefix(value, "["), "]")
	}
	if zone := strings.LastIndexByte(value, '%'); zone >= 0 {
		value = value[:zone]
	}
	address, err := netip.ParseAddr(value)
	if err != nil {
		return netip.Addr{}
	}
	return address.Unmap()
}

type cspViolation struct {
	blockedURI string
	directive  string
}

func parseCSPViolations(body []byte, mediaType string) []cspViolation {
	var root any
	if json.Unmarshal(body, &root) != nil {
		return nil
	}
	violations := make([]cspViolation, 0)
	if mediaType == "application/csp-report" {
		if object, ok := root.(map[string]any); ok {
			if report, ok := object["csp-report"].(map[string]any); ok {
				violations = append(violations, cspViolationFromMap(report))
			}
		}
		return violations
	}
	reports, ok := root.([]any)
	if !ok {
		return nil
	}
	for _, item := range reports {
		object, ok := item.(map[string]any)
		if !ok || object["type"] != "csp-violation" {
			continue
		}
		if report, ok := object["body"].(map[string]any); ok {
			violations = append(violations, cspViolationFromMap(report))
		}
	}
	return violations
}

func cspViolationFromMap(report map[string]any) cspViolation {
	blocked := stringField(report, "blocked-uri", "blockedURL")
	directive := stringField(report, "effective-directive", "violated-directive", "effectiveDirective")
	if strings.Contains(directive, " ") {
		directive = strings.Fields(directive)[0]
	}
	if !reportDirectivePattern.MatchString(directive) {
		directive = "other"
	}
	return cspViolation{blockedURI: sanitizeBlockedURI(blocked), directive: directive}
}

func sanitizeBlockedURI(value string) string {
	value = strings.TrimSpace(value)
	parsed, err := url.Parse(value)
	if err == nil && parsed.Host != "" && (parsed.Scheme == "http" || parsed.Scheme == "https") && parsed.User == nil {
		return parsed.Scheme + "://" + parsed.Host
	}
	switch {
	case strings.HasPrefix(value, "data:"):
		return "data:"
	case strings.HasPrefix(value, "blob:"):
		return "blob:"
	case strings.EqualFold(value, "inline"):
		return "inline"
	case strings.EqualFold(value, "eval"):
		return "eval"
	default:
		return "other"
	}
}

func stringField(object map[string]any, keys ...string) string {
	for _, key := range keys {
		if value, ok := object[key].(string); ok && value != "" {
			return value
		}
	}
	return ""
}

func browserReportCount(body []byte, mediaType string) (int, bool) {
	var value any
	if json.Unmarshal(body, &value) != nil {
		return 0, false
	}
	if mediaType == "application/reports+json" {
		list, ok := value.([]any)
		if !ok {
			return 0, false
		}
		return len(list), true
	}
	if _, ok := value.(map[string]any); !ok {
		return 0, false
	}
	return 1, true
}

func reportSample(rate float64) bool {
	if rate >= 1 {
		return true
	}
	if rate <= 0 {
		return false
	}
	value, err := rand.Int(rand.Reader, big.NewInt(1_000_000))
	return err == nil && float64(value.Int64()) < rate*1_000_000
}
