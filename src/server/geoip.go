package server

import (
	"net"
	"net/http"
	"net/netip"
	"strings"

	auditlog "github.com/apimgr/dict/src/audit"
	"github.com/apimgr/dict/src/geoip"
)

type GeoIPPolicySettings struct {
	AllowCountries  []string
	DenyCountries   []string
	UnknownBehavior string
	TorBehavior     string
}

func (s *Server) SetGeoIPManager(manager *geoip.Manager) {
	s.geoIPMu.Lock()
	s.geoIPManager = manager
	s.geoIPMu.Unlock()
}

func (s *Server) SetGeoIPPolicy(policy GeoIPPolicySettings) {
	policy.AllowCountries = append([]string(nil), policy.AllowCountries...)
	policy.DenyCountries = append([]string(nil), policy.DenyCountries...)
	policy.UnknownBehavior = strings.ToLower(strings.TrimSpace(policy.UnknownBehavior))
	policy.TorBehavior = strings.ToLower(strings.TrimSpace(policy.TorBehavior))
	if policy.UnknownBehavior != "block" {
		policy.UnknownBehavior = "allow"
	}
	if policy.TorBehavior != "block" {
		policy.TorBehavior = "allow"
	}
	s.geoIPMu.Lock()
	s.geoIPPolicy = policy
	s.geoIPMu.Unlock()
}

func (s *Server) geoIPMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if IsAllowlisted(r.Context()) {
			next.ServeHTTP(w, r)
			return
		}
		s.geoIPMu.RLock()
		manager := s.geoIPManager
		policy := s.geoIPPolicy
		policy.AllowCountries = append([]string(nil), policy.AllowCountries...)
		policy.DenyCountries = append([]string(nil), policy.DenyCountries...)
		s.geoIPMu.RUnlock()
		clientIP := requestClientIP(r, s.currentCORSSettings())
		if s.isTorRequest(r) {
			if geoIPPolicyBlocks(policy, "", true) {
				s.rejectGeoIPRequest(w, r, clientIP, "TOR")
				return
			}
			next.ServeHTTP(w, r)
			return
		}
		if manager == nil {
			next.ServeHTTP(w, r)
			return
		}
		address, err := netip.ParseAddr(clientIP)
		if err != nil || !address.IsValid() {
			next.ServeHTTP(w, r)
			return
		}
		address = address.Unmap()
		if !isPublicGeoIPAddress(address) {
			next.ServeHTTP(w, r)
			return
		}
		country, available, lookupErr := manager.LookupCountry(address)
		if lookupErr != nil || !available {
			next.ServeHTTP(w, r)
			return
		}
		if geoIPPolicyBlocks(policy, country, false) {
			selector := country
			if selector == "" {
				selector = "UNKNOWN"
			}
			s.rejectGeoIPRequest(w, r, clientIP, selector)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func geoIPPolicyBlocks(policy GeoIPPolicySettings, country string, tor bool) bool {
	if tor {
		return policy.TorBehavior == "block"
	}
	if country == "" {
		return policy.UnknownBehavior == "block"
	}
	if len(policy.AllowCountries) > 0 {
		return !containsCountry(policy.AllowCountries, country)
	}
	return containsCountry(policy.DenyCountries, country)
}

func isPublicGeoIPAddress(address netip.Addr) bool {
	return address.IsValid() && !address.IsPrivate() && !address.IsLoopback() && !address.IsLinkLocalUnicast() && !address.IsLinkLocalMulticast() && !address.IsUnspecified()
}

func containsCountry(countries []string, country string) bool {
	for _, candidate := range countries {
		if candidate == country {
			return true
		}
	}
	return false
}

func (s *Server) isTorRequest(r *http.Request) bool {
	s.databaseHealthMu.RLock()
	torAddress := strings.ToLower(strings.TrimSpace(s.torAddress))
	s.databaseHealthMu.RUnlock()
	if torAddress == "" {
		return false
	}
	host := strings.ToLower(strings.TrimSpace(r.Host))
	if parsed, _, err := net.SplitHostPort(host); err == nil {
		host = parsed
	}
	return strings.TrimSuffix(host, ".") == strings.TrimSuffix(torAddress, ".")
}

func (s *Server) rejectGeoIPRequest(w http.ResponseWriter, r *http.Request, sourceIP, selector string) {
	s.appendSecurityEvent(auditlog.Event{
		Name: "security.geoip_blocked", Category: "security", Severity: "warn", Result: "failure",
		Actor: auditlog.Actor{Type: "anonymous"}, Target: map[string]any{"type": "ip", "id": sourceIP},
		Details: map[string]any{"selector": selector},
	})
	if isAPIPath(r.URL.Path) || apiResponseFormat(r) == "text" {
		apiError(w, r, http.StatusForbidden, "error.forbidden")
		return
	}
	s.renderFrontendError(w, r, "error.forbidden", http.StatusForbidden)
}

func geoIPHealthChecks(manager *geoip.Manager) map[string]string {
	checks := make(map[string]string, 4)
	if manager == nil {
		for _, source := range geoip.Sources() {
			checks[source.HealthKey] = "degraded"
		}
		return checks
	}
	for key, status := range manager.Checks() {
		checks[key] = status
	}
	return checks
}
