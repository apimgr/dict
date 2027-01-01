package server

import (
	"crypto/sha256"
	"encoding/hex"
	"log"
	"net/http"
	"strings"
	"time"
	"unicode"
)

const (
	contactSpamWindow        = time.Hour
	contactIPLimit           = 5
	contactEmailLimit        = 3
	contactGlobalLimit       = 60
	contactStrikeLimit       = 3
	contactBanDuration       = 24 * time.Hour
	contactDuplicateWindow   = 24 * time.Hour
	contactDuplicateMaxSize  = 10000
	contactSpamCleanupEvery  = time.Minute
	contactSpamIdentityLimit = 50000
)

type contactSpamState struct {
	ipAttempts    map[string][]time.Time
	emailAttempts map[string][]time.Time
	global        []time.Time
	strikes       map[string][]time.Time
	bans          map[string]time.Time
	duplicates    map[string]time.Time
	lastPruned    time.Time
}

func (s *Server) contactRateLimit(r *http.Request, email string, count bool, now time.Time) (string, time.Duration) {
	overlay := isTorBackendRequest(r)
	ip := ""
	if !overlay {
		ip = requestClientIP(r, s.currentCORSSettings())
		if ip == "" {
			ip = "unknown"
		}
	}
	email = strings.ToLower(strings.TrimSpace(email))
	s.contactSpamMu.Lock()
	defer s.contactSpamMu.Unlock()
	state := s.contactSpamStateLocked()
	s.contactPruneSpamStateLocked(state, now)
	if !overlay {
		if until := state.bans[ip]; until.After(now) {
			return "banned", until.Sub(now)
		}
		state.ipAttempts[ip] = contactPruneAttempts(state.ipAttempts[ip], now.Add(-contactSpamWindow))
		if len(state.ipAttempts[ip]) >= contactIPLimit {
			return "rate_ip", state.ipAttempts[ip][0].Add(contactSpamWindow).Sub(now)
		}
	}
	state.emailAttempts[email] = contactPruneAttempts(state.emailAttempts[email], now.Add(-contactSpamWindow))
	if len(state.emailAttempts[email]) >= contactEmailLimit {
		return "rate_email", state.emailAttempts[email][0].Add(contactSpamWindow).Sub(now)
	}
	state.global = contactPruneAttempts(state.global, now.Add(-contactSpamWindow))
	if len(state.global) >= contactGlobalLimit {
		return "rate_global", state.global[0].Add(contactSpamWindow).Sub(now)
	}
	if count {
		if !overlay {
			state.ipAttempts = contactSetBoundedAttempts(state.ipAttempts, ip, append(state.ipAttempts[ip], now))
		}
		state.emailAttempts = contactSetBoundedAttempts(state.emailAttempts, email, append(state.emailAttempts[email], now))
		state.global = append(state.global, now)
	}
	return "", 0
}

func (s *Server) contactRecordStrike(r *http.Request, reason string, now time.Time) {
	if isTorBackendRequest(r) {
		s.contactLogBlocked(r, reason, auditClientIdentity(r, s.currentCORSSettings()))
		return
	}
	ip := requestClientIP(r, s.currentCORSSettings())
	if ip == "" {
		ip = "unknown"
	}
	s.contactSpamMu.Lock()
	state := s.contactSpamStateLocked()
	s.contactPruneSpamStateLocked(state, now)
	state.strikes[ip] = contactPruneAttempts(state.strikes[ip], now.Add(-contactSpamWindow))
	state.strikes = contactSetBoundedAttempts(state.strikes, ip, append(state.strikes[ip], now))
	if len(state.strikes[ip]) >= contactStrikeLimit {
		state.bans = contactSetBoundedBan(state.bans, ip, now.Add(contactBanDuration))
	}
	s.contactSpamMu.Unlock()
	s.contactLogBlocked(r, reason, ip)
}

func contactSetBoundedAttempts(entries map[string][]time.Time, key string, attempts []time.Time) map[string][]time.Time {
	if _, exists := entries[key]; !exists && len(entries) >= contactSpamIdentityLimit {
		for oldest := range entries {
			delete(entries, oldest)
			break
		}
	}
	entries[key] = attempts
	return entries
}

func contactSetBoundedBan(entries map[string]time.Time, key string, until time.Time) map[string]time.Time {
	if _, exists := entries[key]; !exists && len(entries) >= contactSpamIdentityLimit {
		for oldest := range entries {
			delete(entries, oldest)
			break
		}
	}
	entries[key] = until
	return entries
}

func (s *Server) contactPruneSpamStateLocked(state *contactSpamState, now time.Time) {
	if !state.lastPruned.IsZero() && now.Sub(state.lastPruned) < contactSpamCleanupEvery {
		return
	}
	cutoff := now.Add(-contactSpamWindow)
	for key, attempts := range state.ipAttempts {
		if kept := contactPruneAttempts(attempts, cutoff); len(kept) == 0 {
			delete(state.ipAttempts, key)
		} else {
			state.ipAttempts[key] = kept
		}
	}
	for key, attempts := range state.emailAttempts {
		if kept := contactPruneAttempts(attempts, cutoff); len(kept) == 0 {
			delete(state.emailAttempts, key)
		} else {
			state.emailAttempts[key] = kept
		}
	}
	for key, attempts := range state.strikes {
		if kept := contactPruneAttempts(attempts, cutoff); len(kept) == 0 {
			delete(state.strikes, key)
		} else {
			state.strikes[key] = kept
		}
	}
	for key, until := range state.bans {
		if !until.After(now) {
			delete(state.bans, key)
		}
	}
	state.lastPruned = now
}

func (s *Server) contactLogBlocked(r *http.Request, reason string, ip string) {
	_, metricsService := s.metricsSnapshot()
	if metricsService != nil {
		metricsService.ContactBlocked(reason)
	}
	if ip == "" {
		ip = auditClientIdentity(r, s.currentCORSSettings())
	}
	log.Printf("contact.spam_blocked reason=%q client_ip=%q", reason, ip)
}

func (s *Server) contactIsDuplicate(values map[string]string, now time.Time) bool {
	key := contactDuplicateKey(values)
	s.contactSpamMu.Lock()
	defer s.contactSpamMu.Unlock()
	state := s.contactSpamStateLocked()
	for current, seen := range state.duplicates {
		if !seen.After(now.Add(-contactDuplicateWindow)) {
			delete(state.duplicates, current)
		}
	}
	if _, exists := state.duplicates[key]; exists {
		state.duplicates[key] = now
		return true
	}
	if len(state.duplicates) >= contactDuplicateMaxSize {
		var oldestKey string
		var oldest time.Time
		for current, seen := range state.duplicates {
			if oldestKey == "" || seen.Before(oldest) {
				oldestKey, oldest = current, seen
			}
		}
		delete(state.duplicates, oldestKey)
	}
	state.duplicates[key] = now
	return false
}

func (s *Server) contactForgetDuplicate(values map[string]string) {
	s.contactSpamMu.Lock()
	delete(s.contactSpam.duplicates, contactDuplicateKey(values))
	s.contactSpamMu.Unlock()
}

func contactDuplicateKey(values map[string]string) string {
	normalized := strings.Join([]string{
		contactNormalizeDuplicate(values["email"]),
		contactNormalizeDuplicate(values["subject"]),
		contactNormalizeDuplicate(values["message"]),
	}, string(rune(0)))
	hash := sha256.Sum256([]byte(normalized))
	return hex.EncodeToString(hash[:])
}

func (s *Server) contactSpamStateLocked() *contactSpamState {
	if s.contactSpam.ipAttempts == nil {
		s.contactSpam.ipAttempts = make(map[string][]time.Time)
	}
	if s.contactSpam.emailAttempts == nil {
		s.contactSpam.emailAttempts = make(map[string][]time.Time)
	}
	if s.contactSpam.strikes == nil {
		s.contactSpam.strikes = make(map[string][]time.Time)
	}
	if s.contactSpam.bans == nil {
		s.contactSpam.bans = make(map[string]time.Time)
	}
	if s.contactSpam.duplicates == nil {
		s.contactSpam.duplicates = make(map[string]time.Time)
	}
	return &s.contactSpam
}

func contactPruneAttempts(attempts []time.Time, cutoff time.Time) []time.Time {
	kept := attempts[:0]
	for _, attempt := range attempts {
		if attempt.After(cutoff) {
			kept = append(kept, attempt)
		}
	}
	return kept
}

func contactNormalizeDuplicate(value string) string {
	return strings.ToLower(strings.Join(strings.FieldsFunc(strings.TrimSpace(value), unicode.IsSpace), " "))
}
