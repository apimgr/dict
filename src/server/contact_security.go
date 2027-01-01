package server

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"strconv"
	"strings"
	"time"
)

const contactFormTokenLifetime = 12 * time.Hour
const contactFormMinimumFillTime = 3 * time.Second
const contactFormNonceLimit = 50000

func (s *Server) issueContactFormToken(now time.Time) (string, bool) {
	var nonceBytes [16]byte
	if _, err := rand.Read(nonceBytes[:]); err != nil {
		return "", false
	}
	nonce := hex.EncodeToString(nonceBytes[:])
	issuedAt := strconv.FormatInt(now.Unix(), 10)
	s.rateLimiter.mu.Lock()
	key := append([]byte(nil), s.rateLimiter.contactKey...)
	s.rateLimiter.mu.Unlock()
	if len(key) == 0 {
		return "", false
	}
	message := "contact-form|" + issuedAt + "|" + nonce
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(message))
	return issuedAt + "." + nonce + "." + hex.EncodeToString(mac.Sum(nil)), true
}

func (s *Server) consumeContactFormToken(token string, now time.Time) bool {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || len(parts[1]) != 32 || len(parts[2]) != sha256.Size*2 {
		return false
	}
	issuedAt, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil {
		return false
	}
	age := now.Unix() - issuedAt
	if age < int64(contactFormMinimumFillTime/time.Second) || age > int64(contactFormTokenLifetime/time.Second) {
		return false
	}
	nonceBytes, err := hex.DecodeString(parts[1])
	if err != nil || len(nonceBytes) != 16 {
		return false
	}
	signature, err := hex.DecodeString(parts[2])
	if err != nil || len(signature) != sha256.Size {
		return false
	}
	s.rateLimiter.mu.Lock()
	defer s.rateLimiter.mu.Unlock()
	if len(s.rateLimiter.contactKey) == 0 {
		return false
	}
	message := "contact-form|" + parts[0] + "|" + parts[1]
	mac := hmac.New(sha256.New, s.rateLimiter.contactKey)
	_, _ = mac.Write([]byte(message))
	if subtle.ConstantTimeCompare(signature, mac.Sum(nil)) != 1 {
		return false
	}
	for savedNonce, expiresAt := range s.rateLimiter.contactNonces {
		if expiresAt <= now.Unix() {
			delete(s.rateLimiter.contactNonces, savedNonce)
		}
	}
	if _, exists := s.rateLimiter.contactNonces[parts[1]]; exists || len(s.rateLimiter.contactNonces) >= contactFormNonceLimit {
		return false
	}
	s.rateLimiter.contactNonces[parts[1]] = issuedAt + int64(contactFormTokenLifetime/time.Second)
	return true
}

func (s *Server) contactFormTokenReplay(token string, now time.Time) bool {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || len(parts[1]) != 32 || len(parts[2]) != sha256.Size*2 {
		return false
	}
	issuedAt, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil {
		return false
	}
	age := now.Unix() - issuedAt
	if age < int64(contactFormMinimumFillTime/time.Second) || age > int64(contactFormTokenLifetime/time.Second) {
		return false
	}
	nonce, err := hex.DecodeString(parts[1])
	if err != nil || len(nonce) != 16 {
		return false
	}
	signature, err := hex.DecodeString(parts[2])
	if err != nil || len(signature) != sha256.Size {
		return false
	}
	s.rateLimiter.mu.Lock()
	defer s.rateLimiter.mu.Unlock()
	if len(s.rateLimiter.contactKey) == 0 {
		return false
	}
	mac := hmac.New(sha256.New, s.rateLimiter.contactKey)
	_, _ = mac.Write([]byte("contact-form|" + parts[0] + "|" + parts[1]))
	if subtle.ConstantTimeCompare(signature, mac.Sum(nil)) != 1 {
		return false
	}
	expiry, exists := s.rateLimiter.contactNonces[parts[1]]
	return exists && expiry > now.Unix()
}
