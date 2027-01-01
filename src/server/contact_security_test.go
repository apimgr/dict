package server

import (
	"strings"
	"testing"
	"time"
)

func TestContactFormTokenEnforcesSignatureAgeAndSingleUse(t *testing.T) {
	instance := &Server{}
	instance.SetRateLimitSettings(RateLimitSettings{}, "installation-secret")
	issuedAt := time.Unix(1800000000, 0)
	token, ok := instance.issueContactFormToken(issuedAt)
	if !ok {
		t.Fatal("could not issue a contact form token")
	}
	if instance.consumeContactFormToken(token, issuedAt.Add(2*time.Second)) {
		t.Fatal("contact form token was accepted before the minimum fill time")
	}
	if !instance.consumeContactFormToken(token, issuedAt.Add(contactFormMinimumFillTime)) {
		t.Fatal("valid contact form token was rejected")
	}
	if instance.consumeContactFormToken(token, issuedAt.Add(4*time.Second)) {
		t.Fatal("contact form token was accepted more than once")
	}
	parts := strings.Split(token, ".")
	parts[2] = strings.Repeat("0", len(parts[2]))
	if instance.consumeContactFormToken(strings.Join(parts, "."), issuedAt.Add(4*time.Second)) {
		t.Fatal("forged contact form token was accepted")
	}
	expiredToken, ok := instance.issueContactFormToken(issuedAt)
	if !ok {
		t.Fatal("could not issue a second contact form token")
	}
	if instance.consumeContactFormToken(expiredToken, issuedAt.Add(contactFormTokenLifetime+time.Second)) {
		t.Fatal("expired contact form token was accepted")
	}
}

func TestContactFormTokenNonceStateIsBounded(t *testing.T) {
	instance := &Server{}
	instance.SetRateLimitSettings(RateLimitSettings{}, "installation-secret")
	instance.rateLimiter.mu.Lock()
	for index := 0; index < contactFormNonceLimit; index++ {
		instance.rateLimiter.contactNonces[string(rune(index+1))] = 1900000000
	}
	instance.rateLimiter.mu.Unlock()
	issuedAt := time.Unix(1800000000, 0)
	token, ok := instance.issueContactFormToken(issuedAt)
	if !ok {
		t.Fatal("could not issue a contact form token")
	}
	if instance.consumeContactFormToken(token, issuedAt.Add(contactFormMinimumFillTime)) {
		t.Fatal("contact nonce state exceeded its configured bound")
	}
	if len(instance.rateLimiter.contactNonces) != contactFormNonceLimit {
		t.Fatalf("nonce state size = %d, want %d", len(instance.rateLimiter.contactNonces), contactFormNonceLimit)
	}
}
