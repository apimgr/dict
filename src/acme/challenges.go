package acme

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync"

	"github.com/go-acme/lego/v5/challenge/tlsalpn01"
)

const httpChallengePrefix = "/.well-known/acme-challenge/"

// Challenges stores active ACME responses for the server's existing listeners.
type Challenges struct {
	mu      sync.RWMutex
	http    map[string]challengeResponse
	tlsALPN map[string]map[string]*tls.Certificate
}

type challengeResponse struct {
	domain string
	answer string
}

// NewChallenges creates an empty in-memory challenge store.
func NewChallenges() *Challenges {
	return &Challenges{
		http:    make(map[string]challengeResponse),
		tlsALPN: make(map[string]map[string]*tls.Certificate),
	}
}

// HTTP01Provider presents HTTP-01 responses through the server's HTTP handler.
type HTTP01Provider struct{ challenges *Challenges }

// TLSALPN01Provider presents TLS-ALPN-01 certificates through the server's TLS configuration.
type TLSALPN01Provider struct{ challenges *Challenges }

// HTTP01 returns a provider backed by the shared challenge store.
func (c *Challenges) HTTP01() *HTTP01Provider { return &HTTP01Provider{challenges: c} }

// TLSALPN01 returns a provider backed by the shared challenge store.
func (c *Challenges) TLSALPN01() *TLSALPN01Provider {
	return &TLSALPN01Provider{challenges: c}
}

func (p *HTTP01Provider) Present(_ context.Context, domain, token, keyAuth string) error {
	if p == nil || p.challenges == nil || !validChallenge(domain, token, keyAuth) {
		return errors.New("invalid HTTP-01 challenge")
	}
	p.challenges.mu.Lock()
	p.challenges.http[token] = challengeResponse{domain: strings.TrimSuffix(strings.ToLower(domain), "."), answer: keyAuth}
	p.challenges.mu.Unlock()
	return nil
}

func (p *HTTP01Provider) CleanUp(_ context.Context, domain, token, keyAuth string) error {
	if p == nil || p.challenges == nil {
		return nil
	}
	p.challenges.mu.Lock()
	if response, exists := p.challenges.http[token]; exists && response.domain == strings.TrimSuffix(strings.ToLower(domain), ".") && response.answer == keyAuth {
		delete(p.challenges.http, token)
	}
	p.challenges.mu.Unlock()
	return nil
}

func (p *TLSALPN01Provider) Present(_ context.Context, domain, token, keyAuth string) error {
	if p == nil || p.challenges == nil || !validChallenge(domain, token, keyAuth) {
		return errors.New("invalid TLS-ALPN-01 challenge")
	}
	certificate, err := tlsalpn01.ChallengeCert(domain, keyAuth)
	if err != nil {
		return errors.New("cannot create TLS-ALPN-01 challenge certificate")
	}
	name := strings.TrimSuffix(strings.ToLower(domain), ".")
	p.challenges.mu.Lock()
	if p.challenges.tlsALPN[name] == nil {
		p.challenges.tlsALPN[name] = make(map[string]*tls.Certificate)
	}
	p.challenges.tlsALPN[name][token] = certificate
	p.challenges.mu.Unlock()
	return nil
}

func (p *TLSALPN01Provider) CleanUp(_ context.Context, domain, token, _ string) error {
	if p == nil || p.challenges == nil {
		return nil
	}
	name := strings.TrimSuffix(strings.ToLower(domain), ".")
	p.challenges.mu.Lock()
	delete(p.challenges.tlsALPN[name], token)
	if len(p.challenges.tlsALPN[name]) == 0 {
		delete(p.challenges.tlsALPN, name)
	}
	p.challenges.mu.Unlock()
	return nil
}

// HTTPHandler serves active HTTP-01 responses and delegates all other requests.
func (c *Challenges) HTTPHandler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, httpChallengePrefix) {
			token := strings.TrimPrefix(r.URL.Path, httpChallengePrefix)
			if token != "" && !strings.Contains(token, "/") {
				c.mu.RLock()
				response, exists := c.http[token]
				c.mu.RUnlock()
				if exists && requestHost(r.Host) == response.domain {
					w.Header().Set("Content-Type", "text/plain; charset=utf-8")
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte(response.answer))
					return
				}
			}
		}
		if next != nil {
			next.ServeHTTP(w, r)
			return
		}
		http.NotFound(w, r)
	})
}

// TLSCertificate returns an active ACME challenge certificate or delegates to fallback.
func (c *Challenges) TLSCertificate(hello *tls.ClientHelloInfo, fallback func(*tls.ClientHelloInfo) (*tls.Certificate, error)) (*tls.Certificate, error) {
	if hello != nil && supportsTLSALPN01(hello.SupportedProtos) {
		name := strings.TrimSuffix(strings.ToLower(hello.ServerName), ".")
		c.mu.RLock()
		for _, certificate := range c.tlsALPN[name] {
			c.mu.RUnlock()
			return certificate, nil
		}
		c.mu.RUnlock()
	}
	if fallback != nil {
		return fallback(hello)
	}
	return nil, nil
}

func supportsTLSALPN01(protocols []string) bool {
	for _, protocol := range protocols {
		if protocol == "acme-tls/1" {
			return true
		}
	}
	return false
}

func requestHost(hostport string) string {
	host, _, err := net.SplitHostPort(hostport)
	if err == nil {
		hostport = host
	}
	return strings.TrimSuffix(strings.ToLower(strings.Trim(hostport, "[]")), ".")
}

func validChallenge(domain, token, keyAuth string) bool {
	return strings.TrimSpace(domain) != "" && token != "" && keyAuth != "" && !strings.ContainsAny(token, "/\\\x00")
}
