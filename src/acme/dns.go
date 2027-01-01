package acme

import (
	"errors"
	"os"
	"strings"
	"sync"

	"github.com/go-acme/lego/v5/challenge"
	dnsproviders "github.com/go-acme/lego/v5/providers/dns"
)

var dnsProviderEnvironmentMu sync.Mutex

// NewDNSProvider constructs a lego DNS provider without retaining credentials in the process environment.
func NewDNSProvider(name string, credentials map[string]string) (challenge.Provider, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, errors.New("DNS provider name is empty")
	}
	normalized := make(map[string]string, len(credentials))
	for key, value := range credentials {
		key = strings.TrimSpace(key)
		if key == "" || strings.ContainsAny(key, "=\x00") || key == "DNSUPDATE_TSIG_FILE" {
			return nil, errors.New("DNS provider credentials contain an invalid environment variable name")
		}
		if strings.ContainsRune(value, '\x00') {
			return nil, errors.New("DNS provider credential contains an invalid value")
		}
		if _, exists := normalized[key]; exists {
			return nil, errors.New("DNS provider credentials contain a duplicate environment variable")
		}
		normalized[key] = value
	}

	dnsProviderEnvironmentMu.Lock()
	defer dnsProviderEnvironmentMu.Unlock()

	previous := make(map[string]environmentValue, len(normalized))
	for key := range normalized {
		original, set := os.LookupEnv(key)
		previous[key] = environmentValue{value: original, set: set}
	}
	for key, value := range normalized {
		if err := os.Setenv(key, value); err != nil {
			restoreEnvironment(previous)
			return nil, errors.New("DNS provider credentials could not be applied")
		}
	}
	defer restoreEnvironment(previous)

	provider, err := dnsproviders.NewDNSChallengeProviderByName(name)
	if err != nil {
		return nil, errors.New("DNS provider could not be initialized")
	}
	return provider, nil
}

type environmentValue struct {
	value string
	set   bool
}

func restoreEnvironment(previous map[string]environmentValue) {
	for key, value := range previous {
		if value.set {
			_ = os.Setenv(key, value.value)
			continue
		}
		_ = os.Unsetenv(key)
	}
}
