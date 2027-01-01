package cache

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

func TestMemoryCacheRoundTripExpiryAndProbeCleanup(t *testing.T) {
	backend, err := New(Settings{Type: "memory"})
	if err != nil {
		t.Fatal(err)
	}
	if err := backend.Set(context.Background(), "key", "value", time.Second); err != nil {
		t.Fatal(err)
	}
	if got, err := backend.Get(context.Background(), "key"); err != nil || got != "value" {
		t.Fatalf("cache GET = %q, %v", got, err)
	}
	if err := Probe(context.Background(), backend, "dict:"); err != nil {
		t.Fatalf("cache probe failed: %v", err)
	}
	if _, err := backend.Get(context.Background(), "dict:healthz:probe"); !errors.Is(err, ErrMiss) {
		t.Fatal("cache probe key was not deleted")
	}
	if err := backend.Set(context.Background(), "expired", "value", time.Millisecond); err != nil {
		t.Fatal(err)
	}
	time.Sleep(2 * time.Millisecond)
	if _, err := backend.Get(context.Background(), "expired"); !errors.Is(err, ErrMiss) {
		t.Fatal("expired cache value was returned")
	}
}

func TestMemoryCacheUsesConfiguredTTLWhenEntryTTLIsOmitted(t *testing.T) {
	backend, err := New(Settings{Type: "memory", TTL: 15 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	if err := backend.Set(context.Background(), "default-ttl", "value", 0); err != nil {
		t.Fatal(err)
	}
	if got, err := backend.Get(context.Background(), "default-ttl"); err != nil || got != "value" {
		t.Fatalf("cache GET before default expiry = %q, %v", got, err)
	}
	time.Sleep(20 * time.Millisecond)
	if _, err := backend.Get(context.Background(), "default-ttl"); !errors.Is(err, ErrMiss) {
		t.Fatalf("cache entry without a TTL did not expire: %v", err)
	}
}

func TestMemoryCacheDefaultsOmittedTTLToOneHour(t *testing.T) {
	backend, err := New(Settings{Type: "memory"})
	if err != nil {
		t.Fatal(err)
	}
	if got := backend.(*memoryBackend).ttl; got != time.Hour {
		t.Fatalf("default cache TTL = %s, want %s", got, time.Hour)
	}
}

func TestCacheTLSSettingsRequireClientPairAndRejectDisabledFiles(t *testing.T) {
	for _, test := range []struct {
		name     string
		settings Settings
	}{
		{name: "certificate without key", settings: Settings{TLSCert: "/client.pem"}},
		{name: "key without certificate", settings: Settings{TLSKey: "/client.key"}},
		{name: "off with CA", settings: Settings{TLSMode: "off", TLSCA: "/ca.pem"}},
		{name: "off with client pair", settings: Settings{TLSMode: "off", TLSCert: "/client.pem", TLSKey: "/client.key"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := validateCacheTLSSettings(test.settings); err == nil {
				t.Fatal("invalid cache TLS settings were accepted")
			}
		})
	}
	if err := validateCacheTLSSettings(Settings{TLSCert: "/client.pem", TLSKey: "/client.key"}); err != nil {
		t.Fatalf("client pair with unset TLS mode was rejected: %v", err)
	}
}

func TestMemoryCacheStatisticsArePrefixScoped(t *testing.T) {
	backend, err := New(Settings{Type: "memory", TTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = backend.Close() }()
	ctx := context.Background()
	if err := backend.Set(ctx, "dict:response:v1:first", "payload", time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := backend.Set(ctx, "dict:rate:second", "ignored", time.Hour); err != nil {
		t.Fatal(err)
	}
	provider, ok := backend.(StatisticsProvider)
	if !ok {
		t.Fatal("memory backend does not provide statistics")
	}
	stats, err := provider.Statistics(ctx, "dict:response:v1:")
	if err != nil {
		t.Fatal(err)
	}
	if stats.Items != 1 || stats.Bytes != int64(len("dict:response:v1:firstpayload")) {
		t.Fatalf("response cache statistics = %+v", stats)
	}
}

func TestRedisScanPatternEscapesConfiguredPrefix(t *testing.T) {
	if got, want := redisScanPattern(`dict:literal[*]?\key:`), `dict:literal\[\*\]\?\\key:*`; got != want {
		t.Fatalf("Redis statistics pattern = %q, want %q", got, want)
	}
}

func TestRedisEvictedKeysParsing(t *testing.T) {
	for _, test := range []struct {
		name string
		info string
		want int64
		ok   bool
	}{
		{name: "valid", info: "# Stats\nevicted_keys:17\nkeyspace_hits:2\n", want: 17, ok: true},
		{name: "zero", info: "evicted_keys:0\n", want: 0, ok: true},
		{name: "missing", info: "keyspace_hits:2\n", want: 0, ok: false},
		{name: "invalid", info: "evicted_keys:-1\n", want: 0, ok: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, ok := redisEvictedKeys(test.info)
			if got != test.want || ok != test.ok {
				t.Fatalf("redisEvictedKeys() = (%d, %t), want (%d, %t)", got, ok, test.want, test.ok)
			}
		})
	}
}

func TestRedisRateLimitIntegration(t *testing.T) {
	connection := strings.TrimSpace(os.Getenv("DICT_TEST_REDIS_URL"))
	if connection == "" {
		t.Skip("DICT_TEST_REDIS_URL is not configured")
	}
	backend, err := New(Settings{Type: "redis", URL: connection})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := backend.Close(); err != nil {
			t.Errorf("close cache backend: %v", err)
		}
	}()
	limiter, ok := backend.(RateLimiter)
	if !ok {
		t.Fatal("Redis backend does not implement rate limiting")
	}
	base := fmt.Sprintf("dict:test:rate:%d", time.Now().UnixNano())
	classKey, globalKey, authKey := base+":read", base+":global", base+":auth"
	defer func() {
		_ = backend.Delete(context.Background(), classKey)
		_ = backend.Delete(context.Background(), globalKey)
		_ = backend.Delete(context.Background(), authKey)
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	now := time.Unix(600, 0)
	if allowed, _, err := limiter.AllowRateLimit(ctx, classKey, globalKey, time.Minute, 1, 10, now); err != nil || !allowed {
		t.Fatalf("first shared request = %t, %v", allowed, err)
	}
	if allowed, _, err := limiter.AllowRateLimit(ctx, classKey, globalKey, time.Minute, 1, 10, now); err != nil || allowed {
		t.Fatalf("limited shared request = %t, %v", allowed, err)
	}
	if limited, err := limiter.RateLimitAtLimit(ctx, authKey, time.Minute, 1, now); err != nil || limited {
		t.Fatalf("fresh auth counter = %t, %v", limited, err)
	}
	if allowed, err := limiter.RecordRateLimit(ctx, authKey, time.Minute, 1, now); err != nil || !allowed {
		t.Fatalf("record auth failure = %t, %v", allowed, err)
	}
	if limited, err := limiter.RateLimitAtLimit(ctx, authKey, time.Minute, 1, now); err != nil || !limited {
		t.Fatalf("shared auth counter = %t, %v", limited, err)
	}
	if allowed, err := limiter.RecordRateLimit(ctx, authKey, time.Minute, 1, now); err != nil || allowed {
		t.Fatalf("auth limit enforcement = %t, %v", allowed, err)
	}
	statistics, ok := backend.(StatisticsProvider)
	if !ok {
		t.Fatal("Redis backend does not provide statistics")
	}
	statsPrefix := base + ":stats:"
	if err := backend.Set(ctx, statsPrefix+"entry", "payload", time.Minute); err != nil {
		t.Fatal(err)
	}
	stats, err := statistics.Statistics(ctx, statsPrefix)
	if err != nil || stats.Items != 1 || stats.Bytes <= 0 {
		t.Fatalf("Redis response cache statistics = %+v, %v", stats, err)
	}
}

func TestCacheTypesAndURLSchemes(t *testing.T) {
	if backend, err := New(Settings{Type: "none"}); err != nil || backend != nil {
		t.Fatalf("disabled cache = %#v, %v", backend, err)
	}
	for input, want := range map[string]string{
		"valkey://cache.example:6379/2":  "redis://cache.example:6379/2",
		"valkeys://cache.example:6379/2": "rediss://cache.example:6379/2",
		"redis://cache.example:6379/2":   "redis://cache.example:6379/2",
		"unix:///run/valkey.sock?db=2":   "unix:///run/valkey.sock?db=2",
	} {
		got, err := normalizeURLScheme(input)
		if err != nil || got != want {
			t.Errorf("normalizeURLScheme(%q) = %q, %v; want %q", input, got, err, want)
		}
	}
	if _, err := normalizeURLScheme("http://cache.example"); err == nil || strings.Contains(err.Error(), "cache.example") {
		t.Fatal("unsupported cache URL was accepted or included endpoint details in its error")
	}
}
