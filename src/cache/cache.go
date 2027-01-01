package cache

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	redis "github.com/redis/go-redis/v9"
)

// ErrMiss indicates that a cache key is absent or expired.
var ErrMiss = errors.New("cache key not found")

type Settings struct {
	Type          string
	URL           string
	Host          string
	Port          int
	Username      string
	Password      string
	DB            int
	TLS           bool
	TLSMode       string
	TLSSkipVerify bool
	TLSCA         string
	TLSCert       string
	TLSKey        string
	PoolSize      int
	MinIdle       int
	Timeout       time.Duration
	Prefix        string
	TTL           time.Duration
}

type Backend interface {
	Set(context.Context, string, string, time.Duration) error
	Get(context.Context, string) (string, error)
	Delete(context.Context, string) error
	Close() error
}

type RateLimiter interface {
	AllowRateLimit(context.Context, string, string, time.Duration, int, int, time.Time) (bool, int, error)
	RateLimitAtLimit(context.Context, string, time.Duration, int, time.Time) (bool, error)
	RecordRateLimit(context.Context, string, time.Duration, int, time.Time) (bool, error)
}

type Statistics struct {
	Items          int64
	Bytes          int64
	Evictions      int64
	EvictionsKnown bool
}

type StatisticsProvider interface {
	Statistics(context.Context, string) (Statistics, error)
}

type StatisticsRefreshLimiter interface {
	StatisticsRefreshInterval() time.Duration
}

type memoryEntry struct {
	value     string
	expiresAt time.Time
}

type memoryBackend struct {
	mu      sync.Mutex
	entries map[string]memoryEntry
	ttl     time.Duration
}

type redisBackend struct {
	client *redis.Client
	ttl    time.Duration
}

var rateLimitScript = redis.NewScript(`
local function read_window(key, seconds, now)
  local start = math.floor(now / seconds) * seconds
  local saved_start = tonumber(redis.call('HGET', key, 'start') or '0')
  local current = tonumber(redis.call('HGET', key, 'current') or '0')
  local previous = tonumber(redis.call('HGET', key, 'previous') or '0')
  if saved_start ~= start then
    if saved_start == start - seconds then previous = current else previous = 0 end
    current = 0
    saved_start = start
  end
  local progress = (now - start) / seconds
  return start, current, previous, current + previous * (1 - progress), seconds * (1 - progress)
end
local now = tonumber(ARGV[1])
local class_seconds = tonumber(ARGV[2])
local class_limit = tonumber(ARGV[3])
local global_limit = tonumber(ARGV[4])
local class_start, class_current, class_previous, class_count, class_wait = read_window(KEYS[1], class_seconds, now)
local global_start, global_current, global_previous, global_count, global_wait = read_window(KEYS[2], 60, now)
if class_count + 1 > class_limit or global_count + 1 > global_limit then
  return {0, math.max(1, math.ceil(math.max(class_wait, global_wait)))}
end
class_current = class_current + 1
global_current = global_current + 1
redis.call('HSET', KEYS[1], 'start', class_start, 'current', class_current, 'previous', class_previous)
redis.call('EXPIRE', KEYS[1], 172800)
redis.call('HSET', KEYS[2], 'start', global_start, 'current', global_current, 'previous', global_previous)
redis.call('EXPIRE', KEYS[2], 172800)
return {1, 0}
`)

var rateLimitCounterScript = redis.NewScript(`
local window = tonumber(ARGV[1])
local limit = tonumber(ARGV[2])
local now = tonumber(ARGV[3])
local start = math.floor(now / window) * window
local saved_start = tonumber(redis.call('HGET', KEYS[1], 'start') or '0')
local current = tonumber(redis.call('HGET', KEYS[1], 'current') or '0')
local previous = tonumber(redis.call('HGET', KEYS[1], 'previous') or '0')
if saved_start ~= start then
  if saved_start == start - window then previous = current else previous = 0 end
  current = 0
  saved_start = start
end
local progress = (now - start) / window
local count = current + previous * (1 - progress)
if ARGV[4] == 'check' then return count >= limit and 1 or 0 end
if count + 1 > limit then return 0 end
redis.call('HSET', KEYS[1], 'start', start, 'current', current + 1, 'previous', previous)
redis.call('EXPIRE', KEYS[1], 172800)
return 1
`)

func (backend *redisBackend) RateLimitAtLimit(ctx context.Context, key string, window time.Duration, limit int, now time.Time) (bool, error) {
	allowed, err := rateLimitCounterScript.Run(ctx, backend.client, []string{key}, int64(max(time.Second, window)/time.Second), limit, now.Unix(), "check").Int()
	return allowed == 1, err
}

func (backend *redisBackend) RecordRateLimit(ctx context.Context, key string, window time.Duration, limit int, now time.Time) (bool, error) {
	allowed, err := rateLimitCounterScript.Run(ctx, backend.client, []string{key}, int64(max(time.Second, window)/time.Second), limit, now.Unix(), "record").Int()
	return allowed == 1, err
}

func (backend *redisBackend) AllowRateLimit(ctx context.Context, classKey, globalKey string, window time.Duration, limit, globalLimit int, now time.Time) (bool, int, error) {
	seconds := int64(window / time.Second)
	if seconds < 1 {
		seconds = 1
	}
	result, err := rateLimitScript.Run(ctx, backend.client, []string{classKey, globalKey}, now.Unix(), seconds, limit, globalLimit).Slice()
	if err != nil {
		return false, 0, err
	}
	if len(result) != 2 {
		return false, 0, errors.New("cache rate-limit script returned an invalid result")
	}
	allowed, allowedOK := result[0].(int64)
	retry, retryOK := result[1].(int64)
	if !allowedOK || !retryOK {
		return false, 0, errors.New("cache rate-limit script returned invalid values")
	}
	return allowed == 1, int(retry), nil
}

func New(settings Settings) (Backend, error) {
	if err := validateCacheTLSSettings(settings); err != nil {
		return nil, err
	}
	if settings.TTL <= 0 {
		settings.TTL = time.Hour
	}
	typ := strings.ToLower(strings.TrimSpace(settings.Type))
	if typ == "" {
		typ = "memory"
	}
	switch typ {
	case "none":
		return nil, nil
	case "memory":
		return &memoryBackend{entries: make(map[string]memoryEntry), ttl: settings.TTL}, nil
	case "redis", "valkey":
		return newRedis(settings)
	default:
		return nil, errors.New("unsupported cache type")
	}
}

// ClearPrefix removes the application's keys from the configured cache backend.
func ClearPrefix(ctx context.Context, settings Settings) error {
	backend, err := New(settings)
	if err != nil {
		return err
	}
	if backend == nil {
		return nil
	}
	defer func() { _ = backend.Close() }()
	prefix := settings.Prefix
	if prefix == "" {
		prefix = "dict:"
	}
	switch value := backend.(type) {
	case *memoryBackend:
		value.mu.Lock()
		for key := range value.entries {
			if strings.HasPrefix(key, prefix) {
				delete(value.entries, key)
			}
		}
		value.mu.Unlock()
		return nil
	case *redisBackend:
		var cursor uint64
		for {
			keys, next, err := value.client.Scan(ctx, cursor, redisScanPattern(prefix), 500).Result()
			if err != nil {
				return err
			}
			if len(keys) > 0 {
				if err := value.client.Del(ctx, keys...).Err(); err != nil {
					return err
				}
			}
			cursor = next
			if cursor == 0 {
				return nil
			}
		}
	default:
		return errors.New("configured cache backend cannot clear application keys")
	}
}

func newRedis(settings Settings) (Backend, error) {
	var options *redis.Options
	if strings.TrimSpace(settings.URL) != "" {
		address, err := normalizeURLScheme(settings.URL)
		if err != nil {
			return nil, err
		}
		options, err = redis.ParseURL(address)
		if err != nil {
			return nil, errors.New("invalid cache URL")
		}
	} else {
		port := settings.Port
		if port < 1 || port > 65535 {
			port = 6379
		}
		host := strings.TrimSpace(settings.Host)
		if host == "" {
			host = "localhost"
		}
		options = &redis.Options{Addr: net.JoinHostPort(strings.Trim(host, "[]"), fmt.Sprint(port)), Username: settings.Username, Password: settings.Password, DB: settings.DB}
	}
	if settings.PoolSize > 0 {
		options.PoolSize = settings.PoolSize
	}
	if settings.MinIdle > 0 {
		options.MinIdleConns = settings.MinIdle
	}
	if settings.Timeout > 0 {
		options.DialTimeout = settings.Timeout
		options.ReadTimeout = settings.Timeout
		options.WriteTimeout = settings.Timeout
	}
	if settings.TLS || settings.TLSCA != "" || settings.TLSCert != "" || settings.TLSKey != "" || options.TLSConfig != nil {
		tlsConfig, err := cacheTLSConfig(settings, options.TLSConfig)
		if err != nil {
			return nil, err
		}
		options.TLSConfig = tlsConfig
	}
	return &redisBackend{client: redis.NewClient(options), ttl: settings.TTL}, nil
}

func normalizeURLScheme(rawURL string) (string, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return "", errors.New("invalid cache URL")
	}
	switch strings.ToLower(parsed.Scheme) {
	case "valkey":
		parsed.Scheme = "redis"
	case "valkeys":
		parsed.Scheme = "rediss"
	case "redis", "rediss", "unix":
	default:
		return "", errors.New("unsupported cache URL scheme")
	}
	return parsed.String(), nil
}

func cacheTLSConfig(settings Settings, parsed *tls.Config) (*tls.Config, error) {
	if err := validateCacheTLSSettings(settings); err != nil {
		return nil, err
	}
	config := &tls.Config{MinVersion: tls.VersionTLS12}
	if parsed != nil {
		config = parsed.Clone()
		if config.MinVersion < tls.VersionTLS12 {
			config.MinVersion = tls.VersionTLS12
		}
	}
	config.InsecureSkipVerify = settings.TLSSkipVerify && strings.TrimSpace(settings.TLSCA) == ""
	if settings.TLSCA != "" {
		caBytes, err := os.ReadFile(settings.TLSCA)
		if err != nil {
			return nil, errors.New("cache TLS CA file is unavailable")
		}
		roots, err := x509.SystemCertPool()
		if err != nil || roots == nil {
			roots = x509.NewCertPool()
		}
		if !roots.AppendCertsFromPEM(caBytes) {
			return nil, errors.New("cache TLS CA file contains no certificates")
		}
		config.RootCAs = roots
	}
	if settings.TLSCert != "" || settings.TLSKey != "" {
		if settings.TLSCert == "" || settings.TLSKey == "" {
			return nil, errors.New("cache TLS client certificate and key must be configured together")
		}
		certificate, err := tls.LoadX509KeyPair(settings.TLSCert, settings.TLSKey)
		if err != nil {
			return nil, errors.New("cache TLS client certificate is invalid")
		}
		config.Certificates = []tls.Certificate{certificate}
	}
	return config, nil
}

func validateCacheTLSSettings(settings Settings) error {
	if (settings.TLSCert == "") != (settings.TLSKey == "") {
		return errors.New("db.cache.tls.cert and db.cache.tls.key must be configured together")
	}
	if strings.EqualFold(strings.TrimSpace(settings.TLSMode), "off") && (settings.TLSCA != "" || settings.TLSCert != "" || settings.TLSKey != "") {
		return errors.New("db.cache.tls.mode: off cannot be combined with db.cache.tls.ca, db.cache.tls.cert, or db.cache.tls.key")
	}
	return nil
}

func (backend *memoryBackend) Set(ctx context.Context, key, value string, ttl time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if ttl <= 0 {
		ttl = backend.ttl
	}
	entry := memoryEntry{value: value, expiresAt: time.Now().Add(ttl)}
	backend.mu.Lock()
	backend.entries[key] = entry
	backend.mu.Unlock()
	return nil
}

func (backend *memoryBackend) Get(ctx context.Context, key string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	backend.mu.Lock()
	defer backend.mu.Unlock()
	entry, found := backend.entries[key]
	if !found {
		return "", ErrMiss
	}
	if !entry.expiresAt.IsZero() && time.Now().After(entry.expiresAt) {
		delete(backend.entries, key)
		return "", ErrMiss
	}
	return entry.value, nil
}

func (backend *memoryBackend) Delete(ctx context.Context, key string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	backend.mu.Lock()
	delete(backend.entries, key)
	backend.mu.Unlock()
	return nil
}

func (backend *memoryBackend) Statistics(ctx context.Context, prefix string) (Statistics, error) {
	if err := ctx.Err(); err != nil {
		return Statistics{}, err
	}
	now := time.Now()
	var result Statistics
	backend.mu.Lock()
	defer backend.mu.Unlock()
	for key, entry := range backend.entries {
		if !entry.expiresAt.IsZero() && !now.Before(entry.expiresAt) {
			delete(backend.entries, key)
			continue
		}
		if !strings.HasPrefix(key, prefix) {
			continue
		}
		result.Items++
		result.Bytes += int64(len(key) + len(entry.value))
	}
	return result, nil
}

func (*memoryBackend) Close() error { return nil }

func (*memoryBackend) StatisticsRefreshInterval() time.Duration { return 0 }

func (backend *redisBackend) Set(ctx context.Context, key, value string, ttl time.Duration) error {
	if ttl <= 0 {
		ttl = backend.ttl
	}
	return backend.client.Set(ctx, key, value, ttl).Err()
}

func (backend *redisBackend) Get(ctx context.Context, key string) (string, error) {
	value, err := backend.client.Get(ctx, key).Result()
	if errors.Is(err, redis.Nil) {
		return "", ErrMiss
	}
	return value, err
}

func (backend *redisBackend) Delete(ctx context.Context, key string) error {
	return backend.client.Del(ctx, key).Err()
}

func (backend *redisBackend) Statistics(ctx context.Context, prefix string) (Statistics, error) {
	var result Statistics
	if info, err := backend.client.Info(ctx, "stats").Result(); err == nil {
		result.Evictions, result.EvictionsKnown = redisEvictedKeys(info)
	}
	pattern := redisScanPattern(prefix)
	var cursor uint64
	for {
		keys, next, err := backend.client.Scan(ctx, cursor, pattern, 500).Result()
		if err != nil {
			return Statistics{}, err
		}
		if len(keys) > 0 {
			pipeline := backend.client.Pipeline()
			commands := make([]*redis.IntCmd, 0, len(keys))
			for _, key := range keys {
				commands = append(commands, pipeline.MemoryUsage(ctx, key))
			}
			if _, err := pipeline.Exec(ctx); err != nil && !errors.Is(err, redis.Nil) {
				return Statistics{}, err
			}
			for _, command := range commands {
				if err := command.Err(); err != nil {
					if errors.Is(err, redis.Nil) {
						continue
					}
					return Statistics{}, err
				}
				result.Items++
				result.Bytes += command.Val()
			}
		}
		cursor = next
		if cursor == 0 {
			return result, nil
		}
	}
}

func redisEvictedKeys(info string) (int64, bool) {
	for _, line := range strings.Split(info, "\n") {
		key, value, found := strings.Cut(strings.TrimSpace(line), ":")
		if key != "evicted_keys" || !found {
			continue
		}
		count, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64)
		if err != nil || count < 0 {
			return 0, false
		}
		return count, true
	}
	return 0, false
}

func redisScanPattern(prefix string) string {
	var pattern strings.Builder
	for _, char := range prefix {
		if strings.ContainsRune("*?[]\\", char) {
			pattern.WriteByte('\\')
		}
		pattern.WriteRune(char)
	}
	pattern.WriteByte('*')
	return pattern.String()
}

func (*redisBackend) StatisticsRefreshInterval() time.Duration { return time.Minute }

func (backend *redisBackend) Close() error { return backend.client.Close() }

func Probe(ctx context.Context, backend Backend, prefix string) error {
	if backend == nil {
		return errors.New("cache backend is disabled")
	}
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return errors.New("cache health probe could not create a nonce")
	}
	key := strings.TrimSpace(prefix) + "healthz:probe"
	want := hex.EncodeToString(random[:])
	if err := backend.Set(ctx, key, want, 5*time.Second); err != nil {
		return err
	}
	got, getErr := backend.Get(ctx, key)
	deleteErr := backend.Delete(ctx, key)
	if getErr != nil {
		return getErr
	}
	if got != want {
		return errors.New("cache health probe returned an unexpected value")
	}
	return deleteErr
}
