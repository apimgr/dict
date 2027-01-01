package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

type responseCacheConfig struct {
	enabled   bool
	directory string
	ttl       time.Duration
	maxBytes  int64
}

type responseCacheEntry struct {
	StatusCode int         `json:"status_code"`
	Header     http.Header `json:"header"`
	Body       []byte      `json:"body"`
	StoredAt   int64       `json:"stored_at"`
	FreshUntil int64       `json:"fresh_until"`
	AccessedAt int64       `json:"accessed_at"`
	Server     string      `json:"server"`
	TokenHash  string      `json:"token_hash"`
}

func clientCacheDirectory() (string, error) {
	root, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	if runtime.GOOS == "windows" {
		return filepath.Join(root, "apimgr", projectName, "cache", "http"), nil
	}
	return filepath.Join(root, "apimgr", projectName, "http"), nil
}

func parseClientCacheSize(value string) (int64, error) {
	value = strings.TrimSpace(strings.ToUpper(value))
	multiplier := int64(1)
	for _, unit := range []struct {
		suffix string
		factor int64
	}{{"GB", 1 << 30}, {"MB", 1 << 20}, {"KB", 1 << 10}, {"B", 1}} {
		if strings.HasSuffix(value, unit.suffix) {
			value = strings.TrimSpace(strings.TrimSuffix(value, unit.suffix))
			multiplier = unit.factor
			break
		}
	}
	amount, err := strconv.ParseInt(value, 10, 64)
	if err != nil || amount <= 0 || amount > (1<<62)/multiplier {
		return 0, errors.New("invalid cache size")
	}
	return amount * multiplier, nil
}

func parseClientCacheDuration(value string) (time.Duration, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0, errors.New("empty cache duration")
	}
	if _, err := strconv.ParseFloat(value, 64); err == nil {
		value += "m"
	}
	return time.ParseDuration(value)
}

func (settings responseCacheConfig) do(client *http.Client, request *http.Request, retries int, retryDelay time.Duration) (*http.Response, error) {
	if !settings.enabled {
		return doClientRequest(client, request, retries, retryDelay)
	}
	if strings.ToUpper(request.Method) != http.MethodGet {
		response, err := doClientRequest(client, request, retries, retryDelay)
		if err == nil && response.StatusCode >= 200 && response.StatusCode < 300 && request.Method != http.MethodHead {
			_ = settings.invalidate(request.URL, request.Header.Get("Authorization"))
		}
		return response, err
	}
	if strings.TrimSpace(settings.directory) == "" || settings.ttl <= 0 || settings.maxBytes <= 0 {
		return doClientRequest(client, request, retries, retryDelay)
	}
	if err := settings.ensureDirectory(); err != nil {
		return doClientRequest(client, request, retries, retryDelay)
	}
	key := cacheKey(request)
	path := filepath.Join(settings.directory, key+".json")
	entry, err := settings.read(path)
	if err != nil {
		_ = os.Remove(path)
		entry = nil
	}
	if entry != nil && time.Now().UnixNano() < entry.FreshUntil {
		entry.AccessedAt = time.Now().UnixNano()
		_ = settings.write(path, *entry)
		return cacheResponse(request, *entry), nil
	}
	request = request.Clone(request.Context())
	if entry != nil {
		if etag := entry.Header.Get("ETag"); etag != "" {
			request.Header.Set("If-None-Match", etag)
		}
		if modified := entry.Header.Get("Last-Modified"); modified != "" {
			request.Header.Set("If-Modified-Since", modified)
		}
	}
	response, err := doClientRequest(client, request, retries, retryDelay)
	if err != nil {
		return nil, err
	}
	if response.StatusCode == http.StatusNotModified && entry != nil {
		if hasCacheDirective(response.Header, "no-store") || !supportedCacheVary(response.Header) {
			_ = response.Body.Close()
			_ = os.Remove(path)
			request.Header.Del("If-None-Match")
			request.Header.Del("If-Modified-Since")
			return doClientRequest(client, request, retries, retryDelay)
		}
		for name, values := range response.Header {
			entry.Header[name] = append([]string(nil), values...)
		}
		_ = response.Body.Close()
		if hasCacheDirective(entry.Header, "no-store") || !supportedCacheVary(entry.Header) {
			_ = os.Remove(path)
			request.Header.Del("If-None-Match")
			request.Header.Del("If-Modified-Since")
			return doClientRequest(client, request, retries, retryDelay)
		}
		entry.StoredAt = time.Now().UnixNano()
		entry.AccessedAt = entry.StoredAt
		entry.FreshUntil = cacheFreshUntil(entry.Header, entry.StoredAt, settings.ttl)
		if err := settings.write(path, *entry); err != nil {
			return cacheResponse(request, *entry), nil
		}
		settings.prune()
		return cacheResponse(request, *entry), nil
	}
	if response.StatusCode != http.StatusOK || hasCacheDirective(response.Header, "no-store") || !supportedCacheVary(response.Header) {
		if entry != nil && (hasCacheDirective(response.Header, "no-store") || !supportedCacheVary(response.Header)) {
			_ = os.Remove(path)
		}
		return response, nil
	}
	body, readErr := io.ReadAll(response.Body)
	closeErr := response.Body.Close()
	if readErr != nil {
		return nil, readErr
	}
	if closeErr != nil {
		return nil, closeErr
	}
	stored := responseCacheEntry{
		StatusCode: response.StatusCode,
		Header:     response.Header.Clone(),
		Body:       body,
		StoredAt:   time.Now().UnixNano(),
		AccessedAt: time.Now().UnixNano(),
		Server:     cacheServerID(request.URL),
		TokenHash:  cacheTokenHash(request.Header.Get("Authorization")),
	}
	stored.FreshUntil = cacheFreshUntil(stored.Header, stored.StoredAt, settings.ttl)
	if err := settings.write(path, stored); err == nil {
		settings.prune()
	}
	response.Body = io.NopCloser(bytes.NewReader(body))
	response.ContentLength = int64(len(body))
	return response, nil
}

func cacheKey(request *http.Request) string {
	key := strings.Join([]string{request.Method, request.URL.String(), request.Header.Get("Accept"), request.Header.Get("Accept-Language"), cacheTokenHash(request.Header.Get("Authorization"))}, "\n")
	digest := sha256.Sum256([]byte(key))
	return hex.EncodeToString(digest[:])
}

func cacheTokenHash(authorization string) string {
	token := strings.TrimSpace(strings.TrimPrefix(authorization, "Bearer "))
	digest := sha256.Sum256([]byte(token))
	return hex.EncodeToString(digest[:])
}

func cacheServerID(serverURL *url.URL) string {
	path := serverURL.Path
	if index := strings.Index(path, "/api/"); index >= 0 {
		path = path[:index]
	}
	return strings.ToLower(serverURL.Scheme) + "://" + strings.ToLower(serverURL.Host) + strings.TrimRight(path, "/")
}

func cacheResponse(request *http.Request, entry responseCacheEntry) *http.Response {
	return &http.Response{
		StatusCode:    entry.StatusCode,
		Status:        fmt.Sprintf("%d %s", entry.StatusCode, http.StatusText(entry.StatusCode)),
		Header:        entry.Header.Clone(),
		Body:          io.NopCloser(bytes.NewReader(entry.Body)),
		ContentLength: int64(len(entry.Body)),
		Request:       request,
	}
}

func cacheFreshUntil(header http.Header, storedAt int64, fallback time.Duration) int64 {
	if hasCacheDirective(header, "no-cache") {
		return storedAt
	}
	maxAge := int64(-1)
	for _, directive := range strings.Split(header.Get("Cache-Control"), ",") {
		name, value, found := strings.Cut(strings.TrimSpace(directive), "=")
		if strings.EqualFold(strings.TrimSpace(name), "max-age") && found {
			parsed, err := strconv.ParseInt(strings.Trim(strings.TrimSpace(value), `"`), 10, 64)
			if err == nil && parsed >= 0 {
				maxAge = parsed
			}
		}
	}
	var lifetime time.Duration
	if maxAge >= 0 {
		lifetime = time.Duration(maxAge) * time.Second
	} else if expires, err := http.ParseTime(header.Get("Expires")); err == nil {
		base := time.Unix(0, storedAt)
		if date, parseErr := http.ParseTime(header.Get("Date")); parseErr == nil {
			base = date
		}
		lifetime = expires.Sub(base)
	} else {
		lifetime = fallback
	}
	if age, err := strconv.ParseInt(strings.TrimSpace(header.Get("Age")), 10, 64); err == nil && age > 0 {
		lifetime -= time.Duration(age) * time.Second
	}
	if lifetime < 0 {
		lifetime = 0
	}
	if lifetime > 100*365*24*time.Hour {
		lifetime = 100 * 365 * 24 * time.Hour
	}
	return time.Unix(0, storedAt).Add(lifetime).UnixNano()
}

func hasCacheDirective(header http.Header, wanted string) bool {
	for _, directive := range strings.Split(header.Get("Cache-Control"), ",") {
		name, _, _ := strings.Cut(strings.TrimSpace(directive), "=")
		if strings.EqualFold(strings.TrimSpace(name), wanted) {
			return true
		}
	}
	return false
}

func supportedCacheVary(header http.Header) bool {
	for _, name := range strings.Split(header.Get("Vary"), ",") {
		name = strings.TrimSpace(name)
		if name != "" && !strings.EqualFold(name, "Accept") && !strings.EqualFold(name, "Accept-Language") {
			return false
		}
	}
	return true
}

func (settings responseCacheConfig) ensureDirectory() error {
	if info, err := os.Lstat(settings.directory); err == nil {
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return errors.New("CLI cache path is not a regular directory")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.MkdirAll(settings.directory, 0700); err != nil {
		return err
	}
	info, err := os.Lstat(settings.directory)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("CLI cache path is not a regular directory")
	}
	if err := os.Chmod(settings.directory, 0700); err != nil {
		return err
	}
	return nil
}

func (settings responseCacheConfig) read(path string) (*responseCacheEntry, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm() != 0600 {
		return nil, errors.New("CLI cache entry is not a private regular file")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var entry responseCacheEntry
	if err := json.Unmarshal(data, &entry); err != nil || entry.StatusCode != http.StatusOK || entry.Header == nil || entry.Body == nil {
		return nil, errors.New("CLI cache entry is invalid")
	}
	return &entry, nil
}

func (settings responseCacheConfig) write(path string, entry responseCacheEntry) error {
	data, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	temporary, err := os.CreateTemp(settings.directory, ".entry-*")
	if err != nil {
		return err
	}
	temporaryPath := temporary.Name()
	defer func() { _ = os.Remove(temporaryPath) }()
	if err := temporary.Chmod(0600); err != nil {
		_ = temporary.Close()
		return err
	}
	if _, err := temporary.Write(data); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	return os.Rename(temporaryPath, path)
}

func (settings responseCacheConfig) prune() {
	entries, err := os.ReadDir(settings.directory)
	if err != nil {
		return
	}
	type cacheFile struct {
		path string
		at   int64
		size int64
	}
	files := make([]cacheFile, 0, len(entries))
	var total int64
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".json" {
			continue
		}
		path := filepath.Join(settings.directory, entry.Name())
		cached, readErr := settings.read(path)
		if readErr != nil {
			_ = os.Remove(path)
			continue
		}
		info, statErr := entry.Info()
		if statErr != nil {
			continue
		}
		files = append(files, cacheFile{path: path, at: cached.AccessedAt, size: info.Size()})
		total += info.Size()
	}
	sort.Slice(files, func(left, right int) bool { return files[left].at < files[right].at })
	for _, file := range files {
		if total <= settings.maxBytes {
			break
		}
		if err := os.Remove(file.path); err == nil {
			total -= file.size
		}
	}
}

func (settings responseCacheConfig) invalidate(serverURL *url.URL, authorization string) error {
	entries, err := os.ReadDir(settings.directory)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, item := range entries {
		if item.IsDir() || filepath.Ext(item.Name()) != ".json" {
			continue
		}
		path := filepath.Join(settings.directory, item.Name())
		entry, readErr := settings.read(path)
		if readErr != nil {
			_ = os.Remove(path)
			continue
		}
		if entry.Server == cacheServerID(serverURL) && entry.TokenHash == cacheTokenHash(authorization) {
			if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
	}
	return nil
}
