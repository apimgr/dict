package blocklist

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	crand "crypto/rand"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
)

const (
	BuiltinID      = "firehol_level1"
	BuiltinURL     = "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset"
	MaxAge         = 72 * time.Hour
	MaxTransferred = 64 << 20
	MaxExpanded    = 256 << 20
)

var sourceID = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

type Source struct {
	ID      string
	Type    string
	URL     string
	Format  string
	Enabled bool
}

type Entry struct {
	Prefix   netip.Prefix
	Domain   string
	Wildcard bool
}

type Detail struct {
	ID        string `json:"id"`
	Type      string `json:"type"`
	URL       string `json:"url"`
	Status    string `json:"status"`
	LastError string `json:"last_error,omitempty"`
	UpdatedAt string `json:"updated_at,omitempty"`
}

type sourceState struct {
	entries     []Entry
	updated     time.Time
	lastAttempt time.Time
	lastError   string
	status      string
}

type Manager struct {
	mu         sync.RWMutex
	directory  string
	sources    []Source
	states     map[string]sourceState
	loggedDays map[string]string
	trusted    []netip.Prefix
	client     *http.Client
	now        func() time.Time
}

func New(directory string, extras []Source, trusted []netip.Prefix) (*Manager, error) {
	if directory == "" {
		return nil, errors.New("blocklist directory is empty")
	}
	sources := []Source{{ID: BuiltinID, Type: "ip", URL: BuiltinURL, Format: "plain", Enabled: true}}
	seen := map[string]bool{BuiltinID: true}
	for _, source := range extras {
		if !sourceID.MatchString(source.ID) || seen[source.ID] {
			return nil, fmt.Errorf("invalid or duplicate blocklist source id %q", source.ID)
		}
		if source.Type != "ip" && source.Type != "domain" {
			return nil, fmt.Errorf("invalid blocklist type for %s", source.ID)
		}
		if source.Format == "" {
			source.Format = "auto"
		}
		if source.Format != "auto" && source.Format != "plain" && source.Format != "cidr" && source.Format != "hosts" {
			return nil, fmt.Errorf("invalid blocklist format for %s", source.ID)
		}
		if (source.Format == "cidr" || source.Format == "hosts") && source.Type != "ip" {
			return nil, fmt.Errorf("blocklist format %s requires type ip", source.Format)
		}
		parsed, err := url.Parse(source.URL)
		if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil || parsed.Fragment != "" {
			return nil, fmt.Errorf("blocklist source %s requires an https URL", source.ID)
		}
		seen[source.ID] = true
		if source.Enabled {
			sources = append(sources, source)
		}
	}
	normalizedTrusted := make([]netip.Prefix, 0, len(trusted))
	for _, prefix := range trusted {
		if prefix.IsValid() && prefix.Addr().Is4In6() && prefix.Bits() >= 96 {
			prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
		}
		if prefix.IsValid() {
			normalizedTrusted = append(normalizedTrusted, prefix.Masked())
		}
	}
	return &Manager{directory: directory, sources: sources, states: make(map[string]sourceState), loggedDays: make(map[string]string), trusted: normalizedTrusted, client: &http.Client{Timeout: 30 * time.Second}, now: time.Now}, nil
}

func (m *Manager) Sources() []Source { return append([]Source(nil), m.sources...) }

func (m *Manager) Update(ctx context.Context, force bool) error {
	var failures []error
	for _, source := range m.sources {
		if err := m.updateSource(ctx, source, force); err != nil && !permanentSourceFailure(err) {
			failures = append(failures, fmt.Errorf("%s: %w", source.ID, err))
		}
	}
	return errors.Join(failures...)
}

// UpdateSource refreshes one configured source, including operator-triggered updates.
func (m *Manager) UpdateSource(ctx context.Context, id string, force bool) error {
	for _, source := range m.sources {
		if source.ID == id {
			return m.updateSource(ctx, source, force)
		}
	}
	return fmt.Errorf("unknown blocklist source %q", id)
}

// UpdateMissing downloads only sources that have no verified local copy.
func (m *Manager) UpdateMissing(ctx context.Context) error {
	var failures []error
	for _, source := range m.sources {
		m.mu.RLock()
		usable := len(m.states[source.ID].entries) > 0
		m.mu.RUnlock()
		if usable {
			continue
		}
		if err := m.updateSource(ctx, source, true); err != nil && !permanentSourceFailure(err) {
			failures = append(failures, fmt.Errorf("%s: %w", source.ID, err))
		}
	}
	return errors.Join(failures...)
}

func (m *Manager) updateSource(ctx context.Context, source Source, force bool) error {
	now := m.now().UTC()
	m.mu.Lock()
	state := m.states[source.ID]
	if !force && !state.lastAttempt.IsZero() && now.Sub(state.lastAttempt) < time.Hour {
		m.mu.Unlock()
		return nil
	}
	state.lastAttempt = now
	m.states[source.ID] = state
	m.mu.Unlock()

	if err := os.MkdirAll(m.directory, 0700); err != nil {
		return m.fail(source.ID, "transient", err)
	}
	body, err := m.download(ctx, source.URL)
	if err != nil {
		return m.fail(source.ID, classify(err), err)
	}
	entries, skipped, err := parse(body, source, m.trusted)
	if err != nil {
		return m.fail(source.ID, "transient", err)
	}
	if skipped > 0 {
		log.Printf("WARN: blocklist source %s skipped %d invalid or unsafe entries", source.ID, skipped)
	}
	path := filepath.Join(m.directory, source.ID+".txt")
	tmp, err := os.CreateTemp(m.directory, "."+source.ID+"-*.tmp")
	if err != nil {
		return m.fail(source.ID, "transient", err)
	}
	tmpPath := tmp.Name()
	committed := false
	defer func() {
		_ = tmp.Close()
		if !committed {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0600); err != nil {
		return m.fail(source.ID, "transient", err)
	}
	if _, err := tmp.Write(body); err != nil {
		return m.fail(source.ID, "transient", err)
	}
	if err := tmp.Sync(); err != nil {
		return m.fail(source.ID, "transient", err)
	}
	if err := tmp.Close(); err != nil {
		return m.fail(source.ID, "transient", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return m.fail(source.ID, "transient", err)
	}
	committed = true
	markerTmp, err := os.CreateTemp(m.directory, "."+source.ID+"-*.tmp")
	if err != nil {
		return m.fail(source.ID, "transient", err)
	}
	markerPath := markerTmp.Name()
	defer func() { _ = os.Remove(markerPath) }()
	_, err = io.WriteString(markerTmp, now.Format(time.RFC3339)+"\n")
	closeErr := markerTmp.Close()
	if err != nil {
		return m.fail(source.ID, "transient", err)
	}
	if closeErr != nil {
		return m.fail(source.ID, "transient", closeErr)
	}
	if err := os.Rename(markerPath, filepath.Join(m.directory, source.ID+".last_updated")); err != nil {
		return m.fail(source.ID, "transient", err)
	}
	m.mu.Lock()
	m.states[source.ID] = sourceState{entries: entries, updated: now, lastAttempt: now, status: "ok"}
	m.mu.Unlock()
	return nil
}

func (m *Manager) download(ctx context.Context, address string) ([]byte, error) {
	var lastErr error
	for attempt := 0; attempt < 4; attempt++ {
		body, retryAfter, err := m.downloadAttempt(ctx, address)
		if err == nil {
			return body, nil
		}
		lastErr = err
		if !retryable(err) || attempt == 3 {
			return nil, err
		}
		base := time.Duration(1<<attempt) * time.Second
		wait := retryDelay(base)
		if retryAfter > 0 {
			wait = min(retryAfter, 5*time.Minute)
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
	return nil, lastErr
}

func retryDelay(base time.Duration) time.Duration {
	half := base / 2
	span := int64(base-half) + 1
	value, err := crand.Int(crand.Reader, big.NewInt(span))
	if err != nil {
		return base
	}
	return half + time.Duration(value.Int64())
}

func (m *Manager) downloadAttempt(ctx context.Context, address string) ([]byte, time.Duration, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, 0, err
	}
	request.Header.Set("Accept-Encoding", "gzip, identity")
	response, err := m.client.Do(request)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return nil, retryAfterValue(response.Header.Get("Retry-After")), &statusError{code: response.StatusCode}
	}
	if response.Request != nil && response.Request.URL.Scheme != "https" {
		return nil, 0, errors.New("blocklist source redirected away from https")
	}
	transferred, err := readBounded(response.Body, MaxTransferred)
	if err != nil {
		return nil, 0, err
	}
	if strings.EqualFold(response.Header.Get("Content-Encoding"), "gzip") {
		reader, err := gzip.NewReader(bytes.NewReader(transferred))
		if err != nil {
			return nil, 0, err
		}
		defer func() { _ = reader.Close() }()
		body, err := readBounded(reader, MaxExpanded)
		if err != nil {
			return nil, 0, err
		}
		return body, 0, nil
	}
	return transferred, 0, nil
}

func readBounded(reader io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(reader, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errors.New("too_large")
	}
	return data, nil
}

type statusError struct{ code int }

func (e *statusError) Error() string { return fmt.Sprintf("HTTP status %d", e.code) }
func retryAfterValue(value string) time.Duration {
	value = strings.TrimSpace(value)
	if seconds, err := time.ParseDuration(value + "s"); err == nil {
		return seconds
	}
	if when, err := http.ParseTime(value); err == nil {
		return max(0, time.Until(when))
	}
	return 0
}
func retryable(err error) bool {
	var status *statusError
	if errors.As(err, &status) {
		return status.code == 408 || status.code == 429 || status.code == 502 || status.code == 503 || status.code == 504
	}
	var networkError net.Error
	return errors.As(err, &networkError)
}
func classify(err error) string {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return "transient"
	}
	var status *statusError
	if errors.As(err, &status) {
		if status.code == 404 || status.code == 410 {
			return "gone"
		}
		if status.code == 401 || status.code == 403 || status.code == 405 {
			return "configuration"
		}
	}
	if err.Error() == "too_large" {
		return "too_large"
	}
	return "transient"
}

func permanentSourceFailure(err error) bool {
	var status *statusError
	return errors.As(err, &status) && (status.code == http.StatusNotFound || status.code == http.StatusGone || status.code == http.StatusUnauthorized || status.code == http.StatusForbidden || status.code == http.StatusMethodNotAllowed)
}
func (m *Manager) fail(id, status string, err error) error {
	m.mu.Lock()
	state := m.states[id]
	state.status = status
	state.lastError = safeFailure(err, m.sourceURL(id))
	m.states[id] = state
	var httpStatus *statusError
	if errors.As(err, &httpStatus) && (status == "gone" || status == "configuration") {
		state.lastError = fmt.Sprintf("%s: HTTP %d", status, httpStatus.code)
		m.states[id] = state
		day := m.now().UTC().Format("2006-01-02")
		if m.loggedDays[id] != day {
			m.loggedDays[id] = day
			var address string
			for _, source := range m.sources {
				if source.ID == id {
					address = loggableURL(source.URL)
					break
				}
			}
			if status == "gone" {
				log.Printf("WARN: Data source %s is gone: HTTP %d for %s", id, httpStatus.code, address)
			} else {
				log.Printf("WARN: Data source %s configuration failure: HTTP %d for %s", id, httpStatus.code, address)
			}
		}
	}
	m.mu.Unlock()
	return err
}

func (m *Manager) sourceURL(id string) string {
	for _, source := range m.sources {
		if source.ID == id {
			return source.URL
		}
	}
	return ""
}

func safeFailure(err error, sourceURL string) string {
	value := err.Error()
	if sourceURL != "" {
		value = strings.ReplaceAll(value, sourceURL, loggableURL(sourceURL))
	}
	if len(value) > 512 {
		value = value[:512]
	}
	return value
}

func loggableURL(value string) string {
	parsed, err := url.Parse(value)
	if err != nil {
		return "[invalid URL]"
	}
	parsed.User = nil
	if parsed.RawQuery != "" {
		query := parsed.Query()
		for key := range query {
			query.Set(key, "xxxxx")
		}
		parsed.RawQuery = query.Encode()
	}
	return parsed.String()
}

func parse(data []byte, source Source, trusted []netip.Prefix) ([]Entry, int, error) {
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 64*1024), 1<<20)
	entries := make([]Entry, 0)
	skipped := 0
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if source.Format == "hosts" {
			if i := strings.IndexByte(line, '#'); i >= 0 {
				line = strings.TrimSpace(line[:i])
			}
			fields := strings.Fields(line)
			if len(fields) == 0 {
				continue
			}
			if strings.Contains(fields[0], "/") {
				skipped++
				continue
			}
			entry, err := parseIP(fields[0], trusted)
			if err != nil {
				skipped++
				continue
			}
			entries = append(entries, entry)
			continue
		}
		line = strings.FieldsFunc(line, func(r rune) bool { return r == '#' || r == ';' })[0]
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if source.Type == "ip" {
			entry, err := parseIP(fields[0], trusted)
			if err != nil {
				skipped++
				continue
			}
			entries = append(entries, entry)
		} else {
			domain, wildcard, err := normalizeDomain(fields[0])
			if err != nil {
				skipped++
				continue
			}
			entries = append(entries, Entry{Domain: domain, Wildcard: wildcard})
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, skipped, err
	}
	if len(entries) == 0 {
		return nil, skipped, errors.New("no valid entries")
	}
	return entries, skipped, nil
}

func parseIP(value string, trusted []netip.Prefix) (Entry, error) {
	var prefix netip.Prefix
	if parsed, err := netip.ParsePrefix(value); err == nil && parsed.Addr().Zone() == "" {
		if parsed.Addr().Is4In6() {
			if parsed.Bits() < 96 {
				return Entry{}, errors.New("invalid mapped IP prefix")
			}
			prefix = netip.PrefixFrom(parsed.Addr().Unmap(), parsed.Bits()-96).Masked()
		} else {
			prefix = parsed.Masked()
		}
	} else if address, err := netip.ParseAddr(value); err == nil && address.Zone() == "" {
		address = address.Unmap()
		prefix = netip.PrefixFrom(address, address.BitLen())
	} else {
		return Entry{}, errors.New("invalid IP entry")
	}
	if overlapsPrivate(prefix) || overlapsAny(prefix, trusted) {
		return Entry{}, errors.New("unsafe IP range")
	}
	return Entry{Prefix: prefix}, nil
}

func overlapsAny(candidate netip.Prefix, prefixes []netip.Prefix) bool {
	for _, trusted := range prefixes {
		if candidate.Contains(trusted.Addr()) || trusted.Contains(candidate.Addr()) {
			return true
		}
	}
	return false
}
func overlapsPrivate(prefix netip.Prefix) bool {
	blocked := []string{"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "::/128", "::1/128", "fc00::/7", "fe80::/10"}
	for _, value := range blocked {
		other, _ := netip.ParsePrefix(value)
		if prefix.Addr().Is4() == other.Addr().Is4() && (prefix.Contains(other.Addr()) || other.Contains(prefix.Addr())) {
			return true
		}
	}
	return false
}

func normalizeDomain(value string) (string, bool, error) {
	wildcard := strings.HasPrefix(value, "*.")
	value = strings.TrimPrefix(value, "*.")
	parsed, err := url.Parse("//" + value)
	if err != nil {
		return "", false, err
	}
	if parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", false, errors.New("domain entry is not a hostname")
	}
	host := strings.TrimSuffix(strings.ToLower(parsed.Hostname()), ".")
	if host == "" {
		return "", false, errors.New("empty domain")
	}
	if address, err := netip.ParseAddr(host); err == nil && address.IsValid() {
		return "", false, errors.New("IP literal is not a domain")
	}
	host, err = idna.Lookup.ToASCII(host)
	if err != nil {
		return "", false, err
	}
	if wildcard {
		suffix, _ := publicsuffix.PublicSuffix(host)
		if suffix == host {
			return "", false, errors.New("wildcard is a public suffix")
		}
	}
	return host, wildcard, nil
}

func (m *Manager) MatchIP(address netip.Addr) (string, bool) {
	address = address.Unmap()
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, source := range m.sources {
		if source.Type != "ip" {
			continue
		}
		for _, entry := range m.states[source.ID].entries {
			if entry.Prefix.IsValid() && entry.Prefix.Contains(address) {
				return source.ID, true
			}
		}
	}
	return "", false
}
func (m *Manager) MatchDomain(value string) (string, bool) {
	host, err := domainFromValue(value)
	if err != nil {
		return "", false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, source := range m.sources {
		if source.Type != "domain" {
			continue
		}
		for _, entry := range m.states[source.ID].entries {
			if (!entry.Wildcard && host == entry.Domain) || (entry.Wildcard && strings.HasSuffix(host, "."+entry.Domain)) {
				return source.ID, true
			}
		}
	}
	return "", false
}
func domainFromValue(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", errors.New("empty target")
	}
	parsed, err := url.Parse(value)
	if err != nil {
		return "", err
	}
	host := parsed.Hostname()
	if host == "" {
		host = value
	}
	if parsed.Hostname() == "" && !strings.Contains(value, "@") {
		if withAuthority, authorityErr := url.Parse("//" + value); authorityErr == nil && withAuthority.Hostname() != "" {
			host = withAuthority.Hostname()
		}
	}
	if at := strings.LastIndexByte(host, '@'); at >= 0 {
		host = host[at+1:]
	}
	if address, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil && address.IsValid() {
		return "", errors.New("IP literal")
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	return idna.Lookup.ToASCII(host)
}

func (m *Manager) Check(id string) string {
	m.mu.RLock()
	state, exists := m.states[id]
	m.mu.RUnlock()
	if !exists || state.updated.IsZero() {
		return "degraded"
	}
	if m.now().UTC().Sub(state.updated) > MaxAge || state.status != "ok" {
		return "degraded"
	}
	return "ok"
}

// Status returns a source's health state and safe failure category.
func (m *Manager) Status(id string) (string, string, time.Time) {
	m.mu.RLock()
	state, exists := m.states[id]
	m.mu.RUnlock()
	if !exists {
		return "degraded", "", time.Time{}
	}
	return m.Check(id), state.lastError, state.updated
}

// Detail returns sanitized operational status for one configured source.
func (m *Manager) Detail(id string) (Detail, bool) {
	for _, source := range m.sources {
		if source.ID != id {
			continue
		}
		status, lastError, updated := m.Status(id)
		detail := Detail{ID: id, Type: source.Type, URL: loggableURL(source.URL), Status: status, LastError: lastError}
		if !updated.IsZero() {
			detail.UpdatedAt = updated.UTC().Format(time.RFC3339)
		}
		return detail, true
	}
	return Detail{}, false
}

func (m *Manager) Load() {
	for _, source := range m.sources {
		path := filepath.Join(m.directory, source.ID+".txt")
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Size() > MaxExpanded {
			continue
		}
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		entries, _, err := parse(data, source, m.trusted)
		if err != nil {
			continue
		}
		marker, err := os.ReadFile(filepath.Join(m.directory, source.ID+".last_updated"))
		if err != nil {
			continue
		}
		updated, err := time.Parse(time.RFC3339, strings.TrimSpace(string(marker)))
		if err != nil {
			continue
		}
		m.states[source.ID] = sourceState{entries: entries, updated: updated, lastAttempt: updated, status: "ok"}
	}
}

func ClientIP(value string) netip.Addr {
	host, _, err := net.SplitHostPort(value)
	if err != nil {
		host = value
	}
	address, _ := netip.ParseAddr(host)
	return address.Unmap()
}
