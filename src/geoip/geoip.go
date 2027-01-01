package geoip

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/oschwald/maxminddb-golang"
)

const (
	MaxAge          = 21 * 24 * time.Hour
	maxDatabaseSize = 512 << 20
)

type Source struct {
	ID           string
	File         string
	DatabaseType string
	HealthKey    string
	URL          string
	ProbeIP      netip.Addr
}

var sources = []Source{
	{ID: "asn", File: "origin-asn.mmdb", DatabaseType: "ASN (compat=GeoLite2-ASN)", HealthKey: "geoip_asn", URL: "https://github.com/sapics/ip-location-db/releases/download/latest/origin-asn.mmdb", ProbeIP: netip.MustParseAddr("8.8.8.8")},
	{ID: "country", File: "user-country.mmdb", DatabaseType: "Country (compat=GeoLite2-Country)", HealthKey: "geoip_country", URL: "https://github.com/sapics/ip-location-db/releases/download/latest/user-country.mmdb", ProbeIP: netip.MustParseAddr("8.8.8.8")},
	{ID: "city_ipv4", File: "dbip-city-ipv4.mmdb", DatabaseType: "city ipv4", HealthKey: "geoip_city_ipv4", URL: "https://github.com/sapics/ip-location-db/releases/download/latest/dbip-city-ipv4.mmdb", ProbeIP: netip.MustParseAddr("8.8.8.8")},
	{ID: "city_ipv6", File: "dbip-city-ipv6.mmdb", DatabaseType: "city ipv6", HealthKey: "geoip_city_ipv6", URL: "https://github.com/sapics/ip-location-db/releases/download/latest/dbip-city-ipv6.mmdb", ProbeIP: netip.MustParseAddr("2001:4860:4860::8888")},
}

type State struct {
	ID        string
	Status    string
	Updated   time.Time
	LastError string
}

type Detail struct {
	ID           string `json:"id"`
	DatabaseType string `json:"database_type"`
	Status       string `json:"status"`
	URL          string `json:"url"`
	LastError    string `json:"last_error,omitempty"`
	UpdatedAt    string `json:"updated_at,omitempty"`
}

type CountryRecord struct {
	Country struct {
		ISOCode string `maxminddb:"iso_code"`
	} `maxminddb:"country"`
}

type ASNRecord struct {
	Number       uint   `maxminddb:"autonomous_system_number"`
	Organization string `maxminddb:"autonomous_system_organization"`
}

type CityRecord struct {
	City        string  `maxminddb:"city"`
	CountryCode string  `maxminddb:"country_code"`
	State1      string  `maxminddb:"state1"`
	State2      string  `maxminddb:"state2"`
	Postcode    string  `maxminddb:"postcode"`
	Latitude    float64 `maxminddb:"latitude"`
	Longitude   float64 `maxminddb:"longitude"`
	Timezone    string  `maxminddb:"timezone"`
}

type entry struct {
	source   Source
	reader   *maxminddb.Reader
	state    State
	updateMu sync.Mutex
}

type Manager struct {
	directory string
	client    *http.Client
	now       func() time.Time
	mu        sync.RWMutex
	entries   map[string]*entry
	loggedDay map[string]string
}

func New(directory string) (*Manager, error) {
	if strings.TrimSpace(directory) == "" {
		return nil, errors.New("GeoIP directory is empty")
	}
	manager := &Manager{
		directory: directory,
		client: &http.Client{Timeout: 15 * time.Minute, CheckRedirect: func(request *http.Request, via []*http.Request) error {
			if request.URL.Scheme != "https" {
				return errors.New("GeoIP source redirected away from HTTPS")
			}
			host := strings.ToLower(request.URL.Hostname())
			if host != "github.com" && host != "release-assets.githubusercontent.com" && host != "objects.githubusercontent.com" && host != "github-production-release-asset-2e65be.s3.amazonaws.com" {
				return errors.New("GeoIP source redirected to an unapproved host")
			}
			if len(via) >= 5 {
				return errors.New("GeoIP source redirected too many times")
			}
			return nil
		}},
		now:       time.Now,
		entries:   make(map[string]*entry, len(sources)),
		loggedDay: make(map[string]string),
	}
	for _, source := range sources {
		manager.entries[source.ID] = &entry{source: source, state: State{ID: source.ID, Status: "degraded"}}
	}
	return manager, nil
}

func Sources() []Source { return append([]Source(nil), sources...) }

func (m *Manager) Load() error {
	if err := os.MkdirAll(m.directory, 0700); err != nil {
		return fmt.Errorf("create GeoIP directory: %w", err)
	}
	var failures []error
	for _, source := range sources {
		path := filepath.Join(m.directory, source.File)
		if info, err := os.Lstat(path); err == nil && (!info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0) {
			err := errors.New("GeoIP database path is not a regular file")
			_ = m.fail(source, "degraded", err)
			failures = append(failures, fmt.Errorf("%s: %w", source.ID, err))
			continue
		} else if err != nil && !errors.Is(err, os.ErrNotExist) {
			_ = m.fail(source, "degraded", err)
			failures = append(failures, fmt.Errorf("%s: %w", source.ID, err))
			continue
		}
		reader, err := maxminddb.Open(path)
		if err != nil {
			_ = m.fail(source, "degraded", err)
			failures = append(failures, fmt.Errorf("%s: %w", source.ID, err))
			continue
		}
		if err := validateReader(reader, source); err != nil {
			_ = reader.Close()
			_ = m.fail(source, "degraded", err)
			failures = append(failures, fmt.Errorf("%s: %w", source.ID, err))
			continue
		}
		updated, markerErr := readMarker(filepath.Join(m.directory, source.ID+".last_updated"), m.now())
		m.mu.Lock()
		old := m.entries[source.ID].reader
		m.entries[source.ID].reader = reader
		m.entries[source.ID].state = State{ID: source.ID, Status: "ok", Updated: updated}
		if markerErr != nil {
			m.entries[source.ID].state.Status = "degraded"
			m.entries[source.ID].state.LastError = markerErr.Error()
		}
		m.mu.Unlock()
		if old != nil {
			_ = old.Close()
		}
		if markerErr == nil && m.now().UTC().Sub(updated) > MaxAge {
			_ = m.fail(source, "degraded", errors.New("database is stale"))
		} else if markerErr != nil {
			_ = m.fail(source, "degraded", markerErr)
		}
	}
	return errors.Join(failures...)
}

func (m *Manager) Update(ctx context.Context) error {
	var failures []error
	for _, source := range sources {
		if err := m.updateSource(ctx, source); err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", source.ID, err))
		}
	}
	return errors.Join(failures...)
}

func (m *Manager) UpdateMissing(ctx context.Context) error {
	var failures []error
	for _, source := range sources {
		m.mu.RLock()
		available := m.entries[source.ID].reader != nil
		m.mu.RUnlock()
		if available {
			continue
		}
		if err := m.updateSource(ctx, source); err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", source.ID, err))
		}
	}
	return errors.Join(failures...)
}

func (m *Manager) updateSource(ctx context.Context, source Source) error {
	item := m.entries[source.ID]
	item.updateMu.Lock()
	defer item.updateMu.Unlock()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, source.URL, nil)
	if err != nil {
		return m.fail(source, "degraded", err)
	}
	request.Header.Set("Accept", "application/octet-stream")
	request.Header.Set("Accept-Encoding", "identity")
	request.Header.Set("User-Agent", "dict-geoip-updater/1")
	response, err := m.client.Do(request)
	if err != nil {
		return m.fail(source, classify(err), err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		err := &sourceHTTPError{code: response.StatusCode}
		return m.fail(source, classifyStatus(response.StatusCode), err)
	}
	if response.ContentLength > maxDatabaseSize {
		return m.fail(source, "degraded", errors.New("database exceeds size limit"))
	}
	if err := os.MkdirAll(m.directory, 0700); err != nil {
		return m.fail(source, "degraded", err)
	}
	tmp, err := os.CreateTemp(m.directory, "."+source.ID+"-*.tmp")
	if err != nil {
		return m.fail(source, "degraded", err)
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
		return m.fail(source, "degraded", err)
	}
	if _, err := io.Copy(tmp, io.LimitReader(response.Body, maxDatabaseSize+1)); err != nil {
		return m.fail(source, "degraded", err)
	}
	info, err := tmp.Stat()
	if err != nil {
		return m.fail(source, "degraded", err)
	}
	if info.Size() > maxDatabaseSize {
		return m.fail(source, "degraded", errors.New("database exceeds size limit"))
	}
	if err := tmp.Sync(); err != nil {
		return m.fail(source, "degraded", err)
	}
	if err := tmp.Close(); err != nil {
		return m.fail(source, "degraded", err)
	}
	reader, err := maxminddb.Open(tmpPath)
	if err != nil {
		return m.fail(source, "degraded", fmt.Errorf("open MMDB: %w", err))
	}
	if err := validateReader(reader, source); err != nil {
		_ = reader.Close()
		return m.fail(source, "degraded", err)
	}
	updated := m.now().UTC()
	if err := os.Rename(tmpPath, filepath.Join(m.directory, source.File)); err != nil {
		_ = reader.Close()
		return m.fail(source, "degraded", err)
	}
	committed = true
	markerPath := filepath.Join(m.directory, source.ID+".last_updated")
	if err := writeMarker(markerPath, updated); err != nil {
		_ = reader.Close()
		return m.fail(source, "degraded", err)
	}
	m.mu.Lock()
	old := m.entries[source.ID].reader
	m.entries[source.ID].reader = reader
	m.entries[source.ID].state = State{ID: source.ID, Status: "ok", Updated: updated}
	m.mu.Unlock()
	if old != nil {
		_ = old.Close()
	}
	return nil
}

func validateReader(reader *maxminddb.Reader, source Source) error {
	metadata := reader.Metadata
	if metadata.DatabaseType != source.DatabaseType {
		return fmt.Errorf("unexpected MMDB database_type %q", metadata.DatabaseType)
	}
	if metadata.BuildEpoch == 0 || uint64(metadata.BuildEpoch) > uint64(time.Now().Add(24*time.Hour).Unix()) {
		return errors.New("MMDB build_epoch is not sane")
	}
	if metadata.NodeCount == 0 || metadata.NodeCount > 1<<31 || metadata.RecordSize < 24 || metadata.RecordSize > 64 {
		return errors.New("MMDB node_count or record_size is not sane")
	}
	var result map[string]any
	if err := reader.Lookup(source.ProbeIP.AsSlice(), &result); err != nil {
		return fmt.Errorf("MMDB public-address lookup failed: %w", err)
	}
	return nil
}

func (m *Manager) Status() []State {
	m.mu.RLock()
	defer m.mu.RUnlock()
	result := make([]State, 0, len(sources))
	for _, source := range sources {
		state := m.entries[source.ID].state
		if state.Status == "ok" && m.now().UTC().Sub(state.Updated) > MaxAge {
			state.Status = "degraded"
			state.LastError = "database is stale"
		}
		result = append(result, state)
	}
	return result
}

func (m *Manager) Checks() map[string]string {
	checks := make(map[string]string, len(sources))
	for _, state := range m.Status() {
		checks[sourceForID(state.ID).HealthKey] = state.Status
	}
	return checks
}

func (m *Manager) State(id string) (State, bool) {
	for _, state := range m.Status() {
		if state.ID == id {
			return state, true
		}
	}
	return State{}, false
}

func (m *Manager) Detail(id string) (Detail, bool) {
	state, ok := m.State(id)
	if !ok {
		return Detail{}, false
	}
	source := sourceForID(id)
	detail := Detail{ID: id, DatabaseType: source.DatabaseType, Status: state.Status, URL: source.URL, LastError: state.LastError}
	if !state.Updated.IsZero() {
		detail.UpdatedAt = state.Updated.UTC().Format(time.RFC3339)
	}
	return detail, true
}

func (m *Manager) LookupCountry(address netip.Addr) (string, bool, error) {
	if !address.IsValid() || !isPublicAddress(address) {
		return "", false, nil
	}
	m.mu.RLock()
	reader := m.entries["country"].reader
	if reader == nil {
		m.mu.RUnlock()
		return "", false, errors.New("GeoIP country database is unavailable")
	}
	var record CountryRecord
	err := reader.Lookup(address.Unmap().AsSlice(), &record)
	m.mu.RUnlock()
	if err != nil {
		_ = m.fail(sourceForID("country"), "degraded", err)
		return "", false, err
	}
	return strings.ToUpper(strings.TrimSpace(record.Country.ISOCode)), true, nil
}

func (m *Manager) LookupASN(address netip.Addr) (ASNRecord, bool, error) {
	var result ASNRecord
	if !address.IsValid() || !isPublicAddress(address) {
		return result, false, nil
	}
	if err := m.lookup("asn", address, &result); err != nil {
		return result, false, err
	}
	return result, true, nil
}

func (m *Manager) LookupCity(address netip.Addr) (CityRecord, bool, error) {
	var result CityRecord
	if !address.IsValid() || !isPublicAddress(address) {
		return result, false, nil
	}
	id := "city_ipv4"
	if address.Is6() {
		id = "city_ipv6"
	}
	if err := m.lookup(id, address, &result); err != nil {
		return result, false, err
	}
	return result, true, nil
}

func (m *Manager) lookup(id string, address netip.Addr, result any) error {
	m.mu.RLock()
	reader := m.entries[id].reader
	if reader == nil {
		m.mu.RUnlock()
		return fmt.Errorf("GeoIP %s database is unavailable", id)
	}
	err := reader.Lookup(address.Unmap().AsSlice(), result)
	m.mu.RUnlock()
	if err != nil {
		_ = m.fail(sourceForID(id), "degraded", err)
	}
	return err
}

func isPublicAddress(address netip.Addr) bool {
	return address.IsValid() && !address.IsPrivate() && !address.IsLoopback() && !address.IsLinkLocalUnicast() && !address.IsLinkLocalMulticast() && !address.IsUnspecified()
}

func (m *Manager) fail(source Source, status string, err error) error {
	m.setFailure(source.ID, status, err)
	day := m.now().UTC().Format("2006-01-02")
	m.mu.Lock()
	shouldLog := m.loggedDay[source.ID] != day
	if shouldLog {
		m.loggedDay[source.ID] = day
	}
	m.mu.Unlock()
	if shouldLog {
		var httpError *sourceHTTPError
		if errors.As(err, &httpError) && (httpError.code == http.StatusNotFound || httpError.code == http.StatusGone) {
			log.Printf("WARN: Data source %s is gone: HTTP %d for %s", source.ID, httpError.code, source.URL)
		} else if errors.As(err, &httpError) && (httpError.code == http.StatusUnauthorized || httpError.code == http.StatusForbidden || httpError.code == http.StatusMethodNotAllowed || httpError.code == http.StatusNotImplemented) {
			log.Printf("WARN: Data source %s configuration failure: HTTP %d for %s", source.ID, httpError.code, source.URL)
		} else {
			log.Printf("WARN: GeoIP source %s update failed: %v for %s", source.ID, err, source.URL)
		}
	}
	return err
}

type sourceHTTPError struct {
	code int
}

func (err *sourceHTTPError) Error() string {
	if err.code == http.StatusNotFound || err.code == http.StatusGone {
		return fmt.Sprintf("source is gone: HTTP %d", err.code)
	}
	if err.code == http.StatusUnauthorized || err.code == http.StatusForbidden || err.code == http.StatusMethodNotAllowed || err.code == http.StatusNotImplemented {
		return fmt.Sprintf("source configuration failure: HTTP %d", err.code)
	}
	return fmt.Sprintf("HTTP status %d", err.code)
}

func (m *Manager) setFailure(id, status string, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	current := m.entries[id].state
	current.ID = id
	current.Status = status
	if err != nil {
		current.LastError = err.Error()
	}
	m.entries[id].state = current
}

func classify(err error) string {
	var networkError net.Error
	if errors.As(err, &networkError) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return "degraded"
	}
	return "degraded"
}

func classifyStatus(status int) string {
	if status == http.StatusNotFound || status == http.StatusGone || status == http.StatusUnauthorized || status == http.StatusForbidden || status == http.StatusMethodNotAllowed || status == http.StatusNotImplemented {
		return "error"
	}
	return "degraded"
}

func readMarker(path string, now time.Time) (time.Time, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return time.Time{}, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return time.Time{}, errors.New("GeoIP freshness marker is not a regular file")
	}
	value, err := os.ReadFile(path)
	if err != nil {
		return time.Time{}, err
	}
	updated, err := time.Parse(time.RFC3339, strings.TrimSpace(string(value)))
	if err != nil || updated.IsZero() || updated.After(now.Add(time.Hour)) {
		return time.Time{}, errors.New("GeoIP freshness marker is invalid")
	}
	return updated.UTC(), nil
}

func writeMarker(path string, updated time.Time) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".geoip-marker-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := fmt.Fprintf(tmp, "%s\n", updated.UTC().Format(time.RFC3339)); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpPath, path)
}

func sourceForID(id string) Source {
	for _, source := range sources {
		if source.ID == id {
			return source
		}
	}
	return Source{HealthKey: "geoip_" + id}
}

func (m *Manager) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	var failures []error
	for _, item := range m.entries {
		if item.reader != nil {
			if err := item.reader.Close(); err != nil {
				failures = append(failures, err)
				item.reader = nil
			}
		}
	}
	return errors.Join(failures...)
}
