package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/apimgr/dict/src/common/i18n"
	"github.com/apimgr/dict/src/common/securitypgp"
	"github.com/apimgr/dict/src/config"
	"github.com/apimgr/dict/src/database"
)

const (
	pgpKeyserverStateFile      = "keyservers.state"
	pgpKeyserverMaxAttempts    = 8
	pgpKeyserverMaxBackoff     = 6 * time.Hour
	pgpKeyserverRequestTimeout = 15 * time.Second
	pgpKeyserverMaxStateSize   = 1 << 20
)

type pgpKeyserverState struct {
	Fingerprint string                       `json:"fingerprint"`
	Servers     map[string]pgpKeyserverEntry `json:"servers"`
}

type pgpKeyserverEntry struct {
	Attempts    int        `json:"attempts"`
	NextAttempt *time.Time `json:"next_attempt,omitempty"`
	PublishedAt *time.Time `json:"published_at,omitempty"`
	Final       bool       `json:"final,omitempty"`
	LastError   string     `json:"last_error,omitempty"`
}

type pgpKeyserverResponse struct {
	Fingerprint string `json:"key_fpr"`
	Status      string `json:"status"`
}

func publishSecurityPGPKeyservers(ctx context.Context, store *database.Store, configDirectory string, settings config.Values, output io.Writer, force bool) error {
	if store == nil || strings.TrimSpace(configDirectory) == "" {
		return errors.New("PGP keyserver publishing requires the configured database and configuration directory")
	}
	hosts := settings.Strings("web.security.keyservers", []string{"keys.openpgp.org"})
	if len(hosts) == 0 {
		return nil
	}
	for _, host := range hosts {
		if !validPGPKeyserverHost(strings.ToLower(strings.TrimSpace(host))) {
			return errors.New("configured security PGP keyserver host is invalid")
		}
	}
	language := settings.String("i18n.default_language", "en")
	securityDirectory := filepath.Join(configDirectory, "security")
	if _, err := os.Lstat(securityDirectory); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return fmt.Errorf("inspect security directory for PGP publication: %w", err)
	}
	lockPath, err := filepath.Abs(filepath.Join(securityDirectory, "pgp.lock"))
	if err != nil {
		return fmt.Errorf("resolve PGP keyserver lock path: %w", err)
	}
	unlock, err := securitypgp.Acquire(ctx, lockPath)
	if err != nil {
		return err
	}
	defer func() { _ = unlock() }()
	status, err := store.PGPKeyStatus(ctx)
	if err != nil {
		return err
	}
	if !status.Exists || status.Revoked {
		return nil
	}
	publicPath := filepath.Join(securityDirectory, "pgp.pub.asc")
	publicKey, err := readBoundedPrivatePGPFile(publicPath, 1<<20)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("read public security PGP key for publication: %w", err)
	}
	entity, err := parsePublicSecurityPGPKey(publicKey)
	if err != nil {
		return fmt.Errorf("parse public security PGP key for publication: %w", err)
	}
	fingerprint := fmt.Sprintf("%X", entity.PrimaryKey.Fingerprint)
	if fingerprint != status.Fingerprint {
		return errors.New("public security PGP key does not match database metadata")
	}
	state, err := loadPGPKeyserverState(securityDirectory)
	if err != nil {
		return err
	}
	if state.Fingerprint != fingerprint {
		state = pgpKeyserverState{Fingerprint: fingerprint, Servers: make(map[string]pgpKeyserverEntry)}
	}
	if state.Servers == nil {
		state.Servers = make(map[string]pgpKeyserverEntry)
	}
	published, err := store.PGPKeyserverPublished(ctx)
	if err != nil {
		return err
	}
	for _, entry := range published {
		if entry.Host != "" {
			previous := state.Servers[entry.Host]
			previous.PublishedAt = &entry.PublishedAt
			previous.NextAttempt = nil
			previous.Final = false
			state.Servers[entry.Host] = previous
		}
	}
	client := newPGPKeyserverHTTPClient()
	var publishErrs []error
	for _, host := range uniquePGPKeyserverHosts(hosts) {
		entry := state.Servers[host]
		if entry.PublishedAt != nil || entry.Final || entry.Attempts >= pgpKeyserverMaxAttempts {
			continue
		}
		if !force && entry.NextAttempt != nil && time.Now().Before(*entry.NextAttempt) {
			continue
		}
		if entry.Attempts == 0 || entry.NextAttempt == nil || !time.Now().Before(*entry.NextAttempt) || force {
			entry.Attempts++
			entry.NextAttempt = nil
			entry.LastError = ""
			state.Servers[host] = entry
			if err := savePGPKeyserverState(securityDirectory, state); err != nil {
				return err
			}
		}
		attemptContext, cancel := context.WithTimeout(ctx, pgpKeyserverRequestTimeout)
		publishErr := submitPGPKeyToServer(attemptContext, client, host, publicKey, fingerprint)
		cancel()
		attemptedAt := time.Now().UTC().Truncate(time.Second)
		if publishErr == nil {
			entry.PublishedAt = &attemptedAt
			entry.NextAttempt = nil
			entry.LastError = ""
			state.Servers[host] = entry
			if err := store.RecordPGPKeyserverPublished(ctx, fingerprint, host, attemptedAt); err != nil {
				return fmt.Errorf("record successful PGP keyserver publication: %w", err)
			}
			if err := savePGPKeyserverState(securityDirectory, state); err != nil {
				return err
			}
			if output != nil {
				message := strings.ReplaceAll(i18n.Text(language, "maintenance.pgp.keyserver.published"), "{host}", host)
				if _, err := fmt.Fprintln(output, message); err != nil {
					return err
				}
			}
			continue
		}
		entry.LastError = sanitizePGPKeyserverError(publishErr.Error())
		if isRetryablePGPKeyserverError(publishErr) && entry.Attempts < pgpKeyserverMaxAttempts {
			entry.NextAttempt = timePtr(attemptedAt.Add(pgpKeyserverRetryDelay(entry.Attempts)))
		} else {
			entry.Final = true
		}
		state.Servers[host] = entry
		if err := savePGPKeyserverState(securityDirectory, state); err != nil {
			return errors.Join(publishErr, err)
		}
		if entry.Final {
			log.Printf("WARN: security PGP keyserver %s rejected publication: %s", host, entry.LastError)
		} else {
			log.Printf("WARN: security PGP keyserver %s publication failed; retry scheduled: %s", host, entry.LastError)
		}
		publishErrs = append(publishErrs, fmt.Errorf("%s: %w", host, publishErr))
	}
	if output != nil && len(publishErrs) == 0 {
		if _, err := fmt.Fprintln(output, i18n.Text(language, "maintenance.pgp.keyserver.current")); err != nil {
			return err
		}
	}
	return errors.Join(publishErrs...)
}

func newPGPKeyserverHTTPClient() *http.Client {
	return &http.Client{
		Timeout: pgpKeyserverRequestTimeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func submitPGPKeyToServer(ctx context.Context, client *http.Client, host string, publicKey []byte, fingerprint string) error {
	if client == nil || !validPGPKeyserverHost(host) {
		return errors.New("PGP keyserver host is invalid")
	}
	var request *http.Request
	var err error
	if host == "keys.openpgp.org" {
		payload, marshalErr := json.Marshal(map[string]string{"keytext": string(publicKey)})
		if marshalErr != nil {
			return marshalErr
		}
		request, err = http.NewRequestWithContext(ctx, http.MethodPost, "https://keys.openpgp.org/vks/v1/upload", strings.NewReader(string(payload)))
		if err == nil {
			request.Header.Set("Content-Type", "application/json")
		}
	} else {
		form := url.Values{"keytext": {string(publicKey)}}
		request, err = http.NewRequestWithContext(ctx, http.MethodPost, "https://"+host+"/pks/add", strings.NewReader(form.Encode()))
		if err == nil {
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
	}
	if err != nil {
		return err
	}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode == http.StatusTooManyRequests || response.StatusCode >= 500 {
		return pgpKeyserverHTTPError{status: response.StatusCode, retryable: true}
	}
	if response.StatusCode >= 400 || response.StatusCode >= 300 {
		return pgpKeyserverHTTPError{status: response.StatusCode}
	}
	if response.StatusCode != http.StatusOK {
		return pgpKeyserverHTTPError{status: response.StatusCode}
	}
	if host == "keys.openpgp.org" {
		var result pgpKeyserverResponse
		if err := json.NewDecoder(io.LimitReader(response.Body, 64<<10)).Decode(&result); err != nil {
			return fmt.Errorf("keyserver returned invalid response: %w", err)
		}
		if !strings.EqualFold(strings.ReplaceAll(result.Fingerprint, " ", ""), fingerprint) || strings.TrimSpace(result.Status) == "" {
			return errors.New("keyserver returned a mismatched fingerprint or empty status")
		}
	}
	return nil
}

type pgpKeyserverHTTPError struct {
	status    int
	retryable bool
}

func (err pgpKeyserverHTTPError) Error() string {
	return fmt.Sprintf("keyserver returned HTTP %d", err.status)
}

func isRetryablePGPKeyserverError(err error) bool {
	var responseError pgpKeyserverHTTPError
	if errors.As(err, &responseError) {
		return responseError.retryable
	}
	var networkError net.Error
	return errors.Is(err, context.DeadlineExceeded) || errors.As(err, &networkError)
}

func pgpKeyserverRetryDelay(attempt int) time.Duration {
	if attempt < 1 {
		attempt = 1
	}
	delay := time.Minute
	for index := 1; index < attempt && delay < pgpKeyserverMaxBackoff; index++ {
		delay *= 2
	}
	if delay > pgpKeyserverMaxBackoff {
		return pgpKeyserverMaxBackoff
	}
	return delay
}

func uniquePGPKeyserverHosts(hosts []string) []string {
	seen := make(map[string]struct{}, len(hosts))
	result := make([]string, 0, len(hosts))
	for _, host := range hosts {
		host = strings.ToLower(strings.TrimSpace(host))
		if !validPGPKeyserverHost(host) {
			continue
		}
		if _, found := seen[host]; found {
			continue
		}
		seen[host] = struct{}{}
		result = append(result, host)
	}
	return result
}

func validPGPKeyserverHost(host string) bool {
	if host == "" || strings.ContainsAny(host, "/:@?#\\") || strings.Contains(host, "..") {
		return false
	}
	for _, character := range host {
		if (character < 'a' || character > 'z') && (character < '0' || character > '9') && character != '-' && character != '.' {
			return false
		}
	}
	return true
}

func loadPGPKeyserverState(securityDirectory string) (pgpKeyserverState, error) {
	path := filepath.Join(securityDirectory, pgpKeyserverStateFile)
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return pgpKeyserverState{Servers: make(map[string]pgpKeyserverEntry)}, nil
	}
	if err != nil {
		return pgpKeyserverState{}, fmt.Errorf("inspect PGP keyserver state: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() > pgpKeyserverMaxStateSize {
		return pgpKeyserverState{}, errors.New("PGP keyserver state is not a bounded regular file")
	}
	if info.Mode().Perm()&0077 != 0 {
		if err := os.Chmod(path, 0600); err != nil {
			return pgpKeyserverState{}, fmt.Errorf("secure PGP keyserver state: %w", err)
		}
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		return pgpKeyserverState{}, fmt.Errorf("read PGP keyserver state: %w", err)
	}
	var state pgpKeyserverState
	if err := json.Unmarshal(contents, &state); err != nil {
		return pgpKeyserverState{}, fmt.Errorf("parse PGP keyserver state: %w", err)
	}
	if state.Servers == nil {
		state.Servers = make(map[string]pgpKeyserverEntry)
	}
	for host, entry := range state.Servers {
		if !validPGPKeyserverHost(host) || entry.Attempts < 0 || entry.Attempts > pgpKeyserverMaxAttempts {
			return pgpKeyserverState{}, errors.New("PGP keyserver state contains invalid entries")
		}
	}
	return state, nil
}

func savePGPKeyserverState(securityDirectory string, state pgpKeyserverState) error {
	path := filepath.Join(securityDirectory, pgpKeyserverStateFile)
	if err := ensurePGPStatePath(path); err != nil {
		return err
	}
	contents, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return fmt.Errorf("encode PGP keyserver state: %w", err)
	}
	contents = append(contents, '\n')
	temporary, err := os.CreateTemp(securityDirectory, ".keyservers.state-*")
	if err != nil {
		return fmt.Errorf("create PGP keyserver state staging file: %w", err)
	}
	defer func() { _ = os.Remove(temporary.Name()) }()
	if err := temporary.Chmod(0600); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("secure PGP keyserver state: %w", err)
	}
	if _, err := temporary.Write(contents); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("write PGP keyserver state: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("sync PGP keyserver state: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close PGP keyserver state: %w", err)
	}
	if err := os.Rename(temporary.Name(), path); err != nil {
		return fmt.Errorf("install PGP keyserver state: %w", err)
	}
	return nil
}

func ensurePGPStatePath(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect PGP keyserver state path: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("PGP keyserver state path is not a regular file")
	}
	return nil
}

func retrySecurityPGPKeyserverPublications(ctx context.Context, store *database.Store, configDirectory string, settings config.Values) error {
	return publishSecurityPGPKeyservers(ctx, store, configDirectory, settings, nil, false)
}

func sanitizePGPKeyserverError(value string) string {
	value = strings.TrimSpace(value)
	if len(value) > 256 {
		value = value[:256]
	}
	return value
}

func timePtr(value time.Time) *time.Time {
	return &value
}
