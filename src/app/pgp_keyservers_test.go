package app

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type pgpKeyserverRoundTripFunc func(*http.Request) (*http.Response, error)

func (roundTrip pgpKeyserverRoundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return roundTrip(request)
}

func TestSubmitPGPKeyToServerUsesRequiredVKSAndHKPRequests(t *testing.T) {
	fingerprint := "0123456789ABCDEF0123456789ABCDEF01234567"
	vksClient := &http.Client{Transport: pgpKeyserverRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		if request.Method != http.MethodPost || request.URL.String() != "https://keys.openpgp.org/vks/v1/upload" || request.Header.Get("Content-Type") != "application/json" {
			t.Fatalf("VKS request = %s %s, content type %q", request.Method, request.URL, request.Header.Get("Content-Type"))
		}
		body, err := io.ReadAll(request.Body)
		if err != nil || !strings.Contains(string(body), "public-key") {
			t.Fatalf("VKS request body = %q, error = %v", body, err)
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"key_fpr":"0123456789ABCDEF0123456789ABCDEF01234567","status":"published"}`)), Header: make(http.Header)}, nil
	})}
	if err := submitPGPKeyToServer(context.Background(), vksClient, "keys.openpgp.org", []byte("public-key"), fingerprint); err != nil {
		t.Fatalf("submit VKS key: %v", err)
	}

	hkpClient := &http.Client{Transport: pgpKeyserverRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		if request.Method != http.MethodPost || request.URL.String() != "https://keyserver.example.test/pks/add" || request.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
			t.Fatalf("HKP request = %s %s, content type %q", request.Method, request.URL, request.Header.Get("Content-Type"))
		}
		body, err := io.ReadAll(request.Body)
		if err != nil {
			t.Fatal(err)
		}
		values, err := url.ParseQuery(string(body))
		if err != nil || values.Get("keytext") != "public-key" {
			t.Fatalf("HKP request body = %q, values = %#v, error = %v", body, values, err)
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("ok")), Header: make(http.Header)}, nil
	})}
	if err := submitPGPKeyToServer(context.Background(), hkpClient, "keyserver.example.test", []byte("public-key"), fingerprint); err != nil {
		t.Fatalf("submit HKP key: %v", err)
	}
}

func TestPGPKeyserverRetryClassificationAndDelay(t *testing.T) {
	if !isRetryablePGPKeyserverError(pgpKeyserverHTTPError{status: http.StatusTooManyRequests, retryable: true}) || !isRetryablePGPKeyserverError(pgpKeyserverHTTPError{status: http.StatusServiceUnavailable, retryable: true}) {
		t.Fatal("429 and 5xx responses must be retryable")
	}
	if isRetryablePGPKeyserverError(pgpKeyserverHTTPError{status: http.StatusBadRequest}) {
		t.Fatal("ordinary 4xx response must be final")
	}
	for attempt, want := range map[int]time.Duration{1: time.Minute, 2: 2 * time.Minute, 3: 4 * time.Minute, 8: 128 * time.Minute, 20: 6 * time.Hour} {
		if got := pgpKeyserverRetryDelay(attempt); got != want {
			t.Errorf("retry delay after attempt %d = %s, want %s", attempt, got, want)
		}
	}
}

func TestPGPKeyserverStatePersistsPrivatelyAndRejectsUnsafePath(t *testing.T) {
	securityDirectory := t.TempDir()
	state := pgpKeyserverState{
		Fingerprint: "0123456789ABCDEF0123456789ABCDEF01234567",
		Servers:     map[string]pgpKeyserverEntry{"keys.openpgp.org": {Attempts: 2}},
	}
	if err := savePGPKeyserverState(securityDirectory, state); err != nil {
		t.Fatalf("save keyserver state: %v", err)
	}
	path := filepath.Join(securityDirectory, pgpKeyserverStateFile)
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("keyserver state permissions = %o, want 600", info.Mode().Perm())
	}
	loaded, err := loadPGPKeyserverState(securityDirectory)
	if err != nil || loaded.Fingerprint != state.Fingerprint || loaded.Servers["keys.openpgp.org"].Attempts != 2 {
		t.Fatalf("loaded keyserver state = %#v, error = %v", loaded, err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(securityDirectory, "target"), path); err != nil {
		t.Fatal(err)
	}
	if _, err := loadPGPKeyserverState(securityDirectory); err == nil {
		t.Fatal("keyserver state accepted a symlink")
	}
}
