package tor

import (
	"context"
	"crypto/ed25519"
	"crypto/sha3"
	"encoding/base32"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

type runtimeCommand struct {
	operation string
	path      string
	response  chan runtimeResult
	rollback  func() error
}

type runtimeResult struct {
	address string
	err     error
}

type siteFile struct {
	name    string
	content []byte
	exists  bool
}

type Runtime struct {
	config     Config
	commands   chan runtimeCommand
	restart    chan struct{}
	mu         sync.RWMutex
	service    *Service
	vanity     *VanitySearch
	lastVanity *VanitySearch
}

func NewRuntime(config Config) *Runtime {
	return &Runtime{config: config, commands: make(chan runtimeCommand), restart: make(chan struct{}, 1)}
}

func (r *Runtime) Run(ctx context.Context, backendHandler http.Handler) {
	var pending *runtimeCommand
	var pendingResult runtimeResult
	retryDelays := []time.Duration{5 * time.Second, 15 * time.Second, 45 * time.Second}
	retries := 0
	for ctx.Err() == nil {
		service, err := Start(ctx, r.config)
		if err != nil {
			r.setService(nil)
			r.notifyState("unavailable", nil, err)
			if pending != nil {
				if pending.rollback != nil {
					if rollbackErr := pending.rollback(); rollbackErr != nil {
						pendingResult.err = fmt.Errorf("tor operation failed and rollback failed: %w", rollbackErr)
					}
				}
				if pendingResult.err == nil {
					pendingResult.err = err
				}
				pending.response <- pendingResult
				pending = nil
			}
			if !waitRuntimeRetry(ctx, retryDelays, &retries, r.restart) {
				return
			}
			continue
		}
		r.setService(service)
		r.notifyState("healthy", service, nil)
		retries = 0
		if pending != nil {
			if pendingResult.address != "" && pendingResult.address != service.OnionAddress() {
				_ = service.Close()
				r.setService(nil)
				if pending.rollback != nil {
					_ = pending.rollback()
				}
				pending.response <- runtimeResult{err: errors.New("tor hostname did not match the imported key address")}
				pending = nil
				continue
			}
			if pendingResult.address == "" {
				pendingResult.address = service.OnionAddress()
			}
			pending.response <- pendingResult
			pending = nil
		}
		backend := &http.Server{Handler: backendHandler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 1 << 20}
		serveDone := make(chan error, 1)
		go func() { serveDone <- backend.Serve(service.BackendListener()) }()
		select {
		case <-ctx.Done():
			stopRuntimeBackend(backend, service)
			r.setService(nil)
			return
		case <-service.done:
			_ = backend.Close()
			_ = service.Close()
			r.setService(nil)
			r.notifyState("unavailable", nil, errors.New("tor process exited"))
			if !waitRuntimeRetry(ctx, retryDelays, &retries, r.restart) {
				return
			}
		case <-r.restart:
			_ = backend.Close()
			_ = service.Close()
			r.setService(nil)
			retries = 0
		case command := <-r.commands:
			_ = backend.Close()
			_ = service.Close()
			r.setService(nil)
			result, rollback, operationErr := r.applyCommand(command)
			if operationErr != nil {
				command.response <- runtimeResult{err: operationErr}
				r.notifyState("unavailable", nil, operationErr)
				continue
			}
			pending = &command
			pending.rollback = rollback
			pendingResult = result
			if rollback != nil {
				pendingResult.err = nil
			}
		case err := <-serveDone:
			_ = backend.Close()
			_ = service.Close()
			r.setService(nil)
			r.notifyState("unavailable", nil, err)
			if err != nil && !errors.Is(err, http.ErrServerClosed) {
				retries++
			}
			if !waitRuntimeRetry(ctx, retryDelays, &retries, r.restart) {
				return
			}
		}
	}
	if pending != nil {
		pending.response <- runtimeResult{err: ctx.Err()}
	}
}

func (r *Runtime) notifyState(state string, service *Service, err error) {
	if r.config.OnState != nil {
		r.config.OnState(state, service, err)
	}
}

func waitRuntimeRetry(ctx context.Context, delays []time.Duration, retries *int, restartRequests ...<-chan struct{}) bool {
	delay := delays[len(delays)-1]
	if *retries < len(delays) {
		delay = delays[*retries]
	}
	*retries++
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	case <-restartRequestChannel(restartRequests):
		return true
	}
}

func restartRequestChannel(channels []<-chan struct{}) <-chan struct{} {
	if len(channels) == 0 {
		return nil
	}
	return channels[0]
}

func stopRuntimeBackend(backend *http.Server, service *Service) {
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = backend.Shutdown(shutdownCtx)
	_ = service.Close()
}

func (r *Runtime) setService(service *Service) {
	r.mu.Lock()
	r.service = service
	r.mu.Unlock()
	if r.config.OnStart != nil {
		r.config.OnStart(service)
	}
}

func (r *Runtime) Service() *Service {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.service
}

func (r *Runtime) command(ctx context.Context, operation, path string) (string, error) {
	response := make(chan runtimeResult, 1)
	command := runtimeCommand{operation: operation, path: path, response: response}
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case r.commands <- command:
	}
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case result := <-response:
		return result.address, result.err
	}
}

func (r *Runtime) Restart(ctx context.Context) (string, error) {
	return r.command(ctx, "restart", "")
}

func (r *Runtime) RequestRestart(ctx context.Context) error {
	if r == nil {
		return errors.New("tor runtime is unavailable")
	}
	if ctx == nil {
		return errors.New("tor restart request context is required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case r.restart <- struct{}{}:
	default:
	}
	return nil
}

func (r *Runtime) Regenerate(ctx context.Context, confirm bool) (string, string, error) {
	if !confirm {
		return "", "", errors.New("confirmation is required")
	}
	previous := ""
	if service := r.Service(); service != nil {
		previous = service.OnionAddress()
	}
	address, err := r.command(ctx, "regenerate", "")
	return address, previous, err
}

func (r *Runtime) ImportKeys(ctx context.Context, path string, confirm bool) (string, error) {
	if !confirm {
		return "", ValidationError{Field: "confirm", Message: "confirmation is required"}
	}
	if !filepath.IsAbs(path) {
		return "", ValidationError{Field: "path", Message: "key directory path must be absolute"}
	}
	if _, err := loadKeySet(path); err != nil {
		return "", ValidationError{Field: "path", Message: err.Error()}
	}
	return r.command(ctx, "import", path)
}

func (r *Runtime) applyCommand(command runtimeCommand) (runtimeResult, func() error, error) {
	if command.operation == "restart" {
		return runtimeResult{}, nil, nil
	}
	files, err := snapshotSite(filepath.Join(r.config.DataDir, "tor", "site"))
	if err != nil {
		return runtimeResult{}, nil, err
	}
	rollback := func() error { return restoreSite(filepath.Join(r.config.DataDir, "tor", "site"), files) }
	switch command.operation {
	case "regenerate":
		for _, file := range files {
			if file.exists {
				if err := os.Remove(filepath.Join(r.config.DataDir, "tor", "site", file.name)); err != nil && !errors.Is(err, os.ErrNotExist) {
					_ = rollback()
					return runtimeResult{}, nil, fmt.Errorf("remove previous Tor key file: %w", err)
				}
			}
		}
		return runtimeResult{}, rollback, nil
	case "import":
		if !filepath.IsAbs(command.path) {
			return runtimeResult{}, nil, ValidationError{Field: "path", Message: "key directory path must be absolute"}
		}
		candidate, err := loadKeySet(command.path)
		if err != nil {
			return runtimeResult{}, nil, err
		}
		if err := writeKeySet(filepath.Join(r.config.DataDir, "tor", "site"), candidate); err != nil {
			_ = rollback()
			return runtimeResult{}, nil, err
		}
		return runtimeResult{address: candidate.address}, rollback, nil
	default:
		return runtimeResult{}, nil, errors.New("unsupported Tor runtime operation")
	}
}

type keySet struct {
	address string
	files   map[string][]byte
}

func loadKeySet(directory string) (keySet, error) {
	if !filepath.IsAbs(directory) {
		return keySet{}, errors.New("key directory path must be absolute")
	}
	info, err := os.Lstat(directory)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return keySet{}, errors.New("key directory is unavailable")
	}
	files := make(map[string][]byte, 3)
	expectedSizes := map[string]int64{
		"hs_ed25519_secret_key": int64(len("== ed25519v1-secret: type0 ==\n") + 64),
		"hs_ed25519_public_key": int64(len("== ed25519v1-public: type0 ==\n") + ed25519.PublicKeySize),
	}
	for _, name := range []string{"hs_ed25519_secret_key", "hs_ed25519_public_key", "hostname"} {
		path := filepath.Join(directory, name)
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return keySet{}, fmt.Errorf("key file %s is unavailable", name)
		}
		if size, hasExactSize := expectedSizes[name]; hasExactSize && info.Size() != size || name == "hostname" && (info.Size() < 62 || info.Size() > 64) {
			return keySet{}, fmt.Errorf("key file %s has an invalid size", name)
		}
		contents, err := os.ReadFile(path)
		if err != nil {
			return keySet{}, fmt.Errorf("read key file %s: %w", name, err)
		}
		files[name] = contents
	}
	address := strings.TrimSpace(string(files["hostname"]))
	if !onionHostnamePattern.MatchString(address) {
		return keySet{}, errors.New("key directory hostname is malformed")
	}
	if err := verifyKeySet(address, files); err != nil {
		return keySet{}, err
	}
	return keySet{address: address, files: files}, nil
}

func verifyKeySet(address string, files map[string][]byte) error {
	secretHeader := []byte("== ed25519v1-secret: type0 ==\n")
	publicHeader := []byte("== ed25519v1-public: type0 ==\n")
	secret := files["hs_ed25519_secret_key"]
	public := files["hs_ed25519_public_key"]
	if len(secret) != len(secretHeader)+64 || string(secret[:len(secretHeader)]) != string(secretHeader) {
		return errors.New("secret key file is malformed")
	}
	if len(public) != len(publicHeader)+ed25519.PublicKeySize || string(public[:len(publicHeader)]) != string(publicHeader) {
		return errors.New("public key file is malformed")
	}
	publicBytes := public[len(publicHeader):]
	if onionAddress(publicBytes) != address {
		return errors.New("key files do not match the hostname")
	}
	return nil
}

func onionAddress(publicKey []byte) string {
	version := byte(3)
	checksumInput := append([]byte(".onion checksum"), publicKey...)
	checksumInput = append(checksumInput, version)
	checksum := sha3.Sum256(checksumInput)
	payload := make([]byte, 0, len(publicKey)+3)
	payload = append(payload, publicKey...)
	payload = append(payload, checksum[0], checksum[1], version)
	return strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(payload)) + ".onion"
}

func writeKeySet(directory string, keys keySet) error {
	if err := os.MkdirAll(directory, 0700); err != nil {
		return fmt.Errorf("create Tor key directory: %w", err)
	}
	info, err := os.Lstat(directory)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("tor key directory is not a regular directory")
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(directory, 0700); err != nil {
			return fmt.Errorf("secure Tor key directory: %w", err)
		}
	}
	for _, name := range []string{"hs_ed25519_secret_key", "hs_ed25519_public_key", "hostname"} {
		if err := writePrivateFile(filepath.Join(directory, name), keys.files[name]); err != nil {
			return err
		}
	}
	return nil
}

func snapshotSite(directory string) ([]siteFile, error) {
	files := make([]siteFile, 0, 3)
	for _, name := range []string{"hs_ed25519_secret_key", "hs_ed25519_public_key", "hostname"} {
		path := filepath.Join(directory, name)
		info, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			files = append(files, siteFile{name: name})
			continue
		}
		if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("tor key file %s is not a regular file", name)
		}
		contents, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read existing Tor key file %s: %w", name, err)
		}
		files = append(files, siteFile{name: name, content: contents, exists: true})
	}
	return files, nil
}

func restoreSite(directory string, files []siteFile) error {
	if err := os.MkdirAll(directory, 0700); err != nil {
		return fmt.Errorf("create Tor key directory for rollback: %w", err)
	}
	for _, file := range files {
		path := filepath.Join(directory, file.name)
		if !file.exists {
			if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("remove new Tor key file during rollback: %w", err)
			}
			continue
		}
		if err := writePrivateFile(path, file.content); err != nil {
			return err
		}
	}
	return nil
}
