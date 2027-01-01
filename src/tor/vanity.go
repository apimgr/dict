package tor

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha512"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type VanityStatus struct {
	State          string   `json:"state"`
	Prefix         string   `json:"prefix,omitempty"`
	Workers        int      `json:"workers,omitempty"`
	Attempts       uint64   `json:"attempts,omitempty"`
	Rate           float64  `json:"rate,omitempty"`
	ElapsedSeconds float64  `json:"elapsed_seconds,omitempty"`
	Candidates     []string `json:"candidates,omitempty"`
}

type VanitySearch struct {
	prefix     string
	workers    int
	started    time.Time
	cancel     context.CancelFunc
	attempts   atomic.Uint64
	mu         sync.RWMutex
	candidates []string
	found      bool
}

func (r *Runtime) StartVanity(prefix string, workers int) (VanityStatus, error) {
	prefix = strings.TrimSpace(prefix)
	if len(prefix) < 1 || len(prefix) > 6 {
		return VanityStatus{}, ValidationError{Field: "prefix", Message: "prefix must contain 1 to 6 base32 characters"}
	}
	for _, char := range prefix {
		if (char < 'a' || char > 'z') && (char < '2' || char > '7') {
			return VanityStatus{}, ValidationError{Field: "prefix", Message: "prefix must contain only lowercase base32 characters"}
		}
	}
	maxWorkers := runtime.NumCPU()
	if workers == 0 {
		workers = maxWorkers - 1
		if workers < 1 {
			workers = 1
		}
	}
	if workers < 1 || workers > maxWorkers {
		return VanityStatus{}, ValidationError{Field: "workers", Message: "workers must be between 1 and the logical CPU count"}
	}
	r.mu.Lock()
	if r.vanity != nil {
		running := r.vanity
		r.mu.Unlock()
		return VanityStatus{Prefix: running.prefix}, fmt.Errorf("vanity search for %s is already running", running.prefix)
	}
	ctx, cancel := context.WithCancel(context.Background())
	search := &VanitySearch{prefix: prefix, workers: workers, started: time.Now(), cancel: cancel}
	r.vanity = search
	r.mu.Unlock()
	status := VanityStatus{State: "running", Prefix: prefix, Workers: workers}
	go r.runVanity(ctx, search)
	return status, nil
}

func (r *Runtime) StopVanity() (bool, []string) {
	r.mu.Lock()
	search := r.vanity
	if search != nil {
		search.cancel()
	}
	r.mu.Unlock()
	return search != nil, r.candidateAddresses()
}

func (r *Runtime) VanityStatus() VanityStatus {
	r.mu.RLock()
	search := r.vanity
	state := "running"
	if search == nil {
		search = r.lastVanity
		state = "found"
	}
	r.mu.RUnlock()
	if search == nil {
		candidates := r.candidateAddresses()
		if len(candidates) == 0 {
			return VanityStatus{State: "idle"}
		}
		return VanityStatus{State: "found", Candidates: candidates}
	}
	attempts := search.attempts.Load()
	elapsed := time.Since(search.started).Seconds()
	status := VanityStatus{State: state, Prefix: search.prefix, Workers: search.workers, Attempts: attempts, ElapsedSeconds: elapsed, Candidates: r.candidateAddresses()}
	if elapsed > 0 {
		status.Rate = float64(attempts) / elapsed
	}
	return status
}

func (r *Runtime) ApplyVanity(ctx context.Context, address string, confirm bool) (string, error) {
	if !confirm {
		return "", ValidationError{Field: "confirm", Message: "confirmation is required"}
	}
	candidates := r.candidateAddresses()
	matched := make([]string, 0, len(candidates))
	for _, candidate := range candidates {
		if address == "" || strings.HasPrefix(candidate, address) {
			matched = append(matched, candidate)
		}
	}
	if len(matched) == 0 {
		return "", ValidationError{Field: "address", Message: "no vanity candidate matches the address"}
	}
	if len(matched) > 1 {
		return "", fmt.Errorf("ambiguous vanity candidate prefix: %s", strings.Join(matched, ","))
	}
	path := filepath.Join(r.config.DataDir, "tor", "vanity", matched[0])
	result, err := r.command(ctx, "import", path)
	if err != nil {
		return "", err
	}
	if err := os.RemoveAll(path); err != nil {
		return "", fmt.Errorf("remove applied vanity candidate: %w", err)
	}
	return result, nil
}

func (r *Runtime) runVanity(ctx context.Context, search *VanitySearch) {
	var workers sync.WaitGroup
	for range search.workers {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for ctx.Err() == nil {
				public, private, err := ed25519.GenerateKey(rand.Reader)
				if err != nil {
					return
				}
				search.attempts.Add(1)
				address := onionAddress(public)
				if !strings.HasPrefix(address, search.prefix) {
					continue
				}
				keys := keySet{address: address, files: map[string][]byte{
					"hs_ed25519_secret_key": append([]byte("== ed25519v1-secret: type0 ==\n"), expandedEd25519Secret(private[:ed25519.SeedSize])...),
					"hs_ed25519_public_key": append([]byte("== ed25519v1-public: type0 ==\n"), public...),
					"hostname":              []byte(address + "\n"),
				}}
				if err := writeCandidate(filepath.Join(r.config.DataDir, "tor", "vanity"), keys); err != nil {
					return
				}
				search.mu.Lock()
				search.candidates = append(search.candidates, address)
				search.found = true
				search.mu.Unlock()
				search.cancel()
				return
			}
		}()
	}
	workers.Wait()
	r.mu.Lock()
	if r.vanity == search {
		r.vanity = nil
		search.mu.RLock()
		found := search.found
		search.mu.RUnlock()
		if found {
			r.lastVanity = search
		}
	}
	r.mu.Unlock()
}

func expandedEd25519Secret(seed []byte) []byte {
	expanded := sha512.Sum512(seed)
	expanded[0] &= 248
	expanded[31] &= 63
	expanded[31] |= 64
	return expanded[:]
}

func writeCandidate(root string, keys keySet) error {
	if err := os.MkdirAll(root, 0700); err != nil {
		return err
	}
	temp, err := os.MkdirTemp(root, ".candidate-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(temp) }()
	if err := writeKeySet(temp, keys); err != nil {
		return err
	}
	target := filepath.Join(root, keys.address)
	if _, err := os.Lstat(target); err == nil {
		return errors.New("vanity candidate already exists")
	}
	return os.Rename(temp, target)
}

func (r *Runtime) candidateAddresses() []string {
	root := filepath.Join(r.config.DataDir, "tor", "vanity")
	entries, err := os.ReadDir(root)
	if err != nil {
		return []string{}
	}
	addresses := make([]string, 0, len(entries))
	for _, entry := range entries {
		if !entry.IsDir() || !onionHostnamePattern.MatchString(entry.Name()) {
			continue
		}
		if _, err := loadKeySet(filepath.Join(root, entry.Name())); err == nil {
			addresses = append(addresses, entry.Name())
		}
	}
	return addresses
}
