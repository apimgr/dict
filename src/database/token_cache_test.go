package database

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/apimgr/dict/src/cache"
)

type ownerTokenCacheProbe struct {
	backend   cache.Backend
	mu        sync.Mutex
	getKeys   []string
	setKeys   []string
	delKeys   []string
	getErr    error
	setErr    error
	deleteErr error
	setHook   func(string)
}

func (probe *ownerTokenCacheProbe) Set(ctx context.Context, key, value string, ttl time.Duration) error {
	probe.mu.Lock()
	probe.setKeys = append(probe.setKeys, key)
	err := probe.setErr
	hook := probe.setHook
	probe.mu.Unlock()
	if err != nil {
		return err
	}
	if err := probe.backend.Set(ctx, key, value, ttl); err != nil {
		return err
	}
	if hook != nil {
		hook(key)
	}
	return nil
}

func (probe *ownerTokenCacheProbe) Get(ctx context.Context, key string) (string, error) {
	probe.mu.Lock()
	probe.getKeys = append(probe.getKeys, key)
	err := probe.getErr
	probe.mu.Unlock()
	if err != nil {
		return "", err
	}
	return probe.backend.Get(ctx, key)
}

func (probe *ownerTokenCacheProbe) Delete(ctx context.Context, key string) error {
	probe.mu.Lock()
	probe.delKeys = append(probe.delKeys, key)
	err := probe.deleteErr
	probe.mu.Unlock()
	if err != nil {
		return err
	}
	return probe.backend.Delete(ctx, key)
}

func (probe *ownerTokenCacheProbe) Close() error { return probe.backend.Close() }

func (probe *ownerTokenCacheProbe) resetReads() {
	probe.mu.Lock()
	probe.getKeys = nil
	probe.mu.Unlock()
}

func (probe *ownerTokenCacheProbe) reads() []string {
	probe.mu.Lock()
	defer probe.mu.Unlock()
	return append([]string(nil), probe.getKeys...)
}

func (probe *ownerTokenCacheProbe) writes() []string {
	probe.mu.Lock()
	defer probe.mu.Unlock()
	return append([]string(nil), probe.setKeys...)
}

func (probe *ownerTokenCacheProbe) deletes() []string {
	probe.mu.Lock()
	defer probe.mu.Unlock()
	return append([]string(nil), probe.delKeys...)
}

func newOwnerTokenCacheProbe(t *testing.T) *ownerTokenCacheProbe {
	t.Helper()
	backend, err := cache.New(cache.Settings{Type: "memory", TTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	probe := &ownerTokenCacheProbe{backend: backend}
	t.Cleanup(func() {
		if err := probe.Close(); err != nil {
			t.Errorf("close owner-token cache: %v", err)
		}
	})
	return probe
}

func newOwnerTokenCacheStore(t *testing.T) *Store {
	t.Helper()
	store, err := OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	return store
}

func TestOwnerTokenCacheUsesHashKeyAndServesValidatedHit(t *testing.T) {
	ctx := context.Background()
	store := newOwnerTokenCacheStore(t)
	probe := newOwnerTokenCacheProbe(t)
	store.SetOwnerTokenCache(probe, "dict:")
	issued, err := store.CreateOwnerToken(ctx, []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.ValidateOwnerToken(ctx, issued.Value); err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256([]byte(issued.Value))
	expectedKey := "dict:owner-token:v1:" + hex.EncodeToString(hash[:])
	probe.resetReads()
	if err := store.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE api_tokens SET token_last4 = 'CACH' WHERE id = ?`, issued.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	token, err := store.ValidateOwnerToken(ctx, issued.Value)
	if err != nil || token.Last4 != issued.Last4 {
		t.Fatalf("cached token lookup = %#v, %v", token, err)
	}
	reads := probe.reads()
	writes := probe.writes()
	keys := append(reads, writes...)
	foundCacheKey := false
	for _, key := range keys {
		if key == expectedKey {
			foundCacheKey = true
		}
		if strings.Contains(key, issued.Value) {
			t.Fatalf("raw owner token appeared in cache key %q", key)
		}
	}
	if !foundCacheKey {
		t.Fatalf("owner-token cache key %q missing from cache operations: %#v", expectedKey, keys)
	}
}

func TestOwnerTokenCacheMalformedValueFallsBackToDatabase(t *testing.T) {
	ctx := context.Background()
	store := newOwnerTokenCacheStore(t)
	probe := newOwnerTokenCacheProbe(t)
	store.SetOwnerTokenCache(probe, "dict:")
	issued, err := store.CreateOwnerToken(ctx, []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256([]byte(issued.Value))
	cacheKey := ownerTokenCacheKey("dict:", hex.EncodeToString(hash[:]))
	if err := probe.backend.Set(ctx, cacheKey, `{"broken":`, time.Minute); err != nil {
		t.Fatal(err)
	}
	if token, err := store.ValidateOwnerToken(ctx, issued.Value); err != nil || token.OwnerID != issued.OwnerID {
		t.Fatalf("malformed cache value did not fall back to database: %#v, %v", token, err)
	}
	if len(probe.deletes()) != 1 || probe.deletes()[0] != cacheKey {
		t.Fatalf("malformed cache key was not removed: %v", probe.deletes())
	}
}

func TestOwnerTokenCacheRejectsExpiredCachedValueAndFallsBackToDatabase(t *testing.T) {
	ctx := context.Background()
	store := newOwnerTokenCacheStore(t)
	probe := newOwnerTokenCacheProbe(t)
	store.SetOwnerTokenCache(probe, "dict:")
	issued, err := store.CreateOwnerToken(ctx, []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.ValidateOwnerToken(ctx, issued.Value); err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256([]byte(issued.Value))
	cacheKey := ownerTokenCacheKey("dict:", hex.EncodeToString(hash[:]))
	value := OwnerToken{ID: issued.ID, OwnerID: issued.OwnerID, Kind: "primary", Scope: "global", Last4: issued.Last4, ExpiresAt: sql.NullInt64{Int64: time.Now().Add(-time.Second).Unix(), Valid: true}}
	payload, err := json.Marshal(cachedOwnerToken{Version: 1, TokenHash: hex.EncodeToString(hash[:]), Token: value})
	if err != nil {
		t.Fatal(err)
	}
	if err := probe.backend.Set(ctx, cacheKey, string(payload), time.Minute); err != nil {
		t.Fatal(err)
	}
	probe.resetReads()
	if _, err := store.ValidateOwnerToken(ctx, issued.Value); err != nil {
		t.Fatalf("valid database token failed after expired cache entry: %v", err)
	}
	cacheReads := 0
	for _, key := range probe.reads() {
		if key == cacheKey {
			cacheReads++
		}
	}
	if cacheReads != 1 || len(probe.deletes()) == 0 {
		t.Fatalf("expired cache entry was not read and deleted: reads=%v deletes=%v", probe.reads(), probe.deletes())
	}
}

func TestOwnerTokenCacheInvalidatesOnRotateUpdateRevokeAndMerge(t *testing.T) {
	ctx := context.Background()
	key := []byte("0123456789abcdef0123456789abcdef")
	store := newOwnerTokenCacheStore(t)
	probe := newOwnerTokenCacheProbe(t)
	store.SetOwnerTokenCache(probe, "dict:")
	primary, err := store.CreateOwnerToken(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.ValidateOwnerToken(ctx, primary.Value); err != nil {
		t.Fatal(err)
	}
	rotated, err := store.RotateOwnerToken(ctx, primary.OwnerID, primary.ID, key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.ValidateOwnerToken(ctx, primary.Value); !errors.Is(err, ErrInvalidOwnerToken) {
		t.Fatalf("rotated token remained valid: %v", err)
	}
	if _, err := store.ValidateOwnerToken(ctx, rotated.Value); err != nil {
		t.Fatalf("new rotated token failed: %v", err)
	}
	linked, err := store.CreateLinkedOwnerToken(ctx, primary.OwnerID, "cache-test", "read", nil, 5, key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.ValidateOwnerToken(ctx, linked.Value); err != nil {
		t.Fatal(err)
	}
	newName := "renamed"
	if err := store.UpdateLinkedOwnerToken(ctx, primary.OwnerID, linked.ID, &newName, nil, false); err != nil {
		t.Fatal(err)
	}
	updated, err := store.ValidateOwnerToken(ctx, linked.Value)
	if err != nil || updated.Name != newName {
		t.Fatalf("renamed linked token cache result = %#v, %v", updated, err)
	}
	if err := store.RevokeLinkedOwnerToken(ctx, primary.OwnerID, linked.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ValidateOwnerToken(ctx, linked.Value); !errors.Is(err, ErrInvalidOwnerToken) {
		t.Fatalf("revoked linked token remained valid: %v", err)
	}
	expiring, err := store.CreateLinkedOwnerToken(ctx, primary.OwnerID, "expiry-test", "read", nil, 5, key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.ValidateOwnerToken(ctx, expiring.Value); err != nil {
		t.Fatal(err)
	}
	expiredAt := time.Now().Add(-time.Second).Unix()
	if err := store.UpdateLinkedOwnerToken(ctx, primary.OwnerID, expiring.ID, nil, &expiredAt, true); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ValidateOwnerToken(ctx, expiring.Value); !errors.Is(err, ErrInvalidOwnerToken) {
		t.Fatalf("expired linked token remained valid after expiry update: %v", err)
	}
	destination, err := store.CreateOwnerToken(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	source, err := store.CreateOwnerToken(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.ValidateOwnerToken(ctx, source.Value); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.MergeOwner(ctx, source.OwnerID, destination.OwnerID, "2026-12-25", destination.Prefix, "192.0.2.2", 10); err != nil {
		t.Fatal(err)
	}
	token, err := store.ValidateOwnerToken(ctx, source.Value)
	if err != nil || token.OwnerID != destination.OwnerID || token.Kind != "linked" {
		t.Fatalf("merged token lookup = %#v, %v", token, err)
	}
	if len(probe.deletes()) < 4 {
		t.Fatalf("token mutations did not invalidate expected cache entries: %v", probe.deletes())
	}
	if _, err := store.ValidateOwnerToken(ctx, destination.Value); err != nil {
		t.Fatal(err)
	}
	if _, err := store.RevokeOwner(ctx, destination.OwnerID, "192.0.2.2", "test", "owner"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ValidateOwnerToken(ctx, destination.Value); !errors.Is(err, ErrInvalidOwnerToken) {
		t.Fatalf("revoked owner token remained valid: %v", err)
	}
}

func TestOwnerTokenCacheInvalidatesWhenIdleOwnerIsPurged(t *testing.T) {
	ctx := context.Background()
	store := newOwnerTokenCacheStore(t)
	probe := newOwnerTokenCacheProbe(t)
	store.SetOwnerTokenCache(probe, "dict:")
	issued, err := store.CreateOwnerToken(ctx, []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.ValidateOwnerToken(ctx, issued.Value); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-48 * time.Hour).Unix()
	if err := store.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE api_tokens SET last_used_at = ? WHERE id = ?`, old, issued.ID); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `UPDATE owners SET last_seen_at = ? WHERE id = ?`, old, issued.OwnerID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CleanupTokenState(ctx, time.Now().Unix(), 24*60*60); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ValidateOwnerToken(ctx, issued.Value); !errors.Is(err, ErrInvalidOwnerToken) {
		t.Fatalf("purged owner token remained valid: %v", err)
	}
}

func TestOwnerTokenCacheBackendErrorsFallBackToDatabase(t *testing.T) {
	ctx := context.Background()
	store := newOwnerTokenCacheStore(t)
	probe := newOwnerTokenCacheProbe(t)
	store.SetOwnerTokenCache(probe, "dict:")
	issued, err := store.CreateOwnerToken(ctx, []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	probe.getErr = errors.New("cache unavailable")
	probe.setErr = errors.New("cache unavailable")
	token, err := store.ValidateOwnerToken(ctx, issued.Value)
	if err != nil || token.OwnerID != issued.OwnerID {
		t.Fatalf("cache error prevented database fallback: %#v, %v", token, err)
	}
	probe.getErr = nil
	probe.setErr = nil
	if _, err := store.ValidateOwnerToken(ctx, issued.Value); err != nil {
		t.Fatalf("valid token failed after cache recovery: %v", err)
	}
}

func TestOwnerTokenCacheMutationBarrierFailsClosedOnDeleteError(t *testing.T) {
	ctx := context.Background()
	store := newOwnerTokenCacheStore(t)
	probe := newOwnerTokenCacheProbe(t)
	store.SetOwnerTokenCache(probe, "dict:")
	issued, err := store.CreateOwnerToken(ctx, []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.ValidateOwnerToken(ctx, issued.Value); err != nil {
		t.Fatal(err)
	}
	probe.deleteErr = errors.New("cache delete failed")
	rotated, err := store.RotateOwnerToken(ctx, issued.OwnerID, issued.ID, []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatalf("rotation failed despite mutation barrier: %v", err)
	}
	if _, err := store.ValidateOwnerToken(ctx, issued.Value); !errors.Is(err, ErrInvalidOwnerToken) {
		t.Fatalf("stale cached token was accepted after delete failure: %v", err)
	}
	probe.deleteErr = nil
	if _, err := store.ValidateOwnerToken(ctx, rotated.Value); err != nil {
		t.Fatalf("rotated token failed after cache delete recovery: %v", err)
	}
}

func TestOwnerTokenMutationDoesNotCommitWhenBarrierCannotBeStored(t *testing.T) {
	ctx := context.Background()
	store := newOwnerTokenCacheStore(t)
	probe := newOwnerTokenCacheProbe(t)
	store.SetOwnerTokenCache(probe, "dict:")
	issued, err := store.CreateOwnerToken(ctx, []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.ValidateOwnerToken(ctx, issued.Value); err != nil {
		t.Fatal(err)
	}
	probe.setErr = errors.New("cache write failed")
	if _, err := store.RotateOwnerToken(ctx, issued.OwnerID, issued.ID, []byte("0123456789abcdef0123456789abcdef")); err == nil {
		t.Fatal("rotation committed without a cache mutation barrier")
	}
	probe.setErr = nil
	if _, err := store.ValidateOwnerToken(ctx, issued.Value); err != nil {
		t.Fatalf("failed rotation invalidated the original token: %v", err)
	}
}

func TestOwnerWideMutationBarrierBlocksLinkedTokenCreation(t *testing.T) {
	ctx := context.Background()
	key := []byte("0123456789abcdef0123456789abcdef")
	for _, operation := range []string{"revoke", "merge"} {
		t.Run(operation, func(t *testing.T) {
			store := newOwnerTokenCacheStore(t)
			probe := newOwnerTokenCacheProbe(t)
			store.SetOwnerTokenCache(probe, "dict:")
			owner, err := store.CreateOwnerToken(ctx, key)
			if err != nil {
				t.Fatal(err)
			}
			var destination IssuedOwnerToken
			if operation == "merge" {
				if destination, err = store.CreateOwnerToken(ctx, key); err != nil {
					t.Fatal(err)
				}
			}
			var createErr error
			probe.mu.Lock()
			probe.setHook = func(cacheKey string) {
				if cacheKey != ownerMutationKey("dict:", owner.OwnerID) {
					return
				}
				probe.mu.Lock()
				probe.setHook = nil
				probe.mu.Unlock()
				_, createErr = store.CreateLinkedOwnerToken(ctx, owner.OwnerID, "blocked", "read", nil, 5, key)
			}
			probe.mu.Unlock()
			if operation == "revoke" {
				if _, err := store.RevokeOwner(ctx, owner.OwnerID, "192.0.2.1", "test", "owner"); err != nil {
					t.Fatal(err)
				}
			} else if _, _, err := store.MergeOwner(ctx, owner.OwnerID, destination.OwnerID, "2026-12-25", destination.Prefix, "192.0.2.1", 10); err != nil {
				t.Fatal(err)
			}
			if createErr == nil {
				t.Fatal("linked-token creation succeeded while an owner-wide mutation barrier was active")
			}
		})
	}
}

func TestOwnerWideMutationBarrierBypassesCachedOwnerToken(t *testing.T) {
	ctx := context.Background()
	store := newOwnerTokenCacheStore(t)
	probe := newOwnerTokenCacheProbe(t)
	store.SetOwnerTokenCache(probe, "dict:")
	issued, err := store.CreateOwnerToken(ctx, []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.ValidateOwnerToken(ctx, issued.Value); err != nil {
		t.Fatal(err)
	}
	if err := store.beginOwnerMutation(issued.OwnerID); err != nil {
		t.Fatal(err)
	}
	if err := store.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE api_tokens SET name = 'fresh-db-value' WHERE id = ?`, issued.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	token, err := store.ValidateOwnerToken(ctx, issued.Value)
	if err != nil || token.Name != "fresh-db-value" {
		t.Fatalf("owner-wide barrier did not bypass stale cache entry: %#v, %v", token, err)
	}
}

func TestOwnerTokenCacheHitPreservesUsageThrottle(t *testing.T) {
	ctx := context.Background()
	store := newOwnerTokenCacheStore(t)
	probe := newOwnerTokenCacheProbe(t)
	store.SetOwnerTokenCache(probe, "dict:")
	issued, err := store.CreateOwnerToken(ctx, []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.LookupOwnerToken(ctx, issued.Value); err != nil {
		t.Fatal(err)
	}
	older := time.Now().Unix() - 61
	if err := store.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE api_tokens SET last_used_at = ? WHERE id = ?`, older, issued.ID); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `UPDATE owners SET last_seen_at = ? WHERE id = ?`, older, issued.OwnerID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	token, err := store.LookupOwnerToken(ctx, issued.Value)
	if err != nil || !token.LastUsedAt.Valid || token.LastUsedAt.Int64 <= older {
		t.Fatalf("cached lookup did not preserve usage refresh: %#v, %v", token, err)
	}
}
