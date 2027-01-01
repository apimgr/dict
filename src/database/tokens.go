package database

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/apimgr/dict/src/cache"
)

const tokenAlphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

var ErrInvalidOwnerToken = errors.New("invalid owner token")
var ErrOwnerTokenLimit = errors.New("linked owner token limit reached")
var ErrOwnerTokenNameExists = errors.New("linked owner token name already exists")
var ErrOwnerTokenMergeLimit = errors.New("owner merge exceeds linked token limit")

type IssuedOwnerToken struct {
	ID      string
	OwnerID string
	Value   string
	Prefix  string
	Last4   string
}

type OwnerToken struct {
	ID         string
	OwnerID    string
	Kind       string
	Name       string
	Scope      string
	Prefix     string
	Last4      string
	CreatedAt  int64
	RotatedAt  sql.NullInt64
	ExpiresAt  sql.NullInt64
	LastUsedAt sql.NullInt64
	RevokedAt  sql.NullInt64
	Status     string
}

type OwnerTokenCounts struct {
	Primary int64
	Linked  int64
}

// OwnerTokenSummary associates a token's safe metadata with its owner times.
type OwnerTokenSummary struct {
	OwnerID       string
	OwnerCreated  int64
	OwnerLastSeen int64
	Token         OwnerToken
}

type cachedOwnerToken struct {
	Version   int        `json:"version"`
	TokenHash string     `json:"token_hash"`
	Token     OwnerToken `json:"token"`
}

const ownerTokenCacheTTL = time.Minute
const ownerTokenCacheMutationTTL = time.Minute

// SetOwnerTokenCache installs the shared cache used for owner-token lookups.
func (s *Store) SetOwnerTokenCache(backend cache.Backend, prefix string) {
	s.tokenCacheMu.Lock()
	s.tokenCache = backend
	s.tokenPrefix = prefix
	s.tokenCacheMu.Unlock()
}

func (s *Store) ownerTokenCacheSnapshot() (cache.Backend, string) {
	s.tokenCacheMu.RLock()
	backend, prefix := s.tokenCache, s.tokenPrefix
	s.tokenCacheMu.RUnlock()
	return backend, prefix
}

func ownerTokenCacheKey(prefix, tokenHash string) string {
	return prefix + "owner-token:v1:" + tokenHash
}

func ownerTokenMutationKey(prefix, tokenHash string) string {
	return prefix + "owner-token:v1:mutating:" + tokenHash
}

func ownerMutationKey(prefix, ownerID string) string {
	hash := sha256.Sum256([]byte(ownerID))
	return prefix + "owner-token:v1:owner-mutating:" + hex.EncodeToString(hash[:])
}

func (s *Store) ownerTokenMutationInProgress(ctx context.Context, tokenHash string) (bool, error) {
	backend, prefix := s.ownerTokenCacheSnapshot()
	if backend == nil {
		return false, nil
	}
	cacheContext, cancel := context.WithTimeout(ctx, time.Second)
	_, err := backend.Get(cacheContext, ownerTokenMutationKey(prefix, tokenHash))
	cancel()
	if errors.Is(err, cache.ErrMiss) {
		return false, nil
	}
	return err == nil, err
}

func (s *Store) beginOwnerTokenMutation(tokenHashes []string) error {
	backend, prefix := s.ownerTokenCacheSnapshot()
	if backend == nil {
		return nil
	}
	for _, tokenHash := range tokenHashes {
		if tokenHash == "" {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		err := backend.Set(ctx, ownerTokenMutationKey(prefix, tokenHash), "1", ownerTokenCacheMutationTTL)
		cancel()
		if err != nil {
			return errors.New("owner-token cache mutation barrier failed")
		}
	}
	return nil
}

func (s *Store) ownerMutationInProgress(ctx context.Context, ownerID string) (bool, error) {
	backend, prefix := s.ownerTokenCacheSnapshot()
	if backend == nil || ownerID == "" {
		return false, nil
	}
	cacheContext, cancel := context.WithTimeout(ctx, time.Second)
	_, err := backend.Get(cacheContext, ownerMutationKey(prefix, ownerID))
	cancel()
	if errors.Is(err, cache.ErrMiss) {
		return false, nil
	}
	return err == nil, err
}

func (s *Store) beginOwnerMutation(ownerID string) error {
	backend, prefix := s.ownerTokenCacheSnapshot()
	if backend == nil || ownerID == "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	err := backend.Set(ctx, ownerMutationKey(prefix, ownerID), "1", ownerTokenCacheMutationTTL)
	cancel()
	if err != nil {
		return errors.New("owner-token cache mutation barrier failed")
	}
	return nil
}

func (s *Store) ownerTokenCacheGet(ctx context.Context, tokenHash string) (OwnerToken, bool) {
	backend, prefix := s.ownerTokenCacheSnapshot()
	if backend == nil {
		return OwnerToken{}, false
	}
	if mutating, err := s.ownerTokenMutationInProgress(ctx, tokenHash); mutating || err != nil {
		return OwnerToken{}, false
	}
	cacheContext, cancel := context.WithTimeout(ctx, time.Second)
	payload, err := backend.Get(cacheContext, ownerTokenCacheKey(prefix, tokenHash))
	cancel()
	if err != nil {
		return OwnerToken{}, false
	}
	var cached cachedOwnerToken
	if json.Unmarshal([]byte(payload), &cached) != nil || cached.Version != 1 || subtle.ConstantTimeCompare([]byte(cached.TokenHash), []byte(tokenHash)) != 1 || !validCachedOwnerToken(cached.Token) || cached.Token.ExpiresAt.Valid && cached.Token.ExpiresAt.Int64 <= time.Now().Unix() {
		if deleteErr := s.ownerTokenCacheDelete(tokenHash); deleteErr != nil {
			s.ownerTokenCacheTombstone(tokenHash)
		}
		return OwnerToken{}, false
	}
	if mutating, err := s.ownerMutationInProgress(ctx, cached.Token.OwnerID); mutating || err != nil {
		return OwnerToken{}, false
	}
	return cached.Token, true
}

func validCachedOwnerToken(token OwnerToken) bool {
	return token.ID != "" && token.OwnerID != "" && (token.Kind == "primary" || token.Kind == "linked") &&
		(token.Scope == "global" || token.Scope == "read" || token.Scope == "read-write") &&
		len(token.Last4) == 4 && (!token.ExpiresAt.Valid || token.ExpiresAt.Int64 > 0) && !token.RevokedAt.Valid
}

func (s *Store) ownerTokenCacheSet(ctx context.Context, tokenHash string, token OwnerToken) {
	backend, prefix := s.ownerTokenCacheSnapshot()
	if backend == nil || !validCachedOwnerToken(token) {
		return
	}
	if mutating, err := s.ownerMutationInProgress(ctx, token.OwnerID); mutating || err != nil {
		return
	}
	if mutating, err := s.ownerTokenMutationInProgress(ctx, tokenHash); mutating || err != nil {
		return
	}
	ttl := ownerTokenCacheTTL
	if token.ExpiresAt.Valid {
		remaining := time.Until(time.Unix(token.ExpiresAt.Int64, 0))
		if remaining <= 0 {
			return
		}
		if remaining < ttl {
			ttl = remaining
		}
	}
	payload, err := json.Marshal(cachedOwnerToken{Version: 1, TokenHash: tokenHash, Token: token})
	if err != nil {
		return
	}
	cacheContext, cancel := context.WithTimeout(ctx, time.Second)
	_ = backend.Set(cacheContext, ownerTokenCacheKey(prefix, tokenHash), string(payload), ttl)
	cancel()
	ownerMutating, ownerErr := s.ownerMutationInProgress(ctx, token.OwnerID)
	if mutating, err := s.ownerTokenMutationInProgress(ctx, tokenHash); mutating || err != nil || ownerMutating || ownerErr != nil {
		if deleteErr := s.ownerTokenCacheDelete(tokenHash); deleteErr != nil {
			s.ownerTokenCacheTombstone(tokenHash)
		}
	}
}

func (s *Store) ownerTokenCacheDelete(tokenHash string) error {
	backend, prefix := s.ownerTokenCacheSnapshot()
	if backend == nil || tokenHash == "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	err := backend.Delete(ctx, ownerTokenCacheKey(prefix, tokenHash))
	cancel()
	return err
}

func (s *Store) invalidateOwnerTokenCache(tokenHashes []string) error {
	var firstErr error
	for _, tokenHash := range tokenHashes {
		if err := s.ownerTokenCacheDelete(tokenHash); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			s.ownerTokenCacheTombstone(tokenHash)
		}
	}
	return firstErr
}

func (s *Store) ownerTokenCacheTombstone(tokenHash string) {
	backend, prefix := s.ownerTokenCacheSnapshot()
	if backend == nil || tokenHash == "" {
		return
	}
	payload, err := json.Marshal(cachedOwnerToken{
		Version: 1, TokenHash: tokenHash,
		Token: OwnerToken{RevokedAt: sql.NullInt64{Int64: time.Now().Unix(), Valid: true}},
	})
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	_ = backend.Set(ctx, ownerTokenCacheKey(prefix, tokenHash), string(payload), ownerTokenCacheTTL*2)
	cancel()
}

func (s *Store) ownerTokenHashes(ctx context.Context, ownerID string) ([]string, error) {
	hashes := make([]string, 0)
	err := s.Read(ctx, func(ctx context.Context, db *sql.DB) error {
		rows, err := db.QueryContext(ctx, `SELECT token_hash FROM api_tokens WHERE owner_id = ?`, ownerID)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var hash string
			if err := rows.Scan(&hash); err != nil {
				return err
			}
			hashes = append(hashes, hash)
		}
		return rows.Err()
	})
	return hashes, err
}

func (s *Store) ownerTokenHash(ctx context.Context, ownerID, tokenID string) (string, error) {
	var hash string
	err := s.Read(ctx, func(ctx context.Context, db *sql.DB) error {
		return db.QueryRowContext(ctx, `SELECT token_hash FROM api_tokens WHERE id = ? AND owner_id = ?`, tokenID, ownerID).Scan(&hash)
	})
	return hash, err
}

// EnsureSystemOwner reserves the owner identity used by operator-created records.
func (s *Store) EnsureSystemOwner(ctx context.Context) error {
	return s.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO owners(id) VALUES('system') ON CONFLICT(id) DO NOTHING`)
		return err
	})
}

// IsEmptyForRestore reports whether the database has no user-owned identity or token rows.
func (s *Store) IsEmptyForRestore(ctx context.Context) (bool, error) {
	if s == nil {
		return false, errors.New("database store is unavailable")
	}
	store := s
	if s.primary != nil {
		store = s.primary
	}
	empty := true
	err := store.Read(ctx, func(ctx context.Context, db *sql.DB) error {
		var count int64
		query := `SELECT (SELECT COUNT(*) FROM owners WHERE id <> 'system') + (SELECT COUNT(*) FROM api_tokens WHERE owner_id <> 'system' OR kind <> 'primary')`
		if err := db.QueryRowContext(ctx, query).Scan(&count); err != nil {
			return err
		}
		empty = count == 0
		return nil
	})
	return empty, err
}

// OwnerCreatedAt returns the stable creation time for an owner identity.
func (s *Store) OwnerCreatedAt(ctx context.Context, ownerID string) (int64, error) {
	var createdAt int64
	err := s.Read(ctx, func(ctx context.Context, db *sql.DB) error {
		return db.QueryRowContext(ctx, `SELECT created_at FROM owners WHERE id = ?`, ownerID).Scan(&createdAt)
	})
	if err != nil {
		return 0, fmt.Errorf("read owner creation time: %w", err)
	}
	return createdAt, nil
}

// ConsumeTokenViewNonce grants one request the right to reveal a token card.
func (s *Store) ConsumeTokenViewNonce(ctx context.Context, nonce string, expiresAt, now int64) (bool, error) {
	if nonce == "" || expiresAt <= now {
		return false, errors.New("token view nonce is invalid or expired")
	}
	consumed := false
	err := s.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM token_view_nonces WHERE expires_at <= ?`, now); err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, `INSERT INTO token_view_nonces(nonce, expires_at) VALUES(?, ?) ON CONFLICT(nonce) DO NOTHING`, nonce, expiresAt)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		consumed = count == 1
		return err
	})
	return consumed, err
}

func (s *Store) ListOwnerTokens(ctx context.Context, ownerID string) ([]OwnerToken, error) {
	if ownerID == "" {
		return nil, errors.New("owner ID is required")
	}
	tokens := make([]OwnerToken, 0)
	err := s.Read(ctx, func(ctx context.Context, db *sql.DB) error {
		rows, err := db.QueryContext(ctx, `SELECT id, owner_id, kind, COALESCE(name, ''), scope, token_prefix, token_last4, created_at, rotated_at, expires_at, last_used_at, revoked_at FROM api_tokens WHERE owner_id = ? ORDER BY CASE kind WHEN 'primary' THEN 0 ELSE 1 END, created_at, id`, ownerID)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		now := time.Now().Unix()
		for rows.Next() {
			var token OwnerToken
			if err := rows.Scan(&token.ID, &token.OwnerID, &token.Kind, &token.Name, &token.Scope, &token.Prefix, &token.Last4, &token.CreatedAt, &token.RotatedAt, &token.ExpiresAt, &token.LastUsedAt, &token.RevokedAt); err != nil {
				return err
			}
			token.Status = "active"
			if token.RevokedAt.Valid {
				token.Status = "revoked"
			} else if token.ExpiresAt.Valid && token.ExpiresAt.Int64 <= now {
				token.Status = "expired"
			}
			tokens = append(tokens, token)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("list owner tokens: %w", err)
	}
	return tokens, nil
}

// ListOwnerTokenSummaries returns all non-system token metadata without secret material.
func (s *Store) ListOwnerTokenSummaries(ctx context.Context) ([]OwnerTokenSummary, error) {
	result := make([]OwnerTokenSummary, 0)
	err := s.Read(ctx, func(ctx context.Context, db *sql.DB) error {
		rows, err := db.QueryContext(ctx, `SELECT owners.id, owners.created_at, owners.last_seen_at, api_tokens.id, api_tokens.kind, COALESCE(api_tokens.name, ''), api_tokens.scope, api_tokens.token_prefix, api_tokens.token_last4, api_tokens.created_at, api_tokens.rotated_at, api_tokens.expires_at, api_tokens.last_used_at, api_tokens.revoked_at FROM owners JOIN api_tokens ON api_tokens.owner_id = owners.id WHERE owners.id <> 'system' OR api_tokens.kind <> 'primary' ORDER BY owners.id, CASE api_tokens.kind WHEN 'primary' THEN 0 ELSE 1 END, api_tokens.created_at, api_tokens.id`)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		now := time.Now().Unix()
		for rows.Next() {
			var item OwnerTokenSummary
			if err := rows.Scan(&item.OwnerID, &item.OwnerCreated, &item.OwnerLastSeen, &item.Token.ID, &item.Token.Kind, &item.Token.Name, &item.Token.Scope, &item.Token.Prefix, &item.Token.Last4, &item.Token.CreatedAt, &item.Token.RotatedAt, &item.Token.ExpiresAt, &item.Token.LastUsedAt, &item.Token.RevokedAt); err != nil {
				return err
			}
			item.Token.OwnerID = item.OwnerID
			item.Token.Status = "active"
			if item.Token.RevokedAt.Valid {
				item.Token.Status = "revoked"
			} else if item.Token.ExpiresAt.Valid && item.Token.ExpiresAt.Int64 <= now {
				item.Token.Status = "expired"
			}
			result = append(result, item)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("list owner token summaries: %w", err)
	}
	return result, nil
}

// ResolveOwnerTokenPrefix returns the unique owner and token metadata for a prefix.
func (s *Store) ResolveOwnerTokenPrefix(ctx context.Context, prefix string) (OwnerTokenSummary, error) {
	if prefix == "" {
		return OwnerTokenSummary{}, ErrInvalidOwnerToken
	}
	var matches []OwnerTokenSummary
	all, err := s.ListOwnerTokenSummaries(ctx)
	if err != nil {
		return OwnerTokenSummary{}, err
	}
	for _, item := range all {
		if strings.HasPrefix(item.Token.Prefix, prefix) {
			matches = append(matches, item)
		}
	}
	if len(matches) != 1 {
		return OwnerTokenSummary{}, ErrInvalidOwnerToken
	}
	return matches[0], nil
}

func (s *Store) ActiveOwnerTokenCounts(ctx context.Context) (OwnerTokenCounts, error) {
	counts := OwnerTokenCounts{}
	now := time.Now().Unix()
	err := s.Read(ctx, func(ctx context.Context, db *sql.DB) error {
		rows, err := db.QueryContext(ctx, `SELECT kind, COUNT(*) FROM api_tokens WHERE kind IN ('primary', 'linked') AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?) GROUP BY kind`, now)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var kind string
			var count int64
			if err := rows.Scan(&kind, &count); err != nil {
				return err
			}
			switch kind {
			case "primary":
				counts.Primary = count
			case "linked":
				counts.Linked = count
			}
		}
		return rows.Err()
	})
	if err != nil {
		return OwnerTokenCounts{}, fmt.Errorf("count active owner tokens: %w", err)
	}
	return counts, nil
}

func (s *Store) CreateOwnerToken(ctx context.Context, encryptionKey []byte) (IssuedOwnerToken, error) {
	if len(encryptionKey) != 32 {
		return IssuedOwnerToken{}, errors.New("owner token encryption key must contain 32 bytes")
	}
	value, err := newOwnerTokenValue()
	if err != nil {
		return IssuedOwnerToken{}, err
	}
	ownerID, err := uuidV7()
	if err != nil {
		return IssuedOwnerToken{}, err
	}
	tokenID, err := uuidV7()
	if err != nil {
		return IssuedOwnerToken{}, err
	}
	ciphertext, err := encryptOwnerToken(encryptionKey, tokenID, value)
	if err != nil {
		return IssuedOwnerToken{}, err
	}
	hash := sha256.Sum256([]byte(value))
	result := IssuedOwnerToken{
		ID: tokenID, OwnerID: ownerID, Value: value,
		Prefix: value[:12], Last4: value[len(value)-4:],
	}
	storedHash := hex.EncodeToString(hash[:])
	err = s.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO owners(id) VALUES(?)`, ownerID); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO api_tokens(id, owner_id, kind, name, scope, token_hash, token_prefix, token_last4, token_enc) VALUES(?, ?, 'primary', NULL, 'global', ?, ?, ?, ?)`, tokenID, ownerID, storedHash, result.Prefix, result.Last4, ciphertext)
		return err
	})
	if err != nil {
		return IssuedOwnerToken{}, fmt.Errorf("create owner token: %w", err)
	}
	return result, nil
}

// CreateLinkedOwnerToken creates a linked token while enforcing owner limits in
// the same write transaction that inserts it.
func (s *Store) CreateLinkedOwnerToken(ctx context.Context, ownerID, name, scope string, expiresAt *int64, maxActive int, encryptionKey []byte) (IssuedOwnerToken, error) {
	name = strings.TrimSpace(name)
	if ownerID == "" || len(name) < 1 || len(name) > 64 {
		return IssuedOwnerToken{}, errors.New("owner ID and a 1–64 character token name are required")
	}
	if scope == "" {
		scope = "read-write"
	}
	if scope != "read" && scope != "read-write" {
		return IssuedOwnerToken{}, errors.New("linked token scope must be read or read-write")
	}
	if maxActive < 1 {
		return IssuedOwnerToken{}, errors.New("linked token limit must be positive")
	}
	if len(encryptionKey) != 32 {
		return IssuedOwnerToken{}, errors.New("owner token encryption key must contain 32 bytes")
	}
	if mutating, err := s.ownerMutationInProgress(ctx, ownerID); mutating || err != nil {
		return IssuedOwnerToken{}, errors.New("owner-token cache mutation barrier is active")
	}
	value, err := newOwnerTokenValue()
	if err != nil {
		return IssuedOwnerToken{}, err
	}
	tokenID, err := uuidV7()
	if err != nil {
		return IssuedOwnerToken{}, err
	}
	ciphertext, err := encryptOwnerToken(encryptionKey, tokenID, value)
	if err != nil {
		return IssuedOwnerToken{}, err
	}
	hash := sha256.Sum256([]byte(value))
	issued := IssuedOwnerToken{ID: tokenID, OwnerID: ownerID, Value: value, Prefix: value[:12], Last4: value[len(value)-4:]}
	err = s.Write(ctx, func(tx *sql.Tx) error {
		if mutating, err := s.ownerMutationInProgress(ctx, ownerID); mutating || err != nil {
			return errors.New("owner-token cache mutation barrier is active")
		}
		var count int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM api_tokens WHERE owner_id = ? AND kind = 'linked' AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)`, ownerID, time.Now().Unix()).Scan(&count); err != nil {
			return err
		}
		if count >= maxActive {
			return ErrOwnerTokenLimit
		}
		var exists int
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM api_tokens WHERE owner_id = ? AND kind = 'linked' AND name = ?)`, ownerID, name).Scan(&exists); err != nil {
			return err
		}
		if exists != 0 {
			return ErrOwnerTokenNameExists
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO api_tokens(id, owner_id, kind, name, scope, token_hash, token_prefix, token_last4, token_enc, expires_at) VALUES(?, ?, 'linked', ?, ?, ?, ?, ?, ?, ?)`, tokenID, ownerID, name, scope, hex.EncodeToString(hash[:]), issued.Prefix, issued.Last4, ciphertext, expiresAt)
		return err
	})
	if err != nil {
		return IssuedOwnerToken{}, fmt.Errorf("create linked owner token: %w", err)
	}
	return issued, nil
}

func (s *Store) LookupOwnerToken(ctx context.Context, value string) (OwnerToken, error) {
	if !validOwnerToken(value) {
		return OwnerToken{}, ErrInvalidOwnerToken
	}
	hash := sha256.Sum256([]byte(value))
	hashText := hex.EncodeToString(hash[:])
	if token, found := s.ownerTokenCacheGet(ctx, hashText); found {
		return s.updateCachedOwnerTokenUsage(ctx, token, hashText)
	}
	var token OwnerToken
	var storedHash string
	var revokedAt sql.NullInt64
	err := s.Read(ctx, func(ctx context.Context, db *sql.DB) error {
		return db.QueryRowContext(ctx, `SELECT id, owner_id, kind, COALESCE(name, ''), scope, token_hash, token_prefix, token_last4, created_at, rotated_at, expires_at, last_used_at, revoked_at FROM api_tokens WHERE token_hash = ?`, hashText).
			Scan(&token.ID, &token.OwnerID, &token.Kind, &token.Name, &token.Scope, &storedHash, &token.Prefix, &token.Last4, &token.CreatedAt, &token.RotatedAt, &token.ExpiresAt, &token.LastUsedAt, &revokedAt)
	})
	if errors.Is(err, sql.ErrNoRows) {
		return OwnerToken{}, ErrInvalidOwnerToken
	}
	if err != nil {
		return OwnerToken{}, fmt.Errorf("lookup owner token: %w", err)
	}
	if subtle.ConstantTimeCompare([]byte(storedHash), []byte(hashText)) != 1 || revokedAt.Valid || (token.ExpiresAt.Valid && token.ExpiresAt.Int64 <= time.Now().Unix()) {
		return OwnerToken{}, ErrInvalidOwnerToken
	}
	return s.updateCachedOwnerTokenUsage(ctx, token, hashText)
}

func (s *Store) updateCachedOwnerTokenUsage(ctx context.Context, token OwnerToken, tokenHash string) (OwnerToken, error) {
	now := time.Now().Unix()
	cutoff := now - int64(time.Minute/time.Second)
	var lastUsed sql.NullInt64
	err := s.Write(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `UPDATE api_tokens SET last_used_at = ? WHERE id = ? AND token_hash = ? AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?) AND (last_used_at IS NULL OR last_used_at <= ?)`, now, token.ID, tokenHash, now, cutoff)
		if err != nil {
			return err
		}
		if _, err := result.RowsAffected(); err != nil {
			return err
		}
		if err := tx.QueryRowContext(ctx, `SELECT last_used_at FROM api_tokens WHERE id = ? AND token_hash = ? AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)`, token.ID, tokenHash, now).Scan(&lastUsed); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrInvalidOwnerToken
			}
			return err
		}
		_, err = tx.ExecContext(ctx, `UPDATE owners SET last_seen_at = ? WHERE id = ? AND last_seen_at <= ?`, now, token.OwnerID, cutoff)
		return err
	})
	if err != nil {
		if errors.Is(err, ErrInvalidOwnerToken) {
			if deleteErr := s.ownerTokenCacheDelete(tokenHash); deleteErr != nil {
				s.ownerTokenCacheTombstone(tokenHash)
			}
			return OwnerToken{}, ErrInvalidOwnerToken
		}
		return OwnerToken{}, fmt.Errorf("update owner token usage: %w", err)
	}
	token.LastUsedAt = lastUsed
	s.ownerTokenCacheSet(ctx, tokenHash, token)
	return token, nil
}

func (s *Store) ValidateOwnerToken(ctx context.Context, value string) (OwnerToken, error) {
	if !validOwnerToken(value) {
		return OwnerToken{}, ErrInvalidOwnerToken
	}
	hash := sha256.Sum256([]byte(value))
	hashText := hex.EncodeToString(hash[:])
	if token, found := s.ownerTokenCacheGet(ctx, hashText); found {
		return token, nil
	}
	var token OwnerToken
	var storedHash string
	var revokedAt sql.NullInt64
	err := s.Read(ctx, func(ctx context.Context, db *sql.DB) error {
		return db.QueryRowContext(ctx, `SELECT id, owner_id, kind, COALESCE(name, ''), scope, token_hash, token_prefix, token_last4, created_at, rotated_at, expires_at, last_used_at, revoked_at FROM api_tokens WHERE token_hash = ?`, hashText).
			Scan(&token.ID, &token.OwnerID, &token.Kind, &token.Name, &token.Scope, &storedHash, &token.Prefix, &token.Last4, &token.CreatedAt, &token.RotatedAt, &token.ExpiresAt, &token.LastUsedAt, &revokedAt)
	})
	if errors.Is(err, sql.ErrNoRows) {
		return OwnerToken{}, ErrInvalidOwnerToken
	}
	if err != nil {
		return OwnerToken{}, fmt.Errorf("validate owner token: %w", err)
	}
	if subtle.ConstantTimeCompare([]byte(storedHash), []byte(hashText)) != 1 || revokedAt.Valid || (token.ExpiresAt.Valid && token.ExpiresAt.Int64 <= time.Now().Unix()) {
		return OwnerToken{}, ErrInvalidOwnerToken
	}
	s.ownerTokenCacheSet(ctx, hashText, token)
	return token, nil
}

func (s *Store) RevealOwnerToken(ctx context.Context, ownerID, tokenID string, encryptionKey []byte) (string, error) {
	if len(encryptionKey) != 32 {
		return "", errors.New("owner token encryption key must contain 32 bytes")
	}
	var ciphertext string
	err := s.Read(ctx, func(ctx context.Context, db *sql.DB) error {
		return db.QueryRowContext(ctx, `SELECT token_enc FROM api_tokens WHERE id = ? AND owner_id = ? AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)`, tokenID, ownerID, time.Now().Unix()).Scan(&ciphertext)
	})
	if err != nil {
		return "", ErrInvalidOwnerToken
	}
	return decryptOwnerToken(encryptionKey, tokenID, ciphertext)
}

// RotateOwnerToken replaces the credential in place and preserves its metadata.
func (s *Store) RotateOwnerToken(ctx context.Context, ownerID, tokenID string, encryptionKey []byte) (IssuedOwnerToken, error) {
	if ownerID == "" || tokenID == "" || len(encryptionKey) != 32 {
		return IssuedOwnerToken{}, ErrInvalidOwnerToken
	}
	value, err := newOwnerTokenValue()
	if err != nil {
		return IssuedOwnerToken{}, err
	}
	ciphertext, err := encryptOwnerToken(encryptionKey, tokenID, value)
	if err != nil {
		return IssuedOwnerToken{}, err
	}
	oldHash, err := s.ownerTokenHash(ctx, ownerID, tokenID)
	if err != nil {
		return IssuedOwnerToken{}, ErrInvalidOwnerToken
	}
	if err := s.beginOwnerTokenMutation([]string{oldHash}); err != nil {
		return IssuedOwnerToken{}, err
	}
	hash := sha256.Sum256([]byte(value))
	issued := IssuedOwnerToken{ID: tokenID, OwnerID: ownerID, Value: value, Prefix: value[:12], Last4: value[len(value)-4:]}
	err = s.Write(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `UPDATE api_tokens SET token_hash = ?, token_prefix = ?, token_last4 = ?, token_enc = ?, rotated_at = ? WHERE id = ? AND owner_id = ? AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)`, hex.EncodeToString(hash[:]), issued.Prefix, issued.Last4, ciphertext, time.Now().Unix(), tokenID, ownerID, time.Now().Unix())
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if count != 1 {
			return ErrInvalidOwnerToken
		}
		return nil
	})
	if err != nil {
		return IssuedOwnerToken{}, fmt.Errorf("rotate owner token: %w", err)
	}
	_ = s.invalidateOwnerTokenCache([]string{oldHash})
	return issued, nil
}

// UpdateLinkedOwnerToken changes a linked token name and/or expiry atomically.
func (s *Store) UpdateLinkedOwnerToken(ctx context.Context, ownerID, tokenID string, name *string, expiresAt *int64, setExpiry bool) error {
	if ownerID == "" || tokenID == "" || (name == nil && !setExpiry) {
		return ErrInvalidOwnerToken
	}
	if name != nil {
		*name = strings.TrimSpace(*name)
		if len([]rune(*name)) < 1 || len([]rune(*name)) > 64 {
			return errors.New("linked token name must contain 1 to 64 characters")
		}
	}
	tokenHash, err := s.ownerTokenHash(ctx, ownerID, tokenID)
	if err != nil {
		return ErrInvalidOwnerToken
	}
	if err := s.beginOwnerTokenMutation([]string{tokenHash}); err != nil {
		return err
	}
	err = s.Write(ctx, func(tx *sql.Tx) error {
		var kind string
		if err := tx.QueryRowContext(ctx, `SELECT kind FROM api_tokens WHERE id = ? AND owner_id = ? AND revoked_at IS NULL`, tokenID, ownerID).Scan(&kind); errors.Is(err, sql.ErrNoRows) {
			return ErrInvalidOwnerToken
		} else if err != nil {
			return err
		} else if kind != "linked" {
			return ErrInvalidOwnerToken
		}
		if name != nil {
			var exists int
			if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM api_tokens WHERE owner_id = ? AND kind = 'linked' AND name = ? AND id <> ?)`, ownerID, *name, tokenID).Scan(&exists); err != nil {
				return err
			}
			if exists != 0 {
				return ErrOwnerTokenNameExists
			}
		}
		if name != nil && setExpiry {
			_, err := tx.ExecContext(ctx, `UPDATE api_tokens SET name = ?, expires_at = ? WHERE id = ? AND owner_id = ?`, *name, expiresAt, tokenID, ownerID)
			return err
		}
		if name != nil {
			_, err := tx.ExecContext(ctx, `UPDATE api_tokens SET name = ? WHERE id = ? AND owner_id = ?`, *name, tokenID, ownerID)
			return err
		}
		_, err := tx.ExecContext(ctx, `UPDATE api_tokens SET expires_at = ? WHERE id = ? AND owner_id = ?`, expiresAt, tokenID, ownerID)
		return err
	})
	if err != nil {
		return fmt.Errorf("update linked owner token: %w", err)
	}
	_ = s.invalidateOwnerTokenCache([]string{tokenHash})
	return nil
}

// RevokeLinkedOwnerToken permanently invalidates one linked token.
func (s *Store) RevokeLinkedOwnerToken(ctx context.Context, ownerID, tokenID string) error {
	if ownerID == "" || tokenID == "" {
		return ErrInvalidOwnerToken
	}
	tokenHash, err := s.ownerTokenHash(ctx, ownerID, tokenID)
	if err != nil {
		return ErrInvalidOwnerToken
	}
	if err := s.beginOwnerTokenMutation([]string{tokenHash}); err != nil {
		return err
	}
	err = s.Write(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `UPDATE api_tokens SET revoked_at = ?, revoked_reason = 'owner' WHERE id = ? AND owner_id = ? AND kind = 'linked' AND revoked_at IS NULL`, time.Now().Unix(), tokenID, ownerID)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if count != 1 {
			return ErrInvalidOwnerToken
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("revoke linked owner token: %w", err)
	}
	_ = s.invalidateOwnerTokenCache([]string{tokenHash})
	return nil
}

// MergeOwner moves a browser's prior owner credentials into a restored owner.
func (s *Store) MergeOwner(ctx context.Context, sourceID, destinationID, browserDate, destinationPrefix, actorIP string, maxLinked int) (int, string, error) {
	if sourceID == "" || destinationID == "" || sourceID == destinationID || maxLinked < 1 {
		return 0, "", ErrInvalidOwnerToken
	}
	if err := s.beginOwnerMutation(sourceID); err != nil {
		return 0, "", err
	}
	tokenHashes, err := s.ownerTokenHashes(ctx, sourceID)
	if err != nil {
		return 0, "", err
	}
	if err := s.beginOwnerTokenMutation(tokenHashes); err != nil {
		return 0, "", err
	}
	moved := 0
	primaryPrefix := ""
	err = s.Write(ctx, func(tx *sql.Tx) error {
		var primaryID string
		if err := tx.QueryRowContext(ctx, `SELECT id, token_prefix FROM api_tokens WHERE owner_id = ? AND kind = 'primary' AND revoked_at IS NULL`, sourceID).Scan(&primaryID, &primaryPrefix); err != nil {
			return ErrInvalidOwnerToken
		}
		var destinationPrimaryID string
		if err := tx.QueryRowContext(ctx, `SELECT id FROM api_tokens WHERE owner_id = ? AND kind = 'primary' AND revoked_at IS NULL`, destinationID).Scan(&destinationPrimaryID); err != nil {
			return ErrInvalidOwnerToken
		}
		var active int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM api_tokens WHERE owner_id IN (?, ?) AND kind = 'linked' AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)`, sourceID, destinationID, time.Now().Unix()).Scan(&active); err != nil {
			return err
		}
		var primaryActive int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM api_tokens WHERE owner_id = ? AND kind = 'primary' AND revoked_at IS NULL`, sourceID).Scan(&primaryActive); err != nil {
			return err
		}
		if active+primaryActive > maxLinked {
			return ErrOwnerTokenMergeLimit
		}
		base := "Linked from this browser (" + browserDate + ")"
		primaryName, err := uniqueLinkedTokenName(ctx, tx, destinationID, base, primaryID)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE api_tokens SET owner_id = ?, kind = 'linked', name = ?, scope = 'read-write', expires_at = NULL WHERE id = ? AND owner_id = ?`, destinationID, primaryName, primaryID, sourceID); err != nil {
			return err
		}
		rows, err := tx.QueryContext(ctx, `SELECT id, name FROM api_tokens WHERE owner_id = ? AND kind = 'linked' ORDER BY created_at, id`, sourceID)
		if err != nil {
			return err
		}
		type linkedName struct{ id, name string }
		linked := make([]linkedName, 0)
		for rows.Next() {
			var value linkedName
			if err := rows.Scan(&value.id, &value.name); err != nil {
				_ = rows.Close()
				return err
			}
			linked = append(linked, value)
		}
		if err := rows.Close(); err != nil {
			return err
		}
		for _, token := range linked {
			name, err := uniqueLinkedTokenName(ctx, tx, destinationID, token.name, token.id)
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE api_tokens SET owner_id = ?, name = ? WHERE id = ? AND owner_id = ?`, destinationID, name, token.id, sourceID); err != nil {
				return err
			}
		}
		if err := insertTokenAudit(tx, "token.merged", destinationID, "", actorIP, map[string]any{
			"source": "web", "actor": "owner", "source_owner_id": sourceID,
			"destination_owner_id": destinationID, "source_token_prefix": primaryPrefix,
			"destination_token_prefix": destinationPrefix, "tokens_moved": len(linked) + 1,
			"resources_moved": 0,
		}); err != nil {
			return err
		}
		if err := insertTokenAudit(tx, "token.restored", destinationID, destinationPrimaryID, actorIP, map[string]any{
			"owner_id": destinationID, "token_prefix": destinationPrefix, "source": "web", "actor": "owner",
		}); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM owners WHERE id = ?`, sourceID); err != nil {
			return err
		}
		moved = len(linked) + 1
		return nil
	})
	if err != nil {
		return 0, "", fmt.Errorf("merge owner tokens: %w", err)
	}
	_ = s.invalidateOwnerTokenCache(tokenHashes)
	return moved, primaryPrefix, nil
}

func (s *Store) OwnerMergeLinkedTokenCount(ctx context.Context, sourceID, destinationID string) (int, error) {
	count := 0
	err := s.Read(ctx, func(ctx context.Context, db *sql.DB) error {
		return db.QueryRowContext(ctx, `SELECT
			(SELECT COUNT(*) FROM api_tokens WHERE owner_id = ? AND kind = 'linked' AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)) +
			(SELECT COUNT(*) FROM api_tokens WHERE owner_id = ? AND kind = 'linked' AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)) +
			(SELECT COUNT(*) FROM api_tokens WHERE owner_id = ? AND kind = 'primary' AND revoked_at IS NULL)`,
			sourceID, time.Now().Unix(), destinationID, time.Now().Unix(), sourceID).Scan(&count)
	})
	return count, err
}

func uniqueLinkedTokenName(ctx context.Context, tx *sql.Tx, ownerID, base, exceptID string) (string, error) {
	if strings.TrimSpace(base) == "" {
		base = "Linked token"
	}
	for suffix := 1; suffix < 1000000; suffix++ {
		candidate := base
		if suffix > 1 {
			tail := fmt.Sprintf(" (%d)", suffix)
			runes := []rune(base)
			limit := 64 - len([]rune(tail))
			if len(runes) > limit {
				runes = runes[:limit]
			}
			candidate = string(runes) + tail
		} else if len([]rune(candidate)) > 64 {
			candidate = string([]rune(candidate)[:64])
		}
		var exists int
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM api_tokens WHERE owner_id = ? AND kind = 'linked' AND name = ? AND id <> ?)`, ownerID, candidate, exceptID).Scan(&exists); err != nil {
			return "", err
		}
		if exists == 0 {
			return candidate, nil
		}
	}
	return "", ErrOwnerTokenNameExists
}

// RevokeOwner deletes an owner and cascades its token rows in one transaction.
func (s *Store) RevokeOwner(ctx context.Context, ownerID, actorIP, source, actor string) (int, error) {
	if ownerID == "" {
		return 0, ErrInvalidOwnerToken
	}
	if err := s.beginOwnerMutation(ownerID); err != nil {
		return 0, err
	}
	tokenHashes, err := s.ownerTokenHashes(ctx, ownerID)
	if err != nil {
		return 0, err
	}
	if err := s.beginOwnerTokenMutation(tokenHashes); err != nil {
		return 0, err
	}
	tokenCount := 0
	err = s.Write(ctx, func(tx *sql.Tx) error {
		var tokenPrefix string
		if err := tx.QueryRowContext(ctx, `SELECT token_prefix FROM api_tokens WHERE owner_id = ? AND kind = 'primary'`, ownerID).Scan(&tokenPrefix); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrInvalidOwnerToken
			}
			return err
		}
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM api_tokens WHERE owner_id = ?`, ownerID).Scan(&tokenCount); err != nil {
			return err
		}
		if err := insertTokenAudit(tx, "token.revoked", ownerID, "", actorIP, map[string]any{"owner_id": ownerID, "token_prefix": tokenPrefix, "scope": "owner", "tokens": tokenCount, "resources": 0, "source": source, "actor": actor}); err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, `DELETE FROM owners WHERE id = ?`, ownerID)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if count != 1 {
			return ErrInvalidOwnerToken
		}
		return nil
	})
	if err != nil {
		return 0, fmt.Errorf("revoke owner: %w", err)
	}
	_ = s.invalidateOwnerTokenCache(tokenHashes)
	return tokenCount, nil
}

// DeleteOwnerData removes an anonymous owner and all attached tokens atomically.
func (s *Store) DeleteOwnerData(ctx context.Context, ownerID string) (int, int, error) {
	if ownerID == "" || ownerID == "system" {
		return 0, 0, ErrInvalidOwnerToken
	}
	if err := s.beginOwnerMutation(ownerID); err != nil {
		return 0, 0, err
	}
	tokenHashes, err := s.ownerTokenHashes(ctx, ownerID)
	if err != nil {
		return 0, 0, err
	}
	if err := s.beginOwnerTokenMutation(tokenHashes); err != nil {
		return 0, 0, err
	}
	tokenCount := 0
	err = s.Write(ctx, func(tx *sql.Tx) error {
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM api_tokens WHERE owner_id = ?`, ownerID).Scan(&tokenCount); err != nil {
			return err
		}
		if tokenCount == 0 {
			return ErrInvalidOwnerToken
		}
		result, err := tx.ExecContext(ctx, `DELETE FROM owners WHERE id = ? AND id <> 'system'`, ownerID)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if count != 1 {
			return ErrInvalidOwnerToken
		}
		return nil
	})
	if err != nil {
		return 0, 0, fmt.Errorf("delete owner data: %w", err)
	}
	_ = s.invalidateOwnerTokenCache(tokenHashes)
	return tokenCount, 0, nil
}

func newOwnerTokenValue() (string, error) {
	const tokenLength = 32
	const alphabetSize = byte(len(tokenAlphabet))
	const maxAccepted = byte(256 - (256 % len(tokenAlphabet)))
	result := make([]byte, tokenLength)
	buffer := make([]byte, 64)
	for written := 0; written < tokenLength; {
		count, err := cryptorand.Read(buffer)
		if err != nil {
			return "", fmt.Errorf("generate owner token: %w", err)
		}
		for _, candidate := range buffer[:count] {
			if candidate >= maxAccepted {
				continue
			}
			result[written] = tokenAlphabet[int(candidate%alphabetSize)]
			written++
			if written == tokenLength {
				break
			}
		}
	}
	return "own_" + string(result), nil
}

func validOwnerToken(value string) bool {
	if len(value) != 36 || !strings.HasPrefix(value, "own_") {
		return false
	}
	for _, character := range value[4:] {
		if !strings.ContainsRune(tokenAlphabet, character) {
			return false
		}
	}
	return true
}

func encryptOwnerToken(key []byte, tokenID, value string) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := cryptorand.Read(nonce); err != nil {
		return "", fmt.Errorf("generate owner token nonce: %w", err)
	}
	sealed := aead.Seal(nonce, nonce, []byte(value), []byte(tokenID))
	return "enc:v1:" + base64.StdEncoding.EncodeToString(sealed), nil
}

func decryptOwnerToken(key []byte, tokenID, ciphertext string) (string, error) {
	if !strings.HasPrefix(ciphertext, "enc:v1:") {
		return "", errors.New("owner token ciphertext version is unsupported")
	}
	sealed, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(ciphertext, "enc:v1:"))
	if err != nil {
		return "", errors.New("owner token ciphertext is invalid")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(sealed) < aead.NonceSize()+aead.Overhead() {
		return "", errors.New("owner token ciphertext is truncated")
	}
	nonce, ciphertextBytes := sealed[:aead.NonceSize()], sealed[aead.NonceSize():]
	plaintext, err := aead.Open(nil, nonce, ciphertextBytes, []byte(tokenID))
	if err != nil {
		return "", errors.New("owner token ciphertext authentication failed")
	}
	value := string(plaintext)
	if !validOwnerToken(value) {
		return "", errors.New("owner token plaintext is invalid")
	}
	return value, nil
}

func uuidV7() (string, error) {
	value := make([]byte, 16)
	if _, err := cryptorand.Read(value); err != nil {
		return "", fmt.Errorf("generate UUID v7: %w", err)
	}
	milliseconds := uint64(time.Now().UnixMilli())
	value[0] = byte(milliseconds >> 40)
	value[1] = byte(milliseconds >> 32)
	value[2] = byte(milliseconds >> 24)
	value[3] = byte(milliseconds >> 16)
	value[4] = byte(milliseconds >> 8)
	value[5] = byte(milliseconds)
	value[6] = value[6]&0x0f | 0x70
	value[8] = value[8]&0x3f | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", value[0:4], value[4:6], value[6:8], value[8:10], value[10:16]), nil
}
