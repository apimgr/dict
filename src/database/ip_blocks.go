package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"
)

const temporaryIPBlockDuration = time.Hour

type BlockType string

const (
	BlockTypeTemporary BlockType = "temporary"
	BlockTypePermanent BlockType = "permanent"
)

type IPBlock struct {
	IP           string     `json:"ip"`
	CIDR         string     `json:"cidr,omitempty"`
	Type         BlockType  `json:"type"`
	Reason       string     `json:"reason"`
	BlockedAt    time.Time  `json:"blocked_at"`
	ExpiresAt    *time.Time `json:"expires_at,omitempty"`
	OffenseCount int        `json:"offense_count"`
	AutoBlocked  bool       `json:"auto_blocked"`
}

func (s *Store) UpsertTemporaryIPBlock(ctx context.Context, block IPBlock) error {
	block, err := normalizeTemporaryIPBlock(block)
	if err != nil {
		return err
	}
	return s.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO ip_blocks (ip, cidr, type, reason, blocked_at, expires_at, offense_count, auto_blocked) VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(ip) DO UPDATE SET cidr = excluded.cidr, type = excluded.type, reason = excluded.reason, blocked_at = excluded.blocked_at, expires_at = excluded.expires_at, offense_count = excluded.offense_count, auto_blocked = excluded.auto_blocked`, block.IP, block.CIDR, block.Type, block.Reason, block.BlockedAt.UTC().Unix(), block.ExpiresAt.UTC().Unix(), block.OffenseCount, true)
		if err != nil {
			return fmt.Errorf("store temporary IP block: %w", err)
		}
		return nil
	})
}

func (s *Store) DeleteTemporaryIPBlock(ctx context.Context, ip string) error {
	address, err := normalizeBlockAddress(ip)
	if err != nil {
		return err
	}
	return s.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM ip_blocks WHERE ip = ? AND type = ?`, address, BlockTypeTemporary)
		if err != nil {
			return fmt.Errorf("delete temporary IP block: %w", err)
		}
		return nil
	})
}

func (s *Store) LoadTemporaryIPBlocks(ctx context.Context, now time.Time) ([]IPBlock, error) {
	if now.IsZero() {
		return nil, errors.New("IP block load time is required")
	}
	if _, err := s.CleanupExpiredTemporaryIPBlocks(ctx, now); err != nil {
		return nil, fmt.Errorf("drop expired temporary IP blocks before load: %w", err)
	}
	blocks := make([]IPBlock, 0)
	err := s.Read(ctx, func(ctx context.Context, db *sql.DB) error {
		rows, err := db.QueryContext(ctx, `SELECT ip, cidr, type, reason, blocked_at, expires_at, offense_count, auto_blocked FROM ip_blocks WHERE type = ? AND expires_at > ? ORDER BY blocked_at, ip`, BlockTypeTemporary, now.UTC().Unix())
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var block IPBlock
			var blockedAt, expiresAt int64
			var autoBlocked bool
			if err := rows.Scan(&block.IP, &block.CIDR, &block.Type, &block.Reason, &blockedAt, &expiresAt, &block.OffenseCount, &autoBlocked); err != nil {
				return err
			}
			block.BlockedAt = time.Unix(blockedAt, 0).UTC()
			expiry := time.Unix(expiresAt, 0).UTC()
			block.ExpiresAt = &expiry
			block.AutoBlocked = autoBlocked
			blocks = append(blocks, block)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("load active temporary IP blocks: %w", err)
	}
	return blocks, nil
}

func (s *Store) CleanupExpiredTemporaryIPBlocks(ctx context.Context, now time.Time) (int64, error) {
	if now.IsZero() {
		return 0, errors.New("IP block cleanup time is required")
	}
	cutoff := now.UTC().Unix()
	var deleted int64
	for {
		ips := make([]string, 0, 500)
		err := s.Read(ctx, func(ctx context.Context, db *sql.DB) error {
			rows, err := db.QueryContext(ctx, `SELECT ip FROM ip_blocks WHERE type = ? AND expires_at <= ? ORDER BY expires_at, ip LIMIT 500`, BlockTypeTemporary, cutoff)
			if err != nil {
				return err
			}
			defer func() { _ = rows.Close() }()
			for rows.Next() {
				var ip string
				if err := rows.Scan(&ip); err != nil {
					return err
				}
				ips = append(ips, ip)
			}
			return rows.Err()
		})
		if err != nil {
			return deleted, fmt.Errorf("select expired temporary IP blocks: %w", err)
		}
		if len(ips) == 0 {
			return deleted, nil
		}
		batchDeleted := int64(0)
		err = s.Write(ctx, func(tx *sql.Tx) error {
			for _, ip := range ips {
				result, err := tx.ExecContext(ctx, `DELETE FROM ip_blocks WHERE ip = ? AND type = ? AND expires_at <= ?`, ip, BlockTypeTemporary, cutoff)
				if err != nil {
					return err
				}
				count, err := result.RowsAffected()
				if err != nil {
					return err
				}
				batchDeleted += count
			}
			return nil
		})
		if err != nil {
			return deleted, fmt.Errorf("delete expired temporary IP blocks: %w", err)
		}
		deleted += batchDeleted
		if len(ips) < 500 {
			return deleted, nil
		}
	}
}

func normalizeTemporaryIPBlock(block IPBlock) (IPBlock, error) {
	if block.Type != BlockTypeTemporary {
		return IPBlock{}, errors.New("only temporary IP blocks can be persisted")
	}
	ip, err := normalizeBlockAddress(block.IP)
	if err != nil {
		return IPBlock{}, err
	}
	block.IP = ip
	block.CIDR = strings.TrimSpace(block.CIDR)
	if block.CIDR != "" {
		prefix, err := netip.ParsePrefix(block.CIDR)
		if err != nil || prefix.Addr().Zone() != "" {
			return IPBlock{}, errors.New("temporary IP block CIDR is invalid")
		}
		block.CIDR = prefix.Masked().String()
	}
	block.Reason = strings.TrimSpace(block.Reason)
	if block.Reason == "" {
		return IPBlock{}, errors.New("temporary IP block reason is required")
	}
	if block.BlockedAt.IsZero() || block.ExpiresAt == nil || block.OffenseCount < 0 {
		return IPBlock{}, errors.New("temporary IP block time and non-negative offense count are required")
	}
	block.BlockedAt = block.BlockedAt.UTC().Truncate(time.Second)
	expiresAt := block.ExpiresAt.UTC().Truncate(time.Second)
	if !expiresAt.Equal(block.BlockedAt.Add(temporaryIPBlockDuration)) {
		return IPBlock{}, errors.New("temporary IP block duration must be one hour")
	}
	block.ExpiresAt = &expiresAt
	block.AutoBlocked = true
	return block, nil
}

func normalizeBlockAddress(value string) (string, error) {
	address, err := netip.ParseAddr(strings.TrimSpace(value))
	if err != nil || address.Zone() != "" {
		return "", errors.New("IP block address is invalid")
	}
	return address.Unmap().String(), nil
}
