package app

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/apimgr/dict/src/common/timestamp"
	"github.com/apimgr/dict/src/config"
)

type maintenanceState struct {
	EpisodeID   string `json:"episode_id"`
	Reason      string `json:"reason"`
	Since       string `json:"since"`
	Phase       string `json:"phase"`
	Attempts    int    `json:"attempts,omitempty"`
	Exhausted   bool   `json:"exhausted,omitempty"`
	Cause       string `json:"cause,omitempty"`
	Status      string `json:"status,omitempty"`
	RecoveredAt string `json:"recovered_at,omitempty"`
}

func newMaintenanceState(since time.Time) (maintenanceState, error) {
	episodeID, err := newMaintenanceEpisodeID(since)
	if err != nil {
		return maintenanceState{}, err
	}
	return maintenanceState{
		EpisodeID: episodeID,
		Reason:    "database_unavailable",
		Since:     since.UTC().Truncate(time.Second).Format(time.RFC3339),
		Phase:     "open",
	}, nil
}

func newMaintenanceEpisodeID(now time.Time) (string, error) {
	var value [16]byte
	if _, err := rand.Read(value[:]); err != nil {
		return "", fmt.Errorf("generate maintenance episode id: %w", err)
	}
	milliseconds := uint64(now.UTC().UnixMilli())
	value[0] = byte(milliseconds >> 40)
	value[1] = byte(milliseconds >> 32)
	value[2] = byte(milliseconds >> 24)
	value[3] = byte(milliseconds >> 16)
	value[4] = byte(milliseconds >> 8)
	value[5] = byte(milliseconds)
	value[6] = (value[6] & 0x0f) | 0x70
	value[8] = (value[8] & 0x3f) | 0x80
	encoded := hex.EncodeToString(value[:])
	return encoded[:8] + "-" + encoded[8:12] + "-" + encoded[12:16] + "-" + encoded[16:20] + "-" + encoded[20:], nil
}

func loadMaintenanceState(dataDirectory string) (*maintenanceState, error) {
	path, err := config.SafeFilePath(dataDirectory, "maintenance-state.json")
	if err != nil {
		return nil, fmt.Errorf("resolve maintenance state path: %w", err)
	}
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("inspect maintenance state: %w", err)
	}
	if !info.Mode().IsRegular() || info.Size() > 4096 {
		return nil, errors.New("maintenance state must be a regular file no larger than 4 KiB")
	}
	if info.Mode().Perm() != 0600 {
		if err := os.Chmod(path, 0600); err != nil {
			return nil, fmt.Errorf("set maintenance state permissions: %w", err)
		}
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read maintenance state: %w", err)
	}
	var state maintenanceState
	if err := json.Unmarshal(contents, &state); err != nil {
		return nil, errors.New("maintenance state is invalid")
	}
	if err := validateMaintenanceState(state); err != nil {
		return nil, err
	}
	if state.Attempts < 0 {
		return nil, errors.New("maintenance state fields are invalid")
	}
	return &state, nil
}

func saveMaintenanceState(dataDirectory string, state maintenanceState) error {
	if err := validateMaintenanceState(state); err != nil {
		return err
	}
	if state.Attempts < 0 {
		return errors.New("maintenance state fields are invalid")
	}
	since, err := timestamp.Parse(state.Since)
	if err != nil {
		return errors.New("maintenance state timestamp is invalid")
	}
	state.Since = since.UTC().Truncate(time.Second).Format(time.RFC3339)
	path, err := config.SafeFilePath(dataDirectory, "maintenance-state.json")
	if err != nil {
		return fmt.Errorf("resolve maintenance state path: %w", err)
	}
	if info, statErr := os.Lstat(path); statErr == nil && !info.Mode().IsRegular() {
		return errors.New("maintenance state path is not a regular file")
	} else if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
		return fmt.Errorf("inspect maintenance state: %w", statErr)
	}
	temporary, err := os.CreateTemp(filepath.Dir(path), ".maintenance-state-*")
	if err != nil {
		return fmt.Errorf("create maintenance state: %w", err)
	}
	temporaryPath := temporary.Name()
	defer func() { _ = os.Remove(temporaryPath) }()
	if err := temporary.Chmod(0600); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("set maintenance state permissions: %w", err)
	}
	if err := json.NewEncoder(temporary).Encode(state); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("encode maintenance state: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("sync maintenance state: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close maintenance state: %w", err)
	}
	if err := os.Rename(temporaryPath, path); err != nil {
		return fmt.Errorf("replace maintenance state: %w", err)
	}
	return syncMaintenanceStateDirectory(filepath.Dir(path))
}

func clearMaintenanceState(dataDirectory string) error {
	path, err := config.SafeFilePath(dataDirectory, "maintenance-state.json")
	if err != nil {
		return fmt.Errorf("resolve maintenance state path: %w", err)
	}
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect maintenance state: %w", err)
	}
	if !info.Mode().IsRegular() {
		return errors.New("maintenance state path is not a regular file")
	}
	if err := os.Remove(path); err != nil {
		return fmt.Errorf("remove maintenance state: %w", err)
	}
	return syncMaintenanceStateDirectory(filepath.Dir(path))
}

func validateMaintenanceState(state maintenanceState) error {
	if !validMaintenanceEpisodeID(state.EpisodeID) || state.Reason != "database_unavailable" || state.Attempts < 0 {
		return errors.New("maintenance state fields are invalid")
	}
	since, err := timestamp.Parse(state.Since)
	if err != nil || !strings.HasSuffix(state.Since, "Z") || since.Location() != time.UTC {
		return errors.New("maintenance state timestamp is invalid")
	}
	switch state.Phase {
	case "open":
		if state.Cause != "" || state.Status != "" || state.RecoveredAt != "" {
			return errors.New("open maintenance state has recovery fields")
		}
	case "recovery_confirmed", "notification_suppressed", "notification_attempted":
		if state.Cause != "self_healing" && state.Cause != "operator_restart" {
			return errors.New("maintenance recovery cause is invalid")
		}
		if state.Status != "healthy" && state.Status != "degraded" {
			return errors.New("maintenance recovery status is invalid")
		}
		recoveredAt, err := timestamp.Parse(state.RecoveredAt)
		if err != nil || !strings.HasSuffix(state.RecoveredAt, "Z") || recoveredAt.Location() != time.UTC {
			return errors.New("maintenance recovery timestamp is invalid")
		}
	default:
		return errors.New("maintenance state phase is invalid")
	}
	return nil
}

func validMaintenanceEpisodeID(value string) bool {
	if len(value) != 36 || value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' {
		return false
	}
	encoded := strings.ReplaceAll(value, "-", "")
	decoded, err := hex.DecodeString(encoded)
	return err == nil && len(decoded) == 16 && decoded[6]>>4 == 7 && decoded[8]>>6 == 2
}

func maintenanceStateIsTerminal(state maintenanceState) bool {
	return state.Phase == "notification_suppressed" || state.Phase == "notification_attempted"
}

func syncMaintenanceStateDirectory(directory string) error {
	file, err := os.Open(directory)
	if err != nil {
		return fmt.Errorf("open maintenance state directory for sync: %w", err)
	}
	defer func() { _ = file.Close() }()
	if err := file.Sync(); err != nil {
		return fmt.Errorf("sync maintenance state directory: %w", err)
	}
	return nil
}
