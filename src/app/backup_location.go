package app

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"sort"
	"strings"
)

type backupLocationState struct {
	Primary     string   `json:"primary"`
	Directories []string `json:"directories"`
}

func chooseBackupDirectory(primary, dataDirectory, projectName string) (string, string, error) {
	fallback := filepath.Join(dataDirectory, "backup")
	statePath := filepath.Join(dataDirectory, "backup.state")
	state := backupLocationState{Primary: primary}
	if raw, err := os.ReadFile(statePath); err == nil {
		if err := json.Unmarshal(raw, &state); err != nil || state.Primary != primary {
			return "", fallback, errors.New("backup.state is invalid or belongs to another primary directory")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", fallback, fmt.Errorf("read backup.state: %w", err)
	}
	primaryAvailable := backupDirectoryAvailable(primary, state, projectName)
	fallbackAvailable := backupDirectoryAvailable(fallback, state, projectName)
	if primaryAvailable {
		if err := syncFallbackBackups(fallback, primary, projectName); err != nil {
			fmt.Fprintf(os.Stderr, "WARN: backup fallback sync from %s to %s failed: %v\n", fallback, primary, err)
		}
		return primary, fallback, nil
	}
	if fallbackAvailable {
		fmt.Fprintf(os.Stderr, "WARN: backup directory %s is unavailable; using fallback %s\n", primary, fallback)
		return fallback, fallback, nil
	}
	return "", fallback, fmt.Errorf("backup.failed: neither backup directory %s nor fallback %s is available for the running user %s", primary, fallback, runningUserName())
}

func backupDirectoryAvailable(directory string, state backupLocationState, projectName string) bool {
	if err := os.MkdirAll(directory, 0700); err != nil {
		return false
	}
	if containsPath(state.Directories, directory) {
		if _, err := os.Stat(filepath.Join(directory, "."+projectName+"-backup")); err != nil {
			return false
		}
	}
	probe, err := os.CreateTemp(directory, ".backup-probe-*")
	if err != nil {
		return false
	}
	path := probe.Name()
	_, writeErr := probe.Write([]byte("probe"))
	closeErr := probe.Close()
	removeErr := os.Remove(path)
	return writeErr == nil && closeErr == nil && removeErr == nil
}

func syncFallbackBackups(fallback, primary, projectName string) error {
	if fallback == primary {
		return nil
	}
	entries, err := os.ReadDir(fallback)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var names []string
	for _, entry := range entries {
		if entry.IsDir() || !isProjectBackupName(entry.Name(), projectName) {
			continue
		}
		names = append(names, entry.Name())
	}
	sort.Slice(names, func(i, j int) bool {
		fullI := strings.Contains(names[i], "_backup_")
		fullJ := strings.Contains(names[j], "_backup_")
		if fullI != fullJ {
			return fullI
		}
		return names[i] < names[j]
	})
	for _, name := range names {
		source := filepath.Join(fallback, name)
		destination := filepath.Join(primary, name)
		if existing, statErr := os.Stat(destination); statErr == nil {
			local, localErr := os.Stat(source)
			if localErr != nil {
				return localErr
			}
			if !local.ModTime().After(existing.ModTime()) {
				if err := os.Remove(source); err != nil {
					return err
				}
				continue
			}
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return statErr
		}
		temporary, err := os.CreateTemp(primary, ".backup-sync-*.tmp")
		if err != nil {
			return err
		}
		temporaryPath := temporary.Name()
		if err := temporary.Close(); err != nil {
			_ = os.Remove(temporaryPath)
			return err
		}
		if err := copyVerifiedBackup(source, temporaryPath); err != nil {
			_ = os.Remove(temporaryPath)
			return err
		}
		if err := os.Rename(temporaryPath, destination); err != nil {
			_ = os.Remove(temporaryPath)
			return err
		}
		if err := os.Remove(source); err != nil {
			return err
		}
	}
	return nil
}

func copyVerifiedBackup(source, destination string) error {
	input, err := os.Open(source)
	if err != nil {
		return err
	}
	defer func() { _ = input.Close() }()
	output, err := os.OpenFile(destination, os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	hashSource := sha256.New()
	hashCopied := sha256.New()
	if _, err := io.Copy(io.MultiWriter(output, hashSource), input); err != nil {
		_ = output.Close()
		return err
	}
	if err := output.Sync(); err != nil {
		_ = output.Close()
		return err
	}
	if err := output.Close(); err != nil {
		return err
	}
	verify, err := os.Open(destination)
	if err != nil {
		return err
	}
	if _, err := io.Copy(hashCopied, verify); err != nil {
		_ = verify.Close()
		return err
	}
	if err := verify.Close(); err != nil {
		return err
	}
	if !equalHexHash(hashSource.Sum(nil), hashCopied.Sum(nil)) {
		return errors.New("backup sync checksum mismatch")
	}
	return nil
}

func recordBackupDirectory(dataDirectory, primary, actual, projectName string) error {
	statePath := filepath.Join(dataDirectory, "backup.state")
	state := backupLocationState{Primary: primary}
	if raw, err := os.ReadFile(statePath); err == nil {
		if err := json.Unmarshal(raw, &state); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	state.Primary = primary
	if !containsPath(state.Directories, actual) {
		state.Directories = append(state.Directories, actual)
	}
	marker := filepath.Join(actual, "."+projectName+"-backup")
	if err := os.WriteFile(marker, []byte("backup directory\n"), 0600); err != nil {
		return err
	}
	sort.Strings(state.Directories)
	raw, err := json.Marshal(state)
	if err != nil {
		return err
	}
	temporary := statePath + ".tmp"
	if err := os.WriteFile(temporary, raw, 0600); err != nil {
		return err
	}
	if err := os.Rename(temporary, statePath); err != nil {
		_ = os.Remove(temporary)
		return err
	}
	return nil
}

func equalHexHash(left, right []byte) bool {
	return hex.EncodeToString(left) == hex.EncodeToString(right)
}

func containsPath(paths []string, target string) bool {
	for _, path := range paths {
		if path == target {
			return true
		}
	}
	return false
}

func isProjectBackupName(name, projectName string) bool {
	return (len(name) > len(projectName) && (name[:len(projectName)+1] == projectName+"_" || name[:len(projectName)+1] == projectName+"-")) && (filepath.Ext(name) == ".gz" || filepath.Ext(name) == ".enc")
}

func runningUserName() string {
	current, err := user.Current()
	if err != nil || current.Username == "" {
		return "unknown"
	}
	return current.Username
}
