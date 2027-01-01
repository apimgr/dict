package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

var (
	errServerUpdatePending   = errors.New("a server update is already pending")
	errServerUpdateRestarted = errors.New("server update recovery restarted the server")
)

type pendingServerUpdate struct {
	PreviousVersion  string `json:"previous_version"`
	AttemptedVersion string `json:"attempted_version"`
	InstallPath      string `json:"install_path"`
	Attempt          string `json:"attempt,omitempty"`
}

type serverUpdateRollbackNotice struct {
	PreviousVersion  string `json:"previous_version"`
	AttemptedVersion string `json:"attempted_version"`
	FailureStage     string `json:"failure_stage"`
	Reason           string `json:"reason"`
}

type consumedServerUpdateRollbackNotice struct {
	Notice serverUpdateRollbackNotice
}

func writePendingServerUpdate(path string, record pendingServerUpdate) error {
	if err := validatePendingServerUpdate(path, record); err != nil {
		return err
	}
	directory := filepath.Dir(path)
	directoryInfo, err := os.Lstat(directory)
	if err != nil {
		return fmt.Errorf("inspect pending update directory: %w", err)
	}
	if !directoryInfo.IsDir() || directoryInfo.Mode()&os.ModeSymlink != 0 {
		return errors.New("pending update directory is not a regular directory")
	}
	if _, err := os.Lstat(path); err == nil {
		return errors.New("pending server update record already exists")
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect pending server update record: %w", err)
	}
	contents, err := json.Marshal(record)
	if err != nil {
		return fmt.Errorf("encode pending server update record: %w", err)
	}
	contents = append(contents, '\n')
	temporary, err := os.CreateTemp(directory, ".dict-update-pending-*")
	if err != nil {
		return fmt.Errorf("create pending server update record: %w", err)
	}
	temporaryPath := temporary.Name()
	defer func() {
		_ = os.Remove(temporaryPath)
	}()
	if err := temporary.Chmod(0600); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("set pending server update permissions: %w", err)
	}
	if _, err := temporary.Write(contents); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("write pending server update record: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("sync pending server update record: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close pending server update record: %w", err)
	}
	if err := os.Link(temporaryPath, path); err != nil {
		return fmt.Errorf("publish pending server update record: %w", err)
	}
	dir, err := os.Open(directory)
	if err != nil {
		return fmt.Errorf("open pending update directory for sync: %w", err)
	}
	syncErr := dir.Sync()
	closeErr := dir.Close()
	if syncErr != nil || closeErr != nil {
		return errors.Join(errors.New("sync pending update directory failed"), syncErr, closeErr)
	}
	return nil
}

func validatePendingServerUpdate(path string, record pendingServerUpdate) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || strings.TrimSpace(record.PreviousVersion) == "" || strings.TrimSpace(record.AttemptedVersion) == "" || !filepath.IsAbs(record.InstallPath) || filepath.Clean(record.InstallPath) != record.InstallPath {
		return errors.New("pending server update record is invalid")
	}
	if record.Attempt != "" && record.Attempt != record.AttemptedVersion {
		return errors.New("pending server update attempt does not match its version")
	}
	return nil
}

func decodePendingServerUpdate(path string, contents []byte) (pendingServerUpdate, error) {
	decoder := json.NewDecoder(strings.NewReader(string(contents)))
	decoder.DisallowUnknownFields()
	var record pendingServerUpdate
	if err := decoder.Decode(&record); err != nil {
		return pendingServerUpdate{}, errors.New("pending server update record is invalid")
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return pendingServerUpdate{}, errors.New("pending server update record has trailing data")
	}
	if err := validatePendingServerUpdate(path, record); err != nil {
		return pendingServerUpdate{}, err
	}
	return record, nil
}

func removePendingServerUpdate(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect pending server update record: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || !pendingServerUpdateModeValid(info) {
		return errors.New("pending server update record is not a private regular file")
	}
	if err := os.Remove(path); err != nil {
		return fmt.Errorf("remove pending server update record: %w", err)
	}
	return nil
}

func hasPendingServerUpdate(executablePath string) (bool, error) {
	resolved, err := filepath.EvalSymlinks(executablePath)
	if err != nil {
		return false, fmt.Errorf("resolve installed server path: %w", err)
	}
	resolved, err = filepath.Abs(resolved)
	if err != nil {
		return false, fmt.Errorf("resolve installed server path: %w", err)
	}
	pendingPath := resolved + ".update-pending.json"
	info, err := os.Lstat(pendingPath)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("inspect pending server update record: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || !pendingServerUpdateModeValid(info) {
		return false, errors.New("pending server update record is not a private regular file")
	}
	return true, nil
}

func matchingServerUpdateAttempt(attempt, runningVersion string) bool {
	if attempt == "" || attempt != runningVersion {
		return false
	}
	_, valid := parseServerReleaseVersion(attempt)
	return valid
}

func writeServerUpdateReadyMarker(dataDirectory, version string) error {
	if !matchingServerUpdateAttempt(version, version) || strings.ContainsAny(version, `/\\`) {
		return errors.New("update readiness version is invalid")
	}
	updateDirectory := filepath.Join(dataDirectory, "update")
	directory, err := openStagedUpdateDirectory(updateDirectory, currentStagedUpdateOwner())
	if err != nil {
		return fmt.Errorf("open update readiness directory: %w", err)
	}
	markerPath := filepath.Join(updateDirectory, version+".ready")
	writeErr := writeExclusiveUpdateFile(markerPath, []byte(version+"\n"), 0600)
	var syncErr error
	if writeErr == nil {
		syncErr = directory.Sync()
	}
	closeErr := directory.Close()
	if writeErr != nil || syncErr != nil || closeErr != nil {
		return errors.Join(errors.New("write update readiness marker failed"), writeErr, syncErr, closeErr)
	}
	return nil
}

func validUpdateAttemptName(name string) bool {
	for _, suffix := range []string{".attempt", ".attempt.consumed", ".rolled_back", ".rolled_back.consumed", ".ready"} {
		if validServerUpdateVersionMarker(name, suffix) {
			return true
		}
	}
	return false
}

func validateServerUpdateRollbackNotice(name string, notice serverUpdateRollbackNotice) error {
	_, previousVersionValid := parseServerReleaseVersion(notice.PreviousVersion)
	if !validServerUpdateVersionMarker(name, ".rolled_back") || !matchingServerUpdateAttempt(notice.AttemptedVersion, notice.AttemptedVersion) || !previousVersionValid || notice.PreviousVersion == notice.AttemptedVersion {
		return errors.New("server update rollback notice identity is invalid")
	}
	if strings.TrimSuffix(name, ".rolled_back") != notice.AttemptedVersion || rollbackNoticeReason(notice.FailureStage) == "" {
		return errors.New("server update rollback notice stage is invalid")
	}
	if notice.Reason != rollbackNoticeReason(notice.FailureStage) {
		return errors.New("server update rollback notice reason is invalid")
	}
	return nil
}

func rollbackNoticeReason(stage string) string {
	switch stage {
	case "restart":
		return "updated server service could not be restarted"
	case "readiness":
		return "updated server did not become ready"
	case "stop":
		return "updated server could not be stopped before rollback"
	case "restore":
		return "previous server binary could not be restored"
	default:
		return ""
	}
}

func decodeServerUpdateRollbackNotice(name string, contents []byte) (serverUpdateRollbackNotice, error) {
	decoder := json.NewDecoder(strings.NewReader(string(contents)))
	decoder.DisallowUnknownFields()
	var notice serverUpdateRollbackNotice
	if err := decoder.Decode(&notice); err != nil {
		return serverUpdateRollbackNotice{}, errors.New("server update rollback notice is invalid")
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return serverUpdateRollbackNotice{}, errors.New("server update rollback notice has trailing data")
	}
	if err := validateServerUpdateRollbackNotice(name, notice); err != nil {
		return serverUpdateRollbackNotice{}, err
	}
	return notice, nil
}

func validServerUpdateVersionMarker(name, suffix string) bool {
	version := strings.TrimSuffix(name, suffix)
	if version == name || strings.ContainsAny(version, `/\\`) || version == "" {
		return false
	}
	_, valid := parseServerReleaseVersion(version)
	return valid && name == version+suffix
}

func removeUpdateMarker(dataDirectory, version, suffix string, expectedOwners ...string) error {
	if !validServerUpdateVersionMarker(version+suffix, suffix) {
		return errors.New("update marker version is invalid")
	}
	updateDirectory := filepath.Join(dataDirectory, "update")
	if _, err := os.Lstat(updateDirectory); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return fmt.Errorf("inspect update marker directory: %w", err)
	}
	expectedOwner := currentStagedUpdateOwner()
	if len(expectedOwners) > 0 && expectedOwners[0] != "" {
		expectedOwner = expectedOwners[0]
	}
	directory, err := openStagedUpdateDirectory(updateDirectory, expectedOwner)
	if err != nil {
		return fmt.Errorf("open update marker directory: %w", err)
	}
	removeErr := removeStagedUpdateEntries(directory, version+suffix)
	closeErr := directory.Close()
	return errors.Join(removeErr, closeErr)
}

func clearStagedServerRelease(dataDirectory string, expectedOwners ...string) error {
	updateDirectory := filepath.Join(dataDirectory, "update")
	if _, err := os.Lstat(updateDirectory); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return fmt.Errorf("inspect staged update directory: %w", err)
	}
	expectedOwner := currentStagedUpdateOwner()
	if len(expectedOwners) > 0 && expectedOwners[0] != "" {
		expectedOwner = expectedOwners[0]
	}
	directory, err := openStagedUpdateDirectory(updateDirectory, expectedOwner)
	if err != nil {
		return fmt.Errorf("open staged update directory: %w", err)
	}
	removeErr := removeStagedUpdateEntries(directory, "dict.new", "dict.new.sha256", "dict.new.version")
	closeErr := directory.Close()
	return errors.Join(removeErr, closeErr)
}

func matchingServerUpdateReadyMarker(dataDirectory, version string, expectedOwners ...string) (ready bool, resultErr error) {
	if !validServerUpdateVersionMarker(version+".ready", ".ready") {
		return false, errors.New("update readiness version is invalid")
	}
	updateDirectory := filepath.Join(dataDirectory, "update")
	markerPath := filepath.Join(updateDirectory, version+".ready")
	if _, err := os.Lstat(updateDirectory); errors.Is(err, os.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, fmt.Errorf("inspect update readiness directory: %w", err)
	}
	expectedOwner := currentStagedUpdateOwner()
	if len(expectedOwners) > 0 && expectedOwners[0] != "" {
		expectedOwner = expectedOwners[0]
	}
	directory, err := openStagedUpdateDirectory(updateDirectory, expectedOwner)
	if err != nil {
		return false, fmt.Errorf("open update readiness directory: %w", err)
	}
	defer func() {
		if closeErr := directory.Close(); closeErr != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close update readiness directory: %w", closeErr))
		}
	}()
	if _, err := os.Lstat(markerPath); errors.Is(err, os.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, fmt.Errorf("inspect update readiness marker: %w", err)
	}
	marker, err := openStagedUpdateFile(directory, version+".ready", expectedOwner, 64)
	if err != nil {
		return false, err
	}
	contents, readErr := io.ReadAll(io.LimitReader(marker, 65))
	closeErr := marker.Close()
	if readErr != nil || closeErr != nil || string(contents) != version+"\n" {
		return false, errors.Join(errors.New("update readiness marker is invalid"), readErr, closeErr)
	}
	return true, nil
}

func finalizePendingServerUpdate(currentPath, dataDirectory string, record pendingServerUpdate, expectedOwners ...string) error {
	if record.InstallPath != currentPath || record.AttemptedVersion == "" {
		return errors.New("pending server update does not match the installed binary")
	}
	ready, err := matchingServerUpdateReadyMarker(dataDirectory, record.AttemptedVersion, expectedOwners...)
	if err != nil {
		return err
	}
	if !ready {
		return errors.New("pending server update has no matching readiness marker")
	}
	if err := removeUpdateMarker(dataDirectory, record.AttemptedVersion, ".ready", expectedOwners...); err != nil {
		return err
	}
	if err := removeServerUpdateAttemptMarkers(dataDirectory, record.AttemptedVersion, expectedOwners...); err != nil {
		return err
	}
	if err := removePreviousServerBackup(currentPath); err != nil {
		return err
	}
	return removePendingServerUpdate(currentPath + ".update-pending.json")
}

func removeServerUpdateAttemptMarkers(dataDirectory, version string, expectedOwners ...string) error {
	if !matchingServerUpdateAttempt(version, version) {
		return errors.New("update attempt version is invalid")
	}
	updateDirectory := filepath.Join(dataDirectory, "update")
	if _, err := os.Lstat(updateDirectory); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return fmt.Errorf("inspect update attempt directory: %w", err)
	}
	expectedOwner := currentStagedUpdateOwner()
	if len(expectedOwners) > 0 && expectedOwners[0] != "" {
		expectedOwner = expectedOwners[0]
	}
	directory, err := openStagedUpdateDirectory(updateDirectory, expectedOwner)
	if err != nil {
		return fmt.Errorf("open update attempt directory: %w", err)
	}
	removeErr := removeStagedUpdateEntries(directory, version+".attempt", version+".attempt.consumed")
	closeErr := directory.Close()
	return errors.Join(removeErr, closeErr)
}

func consumeServerUpdateAttemptMarker(dataDirectory, version string) (consumed bool, resultErr error) {
	if !matchingServerUpdateAttempt(version, version) || strings.ContainsAny(version, `/\\`) {
		return false, errors.New("update attempt version is invalid")
	}
	updateDirectory := filepath.Join(dataDirectory, "update")
	if _, err := os.Lstat(updateDirectory); errors.Is(err, os.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, fmt.Errorf("inspect update attempt directory: %w", err)
	}
	directory, err := openStagedUpdateDirectory(updateDirectory, currentStagedUpdateOwner())
	if err != nil {
		return false, fmt.Errorf("open update attempt directory: %w", err)
	}
	defer func() {
		if closeErr := directory.Close(); closeErr != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close update attempt directory: %w", closeErr))
		}
	}()
	name := version + ".attempt"
	if _, err := os.Lstat(filepath.Join(updateDirectory, name)); errors.Is(err, os.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, fmt.Errorf("inspect update attempt marker: %w", err)
	}
	marker, err := openStagedUpdateFile(directory, name, currentStagedUpdateOwner(), 64)
	if err != nil {
		return false, err
	}
	markerInfo, statErr := marker.Stat()
	if statErr != nil || !markerInfo.Mode().IsRegular() || !pendingServerUpdateModeValid(markerInfo) {
		_ = marker.Close()
		return false, errors.New("update attempt marker is not a private regular file")
	}
	contents, readErr := io.ReadAll(io.LimitReader(marker, 65))
	closeErr := marker.Close()
	if readErr != nil || closeErr != nil || string(contents) != version+"\n" {
		return false, errors.Join(errors.New("update attempt marker is invalid"), readErr, closeErr)
	}
	consumedPath := filepath.Join(updateDirectory, version+".attempt.consumed")
	if _, err := os.Lstat(consumedPath); err == nil {
		return false, errors.New("update attempt marker was already consumed")
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, fmt.Errorf("inspect consumed update attempt marker: %w", err)
	}
	if err := os.Rename(filepath.Join(updateDirectory, name), consumedPath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("consume update attempt marker: %w", err)
	}
	if err := directory.Sync(); err != nil {
		return false, fmt.Errorf("sync consumed update attempt marker: %w", err)
	}
	return true, nil
}
