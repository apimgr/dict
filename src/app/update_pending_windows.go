//go:build windows

package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

func readPendingServerUpdate(path, _ string) (pendingServerUpdate, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return pendingServerUpdate{}, errors.New("pending update record path is invalid")
	}
	handle, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return pendingServerUpdate{}, errors.New("pending update record cannot be opened safely")
	}
	file := os.NewFile(uintptr(handle), "pending-server-update")
	var information windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &information); err != nil {
		_ = file.Close()
		return pendingServerUpdate{}, errors.New("pending update record metadata cannot be read")
	}
	if information.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || information.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
		_ = file.Close()
		return pendingServerUpdate{}, errors.New("pending update record is not a regular file")
	}
	size := int64(information.FileSizeHigh)<<32 | int64(information.FileSizeLow)
	if size < 0 || size > 4096 {
		_ = file.Close()
		return pendingServerUpdate{}, errors.New("pending update record size is invalid")
	}
	contents, readErr := io.ReadAll(io.LimitReader(file, 4097))
	closeErr := file.Close()
	if readErr != nil || closeErr != nil || len(contents) > 4096 {
		return pendingServerUpdate{}, errors.New("pending update record cannot be read safely")
	}
	return decodePendingServerUpdate(path, contents)
}

func pendingServerUpdateModeValid(info os.FileInfo) bool {
	return info.Mode().IsRegular()
}

func writeServerUpdateRollbackNotice(dataDirectory string, notice serverUpdateRollbackNotice, owner string) error {
	name := notice.AttemptedVersion + ".rolled_back"
	if err := validateServerUpdateRollbackNotice(name, notice); err != nil {
		return err
	}
	contents, err := json.Marshal(notice)
	if err != nil {
		return errors.New("encode server update rollback notice failed")
	}
	updateDirectory := filepath.Join(dataDirectory, "update")
	directory, err := openStagedUpdateDirectory(updateDirectory, owner)
	if err != nil {
		return fmt.Errorf("open server update rollback notice directory: %w", err)
	}
	if err := createStagedUpdateFile(directory, name, append(contents, '\n'), owner); err != nil {
		_ = directory.Close()
		return fmt.Errorf("write server update rollback notice: %w", err)
	}
	syncErr := directory.Sync()
	closeErr := directory.Close()
	return errors.Join(syncErr, closeErr)
}

func takeServerUpdateRollbackNotices(dataDirectory string) ([]consumedServerUpdateRollbackNotice, error) {
	updateDirectory := filepath.Join(dataDirectory, "update")
	if _, err := os.Lstat(updateDirectory); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, fmt.Errorf("inspect server update rollback notice directory: %w", err)
	}
	owner := currentStagedUpdateOwner()
	directory, err := openStagedUpdateDirectory(updateDirectory, owner)
	if err != nil {
		return nil, fmt.Errorf("open server update rollback notice directory: %w", err)
	}
	defer directory.Close()
	entries, err := directory.ReadDir(-1)
	if err != nil {
		return nil, fmt.Errorf("list server update rollback notices: %w", err)
	}
	consumed := make([]consumedServerUpdateRollbackNotice, 0)
	for _, entry := range entries {
		name := entry.Name()
		if !validServerUpdateVersionMarker(name, ".rolled_back") {
			continue
		}
		file, err := openStagedUpdateFile(directory, name, owner, 4096)
		if err != nil {
			return consumed, err
		}
		contents, readErr := io.ReadAll(io.LimitReader(file, 4097))
		closeErr := file.Close()
		if readErr != nil || closeErr != nil || len(contents) > 4096 {
			return consumed, errors.Join(errors.New("read server update rollback notice failed"), readErr, closeErr)
		}
		notice, err := decodeServerUpdateRollbackNotice(name, contents)
		if err != nil {
			return consumed, err
		}
		consumedName := strings.TrimSuffix(name, ".rolled_back") + ".rolled_back.consumed"
		if err := os.Rename(filepath.Join(updateDirectory, name), filepath.Join(updateDirectory, consumedName)); err != nil {
			return consumed, fmt.Errorf("consume server update rollback notice: %w", err)
		}
		consumed = append(consumed, consumedServerUpdateRollbackNotice{Notice: notice})
	}
	if len(consumed) > 0 {
		if err := directory.Sync(); err != nil {
			return consumed, fmt.Errorf("sync consumed server update rollback notices: %w", err)
		}
	}
	return consumed, nil
}

func finishServerUpdateRollbackNotice(dataDirectory string, notice serverUpdateRollbackNotice, delivered bool) error {
	name := notice.AttemptedVersion + ".rolled_back.consumed"
	if !validServerUpdateVersionMarker(name, ".rolled_back.consumed") {
		return errors.New("consumed server update rollback notice name is invalid")
	}
	updateDirectory := filepath.Join(dataDirectory, "update")
	owner := currentStagedUpdateOwner()
	directory, err := openStagedUpdateDirectory(updateDirectory, owner)
	if err != nil {
		return fmt.Errorf("open consumed rollback notice directory: %w", err)
	}
	defer directory.Close()
	path := filepath.Join(updateDirectory, name)
	if delivered {
		if err := removeStagedUpdateEntries(directory, name); err != nil {
			return err
		}
		return directory.Sync()
	}
	restoredName := notice.AttemptedVersion + ".rolled_back"
	if _, err := os.Lstat(filepath.Join(updateDirectory, restoredName)); err == nil {
		return errors.New("server update rollback notice already exists")
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect server update rollback notice: %w", err)
	}
	if err := os.Rename(path, filepath.Join(updateDirectory, restoredName)); err != nil {
		return err
	}
	return directory.Sync()
}
