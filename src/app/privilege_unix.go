//go:build !windows

package app

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/apimgr/dict/src/config"
	"github.com/apimgr/dict/src/svcmgr"
)

func startupUserGroup() string {
	uid, gid := os.Geteuid(), os.Getegid()
	userName, groupName := strconv.Itoa(uid), strconv.Itoa(gid)
	if account, err := user.LookupId(userName); err == nil {
		userName = account.Username
	}
	if group, err := user.LookupGroupId(groupName); err == nil {
		groupName = group.Name
	}
	return userName + " " + groupName
}

func prepareServiceAccount(paths config.Paths, enabled bool) error {
	if !enabled {
		return nil
	}
	identity, err := currentServiceIdentity()
	if err != nil {
		return err
	}
	if err := svcmgr.EnsureServiceAccount(context.Background(), identity.accountName, identity.organization); err != nil {
		return err
	}
	return os.Setenv("HOME", paths.Data)
}

func dropServicePrivileges(paths config.Paths, databaseDirectory string, enabled bool, beforeDrop func(uid, gid int) (int, error)) error {
	if !enabled || os.Geteuid() != 0 {
		if beforeDrop != nil {
			_, err := beforeDrop(os.Geteuid(), os.Getegid())
			return err
		}
		return nil
	}
	identity, err := currentServiceIdentity()
	if err != nil {
		return err
	}
	account, err := user.Lookup(identity.accountName)
	if err != nil {
		return fmt.Errorf("resolve service account %s: %w", identity.accountName, err)
	}
	uid, err := strconv.Atoi(account.Uid)
	if err != nil || uid <= 0 {
		return errors.New("service account has an invalid user id")
	}
	gid, err := strconv.Atoi(account.Gid)
	if err != nil || gid <= 0 {
		return errors.New("service account has an invalid group id")
	}
	groupIDs, err := account.GroupIds()
	if err != nil {
		return fmt.Errorf("resolve supplementary service groups: %w", err)
	}
	supplementary := make([]int, 0, len(groupIDs))
	for _, groupID := range groupIDs {
		parsed, parseErr := strconv.Atoi(groupID)
		if parseErr != nil {
			return fmt.Errorf("resolve service group id: %w", parseErr)
		}
		supplementary = append(supplementary, parsed)
	}
	pathsToOwn := []string{paths.Config, paths.Data, paths.Cache, paths.Log, filepath.Dir(paths.PID)}
	if databaseDirectory != "" && !pathWithin(databaseDirectory, paths.Data) {
		pathsToOwn = append(pathsToOwn, databaseDirectory)
	}
	for _, path := range pathsToOwn {
		excluded := []string(nil)
		if path == paths.Data {
			excluded, err = nestedPathExclusion(paths.Data, paths.Backup)
			if err != nil {
				return fmt.Errorf("resolve backup directory beneath data directory: %w", err)
			}
		}
		if err := changeTreeOwner(path, uid, gid, excluded...); err != nil {
			return fmt.Errorf("set service ownership for %s: %w", path, err)
		}
	}
	if err := changeSingleOwner(paths.Backup, uid, gid); err != nil {
		log.Printf("WARN: backup directory ownership could not be set for %s: %v", paths.Backup, err)
	}
	if beforeDrop != nil {
		extraGroup, err := beforeDrop(uid, gid)
		if err != nil {
			return err
		}
		if extraGroup >= 0 {
			supplementary = append(supplementary, extraGroup)
		}
	}
	if err := os.Setenv("HOME", paths.Data); err != nil {
		return fmt.Errorf("set service home directory: %w", err)
	}
	if err := syscall.Setgroups(supplementary); err != nil {
		return fmt.Errorf("set service supplementary groups: %w", err)
	}
	if err := syscall.Setgid(gid); err != nil {
		return fmt.Errorf("drop to service group: %w", err)
	}
	if err := syscall.Setuid(uid); err != nil {
		return fmt.Errorf("drop to service user: %w", err)
	}
	if os.Getuid() == 0 || os.Geteuid() == 0 {
		return errors.New("service privilege drop did not change the effective user")
	}
	probeBackupDirectory(paths.Backup, identity.accountName)
	return nil
}

func nestedPathExclusion(root, candidate string) ([]string, error) {
	rootPath, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	candidatePath, err := filepath.Abs(candidate)
	if err != nil {
		return nil, err
	}
	relative, err := filepath.Rel(rootPath, candidatePath)
	if err != nil || relative == "." || relative == ".." || filepath.IsAbs(relative) || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return nil, err
	}
	resolvedRoot, err := filepath.EvalSymlinks(rootPath)
	if err != nil {
		return nil, err
	}
	return []string{filepath.Join(resolvedRoot, relative)}, nil
}

func changeTreeOwner(root string, uid, gid int, excluded ...string) error {
	resolved, err := filepath.EvalSymlinks(root)
	if err != nil {
		return err
	}
	return filepath.WalkDir(resolved, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if isExcludedPath(path, excluded) {
			if entry.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		return changeOwner(path, info, uid, gid)
	})
}

func isExcludedPath(path string, excluded []string) bool {
	for _, excludedPath := range excluded {
		if pathWithin(path, excludedPath) {
			return true
		}
	}
	return false
}

func changeSingleOwner(path string, uid, gid int) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	return changeOwner(path, info, uid, gid)
}

func changeOwner(path string, info os.FileInfo, uid, gid int) error {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("read ownership for %s", path)
	}
	if int(stat.Uid) == uid && int(stat.Gid) == gid {
		return nil
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return os.Lchown(path, uid, gid)
	}
	return os.Chown(path, uid, gid)
}

func probeBackupDirectory(path, service string) {
	file, err := os.CreateTemp(path, ".dict-backup-probe-")
	if err == nil {
		name := file.Name()
		if closeErr := file.Close(); closeErr != nil {
			err = closeErr
		} else if removeErr := os.Remove(name); removeErr != nil {
			err = removeErr
		}
	}
	if err == nil {
		return
	}
	info, statErr := os.Stat(path)
	if statErr == nil {
		log.Printf("WARN: backup directory %s is not writable by service user %s (owner %s mode %04o): %v", path, service, ownerName(info), info.Mode().Perm(), err)
		return
	}
	log.Printf("WARN: backup directory %s is not writable by service user %s: %v", path, service, err)
}

func ownerName(info os.FileInfo) string {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return "unknown"
	}
	account, err := user.LookupId(strconv.FormatUint(uint64(stat.Uid), 10))
	if err != nil {
		return strconv.FormatUint(uint64(stat.Uid), 10)
	}
	return account.Username
}

func pathWithin(path, parent string) bool {
	relative, err := filepath.Rel(parent, path)
	return err == nil && relative != ".." && !filepath.IsAbs(relative) && !strings.HasPrefix(relative, ".."+string(filepath.Separator))
}
