//go:build !windows

package app

import (
	"fmt"
	"log"
	"os"
	"os/user"
	"regexp"
	"strconv"

	"github.com/apimgr/dict/src/config"
)

var auditFileNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

func applyStartupAuditPermissions(paths config.Paths, groupName, fileName string, uid, gid int) (int, error) {
	if fileName == "" || !auditFileNamePattern.MatchString(fileName) {
		fileName = "audit.log"
	}
	mode := os.FileMode(0700)
	fileMode := os.FileMode(0600)
	if paths.System {
		mode = 0755
	}
	groupID := -1
	if paths.System && groupName != "" {
		group, err := user.LookupGroup(groupName)
		if err != nil {
			log.Printf("WARN: unknown audit log group %q; using private audit permissions", groupName)
		} else if parsed, parseErr := strconv.Atoi(group.Gid); parseErr != nil {
			log.Printf("WARN: invalid audit log group %q; using private audit permissions", groupName)
		} else {
			groupID = parsed
			mode = 02750
			fileMode = 0640
		}
	} else if !paths.System && groupName != "" {
		log.Printf("WARN: logging.audit_log.group is ignored in user mode")
	}
	if groupID >= 0 {
		if err := os.Chown(paths.Log, uid, groupID); err != nil {
			return -1, fmt.Errorf("set audit log directory group: %w", err)
		}
	} else if paths.System {
		if err := os.Chown(paths.Log, uid, gid); err != nil {
			return -1, fmt.Errorf("set audit log directory owner: %w", err)
		}
	}
	if err := os.Chmod(paths.Log, mode); err != nil {
		return -1, fmt.Errorf("set audit log directory permissions: %w", err)
	}
	auditPath, err := config.SafeFilePath(paths.Log, fileName)
	if err != nil {
		return -1, fmt.Errorf("resolve audit log path: %w", err)
	}
	if info, statErr := os.Lstat(auditPath); statErr == nil {
		if !info.Mode().IsRegular() {
			return -1, fmt.Errorf("audit log path is not a regular file: %s", auditPath)
		}
	} else if !os.IsNotExist(statErr) {
		return -1, fmt.Errorf("inspect audit log path: %w", statErr)
	}
	file, err := os.OpenFile(auditPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, fileMode)
	if err != nil {
		return -1, fmt.Errorf("create audit log: %w", err)
	}
	if groupID >= 0 {
		if err := file.Chown(uid, groupID); err != nil {
			_ = file.Close()
			return -1, fmt.Errorf("set audit log ownership: %w", err)
		}
	} else if paths.System {
		if err := file.Chown(uid, gid); err != nil {
			_ = file.Close()
			return -1, fmt.Errorf("set audit log ownership: %w", err)
		}
	}
	if err := file.Chmod(fileMode); err != nil {
		_ = file.Close()
		return -1, fmt.Errorf("set audit log permissions: %w", err)
	}
	if err := file.Close(); err != nil {
		return -1, fmt.Errorf("close audit log: %w", err)
	}
	return groupID, nil
}
