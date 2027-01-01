//go:build windows

package app

import (
	"fmt"
	"log"
	"os"
	"regexp"

	"github.com/apimgr/dict/src/config"
)

var auditFileNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

func applyStartupAuditPermissions(paths config.Paths, groupName, fileName string, _, _ int) (int, error) {
	if groupName != "" && !paths.System {
		log.Printf("WARN: logging.audit_log.group is ignored in user mode")
	}
	if fileName == "" || !auditFileNamePattern.MatchString(fileName) {
		fileName = "audit.log"
	}
	directoryMode := os.FileMode(0700)
	if paths.System {
		directoryMode = 0755
	}
	if err := os.Chmod(paths.Log, directoryMode); err != nil {
		return -1, fmt.Errorf("set audit log directory permissions: %w", err)
	}
	path, err := config.SafeFilePath(paths.Log, fileName)
	if err != nil {
		return -1, fmt.Errorf("resolve audit log path: %w", err)
	}
	if info, statErr := os.Lstat(path); statErr == nil {
		if !info.Mode().IsRegular() {
			return -1, fmt.Errorf("audit log path is not a regular file: %s", path)
		}
	} else if !os.IsNotExist(statErr) {
		return -1, fmt.Errorf("inspect audit log path: %w", statErr)
	}
	file, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return -1, fmt.Errorf("create audit log: %w", err)
	}
	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		return -1, fmt.Errorf("set audit log permissions: %w", err)
	}
	if err := file.Close(); err != nil {
		return -1, fmt.Errorf("close audit log: %w", err)
	}
	return -1, nil
}
