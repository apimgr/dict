//go:build windows

package app

import (
	"os/user"

	"github.com/apimgr/dict/src/config"
)

func startupUserGroup() string {
	account, err := user.Current()
	if err != nil {
		return "unknown"
	}
	return account.Username
}

func prepareServiceAccount(config.Paths, bool) error { return nil }

func dropServicePrivileges(_ config.Paths, _ string, _ bool, beforeDrop func(uid, gid int) (int, error)) error {
	if beforeDrop != nil {
		_, err := beforeDrop(0, 0)
		return err
	}
	return nil
}
