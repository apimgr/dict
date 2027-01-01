//go:build !windows

package svcmgr

import (
	"context"
	"errors"
)

func controlWindowsService(context.Context, string, string) error {
	return errors.New("windows service control manager is unavailable on this platform")
}

func controlWindowsUserService(context.Context, string, string) error {
	return errors.New("windows user service control is unavailable on this platform")
}
