package svcmgr

import (
	"context"
	"errors"
)

// IsElevated reports whether the current process can install a system service.
func IsElevated() bool { return isElevated() }

// CanInstallSystemService reports whether the current process can prepare the
// active system manager and the required service account.
func CanInstallSystemService(manager Manager, service string) bool {
	return validServiceName(service) && canInstallSystemService(manager, service)
}

// InstallUser installs a service in the current user's service manager.
func InstallUser(ctx context.Context, manager Manager, service, organization, executable string) error {
	if ctx == nil || !validServiceName(service) || !validServiceName(organization) {
		return errors.New("invalid user service installation request")
	}
	installed, err := installUserService(ctx, manager, service, organization, executable)
	if err != nil {
		return err
	}
	if !installed {
		return ErrUnavailable
	}
	return nil
}

// RemoveUser disables or removes a service installed for the current user.
func RemoveUser(ctx context.Context, manager Manager, service, organization, launchdLabel string, uninstall bool) error {
	if ctx == nil || !validServiceName(service) || !validServiceName(organization) || !validServiceName(launchdLabel) {
		return errors.New("invalid user service removal request")
	}
	return removeUserService(ctx, manager, service, organization, launchdLabel, uninstall)
}
