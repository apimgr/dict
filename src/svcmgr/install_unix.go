//go:build !windows

package svcmgr

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
)

type serviceAccountRecord struct {
	Name         string `json:"name"`
	UID          int    `json:"uid"`
	GID          int    `json:"gid"`
	UserCreated  bool   `json:"user_created"`
	GroupCreated bool   `json:"group_created"`
}

func install(ctx context.Context, manager Manager, service, organization, executable string) error {
	if ctx == nil || !validServiceName(service) || !validServiceName(organization) {
		return errors.New("invalid service installation request")
	}
	if os.Geteuid() != 0 {
		installed, err := installUserService(ctx, manager, service, organization, executable)
		if err != nil {
			return err
		}
		if installed {
			return nil
		}
		return errors.New("no per-user service manager is available; start the server with --daemon or ask an administrator to install the system service")
	}
	resolved, err := filepath.EvalSymlinks(executable)
	if err != nil {
		return fmt.Errorf("resolve server executable: %w", err)
	}
	resolved, err = filepath.Abs(resolved)
	if err != nil {
		return fmt.Errorf("resolve server executable path: %w", err)
	}
	if err := ensureServiceAccount(ctx, service, organization); err != nil {
		return err
	}
	paths, err := pathsForSystemService(manager, organization, service)
	if err != nil {
		return err
	}
	for _, path := range []string{paths.config, paths.data, paths.cache, paths.logs, paths.run, paths.backup} {
		mode := os.FileMode(0750)
		if path == paths.logs || path == paths.run {
			mode = 0755
		}
		if err := ensureDirectory(path, mode, serviceUID(service), serviceGID(service)); err != nil {
			return fmt.Errorf("prepare service directory %s: %w", path, err)
		}
	}
	files, err := systemServiceFiles(manager, organization, service, resolved)
	if err != nil {
		return err
	}
	for _, file := range files {
		if err := writeServiceFile(file.path, file.contents, file.executable); err != nil {
			return err
		}
	}
	switch manager {
	case Systemd:
		if err := runServiceCommand(ctx, "systemctl", "daemon-reload"); err != nil {
			return err
		}
		if err := runServiceCommand(ctx, "systemctl", "enable", service+".service"); err != nil {
			return err
		}
		return runServiceCommand(ctx, "systemctl", "start", service+".service")
	case OpenRC:
		if err := runServiceCommand(ctx, "rc-update", "add", service, "default"); err != nil {
			return err
		}
		return runServiceCommand(ctx, "rc-service", service, "start")
	case SysV:
		if err := enableSysVService(ctx, service); err != nil {
			return err
		}
		return runServiceCommand(ctx, filepath.Join("/etc/init.d", service), "start")
	case Runit:
		scanDirectory, err := runitScanDirectory()
		if err != nil {
			return err
		}
		if err := enableServiceLink(filepath.Join("/etc/sv", service), filepath.Join(scanDirectory, service)); err != nil {
			return err
		}
		return waitForServiceControl(filepath.Join(scanDirectory, service, "supervise", "ok"))
	case S6:
		scanDirectory, err := s6ScanDirectory()
		if err != nil {
			return err
		}
		if err := enableServiceLink(filepath.Join("/etc/s6/sv", service), filepath.Join(scanDirectory, service)); err != nil {
			return err
		}
		return runServiceCommand(ctx, "s6-svscanctl", "-a", scanDirectory)
	case RCD:
		if err := setBSDServiceEnabled(service, true); err != nil {
			return err
		}
		return runServiceCommand(ctx, filepath.Join("/usr/local/etc/rc.d", service), "start")
	case Launchd:
		return runServiceCommand(ctx, "launchctl", "load", "/Library/LaunchDaemons/io.github."+organization+"."+service+".plist")
	default:
		return ErrUnavailable
	}
}

func remove(ctx context.Context, manager Manager, service, organization string, uninstall bool) error {
	if ctx == nil || !validServiceName(service) || !validServiceName(organization) {
		return errors.New("invalid service removal request")
	}
	if os.Geteuid() != 0 {
		return errors.New("system service management requires root")
	}
	if err := Control(ctx, manager, "stop", service); err != nil && !serviceMissing(err) {
		return err
	}
	switch manager {
	case Systemd:
		if err := runServiceCommand(ctx, "systemctl", "disable", service+".service"); err != nil && !serviceMissing(err) {
			return err
		}
		if uninstall {
			if err := os.Remove("/etc/systemd/system/" + service + ".service"); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			if err := runServiceCommand(ctx, "systemctl", "daemon-reload"); err != nil {
				return err
			}
		}
	case OpenRC:
		if err := runServiceCommand(ctx, "rc-update", "del", service, "default"); err != nil && !serviceMissing(err) {
			return err
		}
	case SysV:
		if err := disableSysVService(ctx, service); err != nil && !serviceMissing(err) {
			return err
		}
	case Runit:
		scanDirectory, err := runitScanDirectory()
		if err == nil {
			if err := runServiceCommand(ctx, "sv", "down", filepath.Join(scanDirectory, service)); err != nil && !serviceMissing(err) {
				return err
			}
			if err := removeServiceLink(filepath.Join(scanDirectory, service), filepath.Join("/etc/sv", service)); err != nil {
				return err
			}
		}
	case S6:
		scanDirectory, err := s6ScanDirectory()
		if err == nil {
			if err := runServiceCommand(ctx, "s6-svc", "-d", filepath.Join(scanDirectory, service)); err != nil && !serviceMissing(err) {
				return err
			}
			if err := removeServiceLink(filepath.Join(scanDirectory, service), filepath.Join("/etc/s6/sv", service)); err != nil {
				return err
			}
			if err := runServiceCommand(ctx, "s6-svscanctl", "-a", scanDirectory); err != nil {
				return err
			}
		}
	case RCD:
		if err := setBSDServiceEnabled(service, false); err != nil {
			return err
		}
	case Launchd:
		label := "io.github.apimgr." + service
		if err := runServiceCommand(ctx, "launchctl", "unload", "/Library/LaunchDaemons/"+label+".plist"); err != nil && !serviceMissing(err) {
			return err
		}
	default:
		return ErrUnavailable
	}
	if uninstall {
		paths, err := pathsForSystemService(manager, organization, service)
		if err != nil {
			return err
		}
		serviceDefinitionPath := ""
		switch manager {
		case Systemd:
			serviceDefinitionPath = "/etc/systemd/system/" + service + ".service"
		case OpenRC, SysV:
			serviceDefinitionPath = "/etc/init.d/" + service
		case Runit:
			serviceDefinitionPath = "/etc/sv/" + service
		case S6:
			serviceDefinitionPath = "/etc/s6/sv/" + service
		case RCD:
			serviceDefinitionPath = "/usr/local/etc/rc.d/" + service
		case Launchd:
			serviceDefinitionPath = "/Library/LaunchDaemons/io.github.apimgr." + service + ".plist"
		}
		if serviceDefinitionPath != "" {
			if err := os.RemoveAll(serviceDefinitionPath); err != nil {
				return fmt.Errorf("remove service definition %s: %w", serviceDefinitionPath, err)
			}
		}
		for _, path := range []string{paths.config, paths.data, paths.cache, paths.logs, paths.backup, paths.run} {
			if err := os.RemoveAll(path); err != nil {
				return fmt.Errorf("remove service data %s: %w", path, err)
			}
		}
		if err := removeCreatedServiceAccount(ctx, organization, service); err != nil {
			return err
		}
		if manager == Systemd {
			if err := runServiceCommand(ctx, "systemctl", "daemon-reload"); err != nil {
				return err
			}
		}
	}
	return nil
}

func ensureServiceAccount(ctx context.Context, service, organization string) error {
	paths, err := pathsForSystemService(managerForPlatform(), organization, service)
	if err != nil {
		return err
	}
	if account, err := user.Lookup(service); err == nil {
		return validateExistingServiceAccount(account, service, paths.data)
	} else if !errors.Is(err, user.UnknownUserError(service)) {
		return fmt.Errorf("inspect existing service account: %w", err)
	}
	recordPath, err := serviceAccountRecordPath(organization, service)
	if err != nil {
		return err
	}
	previousRecord, recordFound, err := readServiceAccountRecord(recordPath)
	if err != nil {
		return err
	}
	group, groupErr := user.LookupGroup(service)
	groupCreated := errors.Is(groupErr, user.UnknownGroupError(service))
	if groupErr != nil && !groupCreated {
		return fmt.Errorf("inspect existing service group: %w", groupErr)
	}
	if recordFound && groupErr == nil && previousRecord.Name == service && previousRecord.GroupCreated {
		groupID, groupIDErr := strconv.Atoi(group.Gid)
		if groupIDErr == nil && previousRecord.GID == groupID {
			groupCreated = true
		}
	}
	switch runtime.GOOS {
	case "darwin":
		err = createMacOSServiceAccount(ctx, service, paths.data)
	case "freebsd", "openbsd", "netbsd":
		err = createBSDServiceAccount(ctx, service, paths.data)
	default:
		err = createLinuxServiceAccount(ctx, service, paths.data)
	}
	if err != nil {
		_, accountErr := user.Lookup(service)
		if accountErr != nil && !errors.Is(accountErr, user.UnknownUserError(service)) {
			return errors.Join(err, fmt.Errorf("inspect partial service account: %w", accountErr))
		}
		cleanupErr := deleteRecordedServiceAccount(ctx, service, accountErr == nil, groupCreated, runServiceCommand)
		if cleanupErr != nil {
			recordErr := recordPartialServiceAccount(organization, service, accountErr == nil, groupCreated)
			return errors.Join(err, cleanupErr, recordErr)
		}
		return err
	}
	account, err := user.Lookup(service)
	if err != nil {
		return fmt.Errorf("read created service account: %w", err)
	}
	uid, uidErr := strconv.Atoi(account.Uid)
	gid, gidErr := strconv.Atoi(account.Gid)
	if uidErr != nil || gidErr != nil {
		return errors.New("created service account has invalid numeric IDs")
	}
	record := serviceAccountRecord{Name: service, UID: uid, GID: gid, UserCreated: true, GroupCreated: groupCreated}
	if err := writeServiceAccountRecord(recordPath, record); err != nil {
		cleanupErr := deleteRecordedServiceAccount(ctx, service, true, groupCreated, runServiceCommand)
		if cleanupErr != nil {
			return errors.Join(err, cleanupErr)
		}
		return err
	}
	return nil
}

func recordPartialServiceAccount(organization, service string, userCreated, groupCreated bool) error {
	if !userCreated && !groupCreated {
		return nil
	}
	uid := 0
	gid := 0
	if userCreated {
		account, err := user.Lookup(service)
		if err != nil {
			return err
		}
		uid, err = strconv.Atoi(account.Uid)
		if err != nil {
			return err
		}
		gid, err = strconv.Atoi(account.Gid)
		if err != nil {
			return err
		}
	} else {
		group, err := user.LookupGroup(service)
		if err != nil {
			return err
		}
		gid, err = strconv.Atoi(group.Gid)
		if err != nil {
			return err
		}
		uid = gid
	}
	path, err := serviceAccountRecordPath(organization, service)
	if err != nil {
		return err
	}
	return writeServiceAccountRecord(path, serviceAccountRecord{
		Name: service, UID: uid, GID: gid, UserCreated: userCreated, GroupCreated: groupCreated,
	})
}

func serviceAccountRecordPath(organization, service string) (string, error) {
	paths, err := pathsForSystemService(managerForPlatform(), organization, service)
	if err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(paths.config), "."+service+".service-account.json"), nil
}

func writeServiceAccountRecord(path string, record serviceAccountRecord) error {
	if os.Geteuid() != 0 || !filepath.IsAbs(path) || !validServiceName(record.Name) || record.UID < 1 || record.GID < 1 || !record.UserCreated && !record.GroupCreated {
		return errors.New("invalid service account ownership record")
	}
	parent := filepath.Dir(path)
	if err := os.MkdirAll(parent, 0755); err != nil {
		return err
	}
	info, err := os.Lstat(parent)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("service account record parent is not a real directory")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 || info.Mode().Perm()&0022 != 0 {
		return errors.New("service account record parent is not protected from non-root writes")
	}
	contents, err := json.Marshal(record)
	if err != nil {
		return err
	}
	temporary, err := os.CreateTemp(parent, ".service-account-*")
	if err != nil {
		return err
	}
	temporaryPath := temporary.Name()
	defer func() { _ = os.Remove(temporaryPath) }()
	if err := temporary.Chmod(0600); err != nil {
		_ = temporary.Close()
		return err
	}
	if _, err := temporary.Write(append(contents, '\n')); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	existing, found, err := readServiceAccountRecord(path)
	if err != nil {
		return err
	}
	if found && existing.Name != record.Name {
		return errors.New("existing service account ownership record does not match")
	}
	if err := os.Rename(temporaryPath, path); err != nil {
		return err
	}
	directory, err := os.Open(parent)
	if err != nil {
		return err
	}
	if err := directory.Sync(); err != nil {
		_ = directory.Close()
		return err
	}
	if err := directory.Close(); err != nil {
		return err
	}
	return nil
}

func readServiceAccountRecord(path string) (serviceAccountRecord, bool, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return serviceAccountRecord{}, false, nil
	}
	if err != nil {
		return serviceAccountRecord{}, false, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || stat.Uid != 0 {
		return serviceAccountRecord{}, false, errors.New("service account ownership record is not a protected root-owned file")
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		return serviceAccountRecord{}, false, err
	}
	var record serviceAccountRecord
	if err := json.Unmarshal(contents, &record); err != nil || !validServiceName(record.Name) || record.UID < 1 || record.GID < 1 || !record.UserCreated && !record.GroupCreated {
		return serviceAccountRecord{}, false, errors.New("service account ownership record is invalid")
	}
	return record, true, nil
}

func serviceAccountRecordOwns(record serviceAccountRecord, found bool, service string, uid, gid int) bool {
	return found && record.Name == service && record.UID == uid && record.GID == gid
}

func removeCreatedServiceAccount(ctx context.Context, organization, service string) error {
	path, err := serviceAccountRecordPath(organization, service)
	if err != nil {
		return err
	}
	record, found, err := readServiceAccountRecord(path)
	if err != nil || !found {
		return err
	}
	account, accountErr := user.Lookup(service)
	if accountErr != nil && !errors.Is(accountErr, user.UnknownUserError(service)) {
		return fmt.Errorf("inspect service account before uninstall: %w", accountErr)
	}
	group, groupErr := user.LookupGroup(service)
	if groupErr != nil && !errors.Is(groupErr, user.UnknownGroupError(service)) {
		return fmt.Errorf("inspect service group before uninstall: %w", groupErr)
	}
	var accountValue *user.User
	if accountErr == nil {
		accountValue = account
	}
	var groupValue *user.Group
	if groupErr == nil {
		groupValue = group
	}
	removeUser, removeGroup, err := serviceAccountRemovalFlags(record, true, service, accountValue, groupValue)
	if err != nil {
		return err
	}
	if err := deleteRecordedServiceAccount(ctx, service, removeUser, removeGroup, runServiceCommand); err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func serviceAccountRemovalFlags(record serviceAccountRecord, found bool, service string, account *user.User, group *user.Group) (bool, bool, error) {
	return serviceAccountRemovalFlagsWithMembership(record, found, service, account, group, serviceGroupHasOtherMembers)
}

func serviceAccountRemovalFlagsWithMembership(record serviceAccountRecord, found bool, service string, account *user.User, group *user.Group, membershipCheck func(string, string, string) (bool, error)) (bool, bool, error) {
	if !found {
		return false, false, nil
	}
	if record.Name != service {
		return false, false, errors.New("service account ownership record names a different account")
	}
	removeUser := false
	if record.UserCreated && account != nil {
		uid, uidErr := strconv.Atoi(account.Uid)
		gid, gidErr := strconv.Atoi(account.Gid)
		if uidErr != nil || gidErr != nil || !serviceAccountRecordOwns(record, true, service, uid, gid) {
			return false, false, errors.New("service account no longer matches its ownership record; preserving it")
		}
		removeUser = true
	}
	removeGroup := false
	if record.GroupCreated && group != nil {
		gid, parseErr := strconv.Atoi(group.Gid)
		if parseErr != nil || gid != record.GID {
			return false, false, errors.New("service group no longer matches its ownership record; preserving it")
		}
		hasOtherMembers, membersErr := membershipCheck(group.Name, service, group.Gid)
		if membersErr != nil {
			return false, false, fmt.Errorf("cannot verify service group membership: %w", membersErr)
		}
		if hasOtherMembers {
			return false, false, errors.New("service group has additional members; preserving it")
		}
		removeGroup = true
	}
	return removeUser, removeGroup, nil
}

func serviceGroupHasOtherMembers(groupName, service, groupID string) (bool, error) {
	groupData, err := os.ReadFile("/etc/group")
	if err != nil {
		return false, err
	}
	groupFound := false
	for _, line := range strings.Split(string(groupData), "\n") {
		fields := strings.Split(line, ":")
		if len(fields) != 4 || fields[0] != groupName {
			continue
		}
		groupFound = true
		for _, member := range strings.Split(fields[3], ",") {
			if member != "" && member != service {
				return true, nil
			}
		}
	}
	if !groupFound {
		return false, errors.New("service group is absent from the local group database")
	}
	passwdData, err := os.ReadFile("/etc/passwd")
	if err != nil {
		return false, err
	}
	for _, line := range strings.Split(string(passwdData), "\n") {
		fields := strings.Split(line, ":")
		if len(fields) >= 4 && fields[0] != service && fields[3] == groupID {
			return true, nil
		}
	}
	return false, nil
}

type serviceCommandRunner func(context.Context, string, ...string) error

func deleteRecordedServiceAccount(ctx context.Context, service string, removeUser, removeGroup bool, run serviceCommandRunner) error {
	return deleteRecordedServiceAccountForOS(ctx, runtime.GOOS, service, removeUser, removeGroup, run, available, serviceGroupExists)
}

func serviceGroupExists(name string) (bool, error) {
	_, err := user.LookupGroup(name)
	if errors.Is(err, user.UnknownGroupError(name)) {
		return false, nil
	}
	return err == nil, err
}

func deleteRecordedServiceAccountForOS(ctx context.Context, goos, service string, removeUser, removeGroup bool, run serviceCommandRunner, hasTool func(string) bool, groupExists func(string) (bool, error)) error {
	if !removeUser && !removeGroup {
		return nil
	}
	if goos == "darwin" {
		if removeUser {
			if err := run(ctx, "dscl", ".", "-delete", "/Users/"+service); err != nil {
				return fmt.Errorf("delete created service account: %w", err)
			}
		}
		if removeGroup {
			if removeUser {
				exists, err := groupExists(service)
				if err != nil {
					return fmt.Errorf("check service group after user removal: %w", err)
				}
				if !exists {
					return nil
				}
			}
			if err := run(ctx, "dscl", ".", "-delete", "/Groups/"+service); err != nil {
				return fmt.Errorf("delete created service group: %w", err)
			}
		}
		return nil
	}
	if goos == "freebsd" {
		if removeUser {
			if err := run(ctx, "pw", "userdel", "-n", service); err != nil {
				return fmt.Errorf("delete created service account: %w", err)
			}
		}
		if removeGroup {
			if removeUser {
				exists, err := groupExists(service)
				if err != nil {
					return fmt.Errorf("check service group after user removal: %w", err)
				}
				if !exists {
					return nil
				}
			}
			if err := run(ctx, "pw", "groupdel", "-n", service); err != nil {
				return fmt.Errorf("delete created service group: %w", err)
			}
		}
		return nil
	}
	if goos != "linux" {
		return fmt.Errorf("%w: account removal commands are not defined for %s", ErrServiceAccountToolsUnavailable, goos)
	}
	if removeUser {
		command := "userdel"
		if !hasTool(command) {
			command = "deluser"
		}
		if !hasTool(command) {
			return fmt.Errorf("%w: userdel or deluser is required on Linux", ErrServiceAccountToolsUnavailable)
		}
		if err := run(ctx, command, service); err != nil {
			return fmt.Errorf("delete created service account: %w", err)
		}
	}
	if removeGroup {
		if removeUser {
			exists, err := groupExists(service)
			if err != nil {
				return fmt.Errorf("check service group after user removal: %w", err)
			}
			if !exists {
				return nil
			}
		}
		command := "groupdel"
		if !hasTool(command) {
			command = "delgroup"
		}
		if !hasTool(command) {
			return fmt.Errorf("%w: groupdel or delgroup is required on Linux", ErrServiceAccountToolsUnavailable)
		}
		if err := run(ctx, command, service); err != nil {
			return fmt.Errorf("delete created service group: %w", err)
		}
	}
	return nil
}

func managerForPlatform() Manager {
	switch runtime.GOOS {
	case "darwin":
		return Launchd
	case "freebsd", "openbsd", "netbsd":
		return RCD
	default:
		return Systemd
	}
}

func validateExistingServiceAccount(account *user.User, name, home string) error {
	uid, uidErr := strconv.Atoi(account.Uid)
	gid, gidErr := strconv.Atoi(account.Gid)
	if uidErr != nil || gidErr != nil || uid < 1 || uid > 999 || gid < 1 || gid > 999 {
		return fmt.Errorf("existing account %s has an unsafe UID or primary GID", name)
	}
	shell, err := accountShell(name)
	if err != nil {
		return err
	}
	if shell != "/sbin/nologin" && shell != "/usr/sbin/nologin" && shell != "/usr/bin/false" && shell != "/bin/false" {
		return fmt.Errorf("existing account %s has an interactive shell", name)
	}
	return nil
}

func validateCreatedServiceAccount(account *user.User, name, home string) error {
	if err := validateExistingServiceAccount(account, name, home); err != nil {
		return err
	}
	uid, uidErr := strconv.Atoi(account.Uid)
	gid, gidErr := strconv.Atoi(account.Gid)
	start, end := 200, 899
	if runtime.GOOS == "darwin" {
		start, end = 200, 399
	}
	if uidErr != nil || gidErr != nil || uid < start || uid > end || uid != gid || account.HomeDir != home {
		return fmt.Errorf("created service account %s does not match the required UID/GID and home", name)
	}
	return nil
}

func accountShell(name string) (string, error) {
	if runtime.GOOS == "darwin" {
		output, err := exec.Command("dscl", ".", "-read", "/Users/"+name, "UserShell").Output()
		if err != nil {
			return "", fmt.Errorf("read macOS service account shell: %w", err)
		}
		fields := strings.Fields(string(output))
		if len(fields) != 2 || fields[0] != "UserShell:" {
			return "", fmt.Errorf("service account %s has no readable shell", name)
		}
		return fields[1], nil
	}
	contents, err := os.ReadFile("/etc/passwd")
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(contents), "\n") {
		fields := strings.Split(line, ":")
		if len(fields) == 7 && fields[0] == name {
			return fields[6], nil
		}
	}
	return "", fmt.Errorf("service account %s has no passwd entry", name)
}

func serviceUID(service string) int { return accountID(service, "-u") }
func serviceGID(service string) int { return accountID(service, "-g") }

func accountID(service, flag string) int {
	account, err := user.Lookup(service)
	if err != nil {
		return -1
	}
	value := account.Uid
	if flag == "-g" {
		value = account.Gid
	}
	id, err := strconv.Atoi(value)
	if err != nil {
		return -1
	}
	return id
}

var reservedServiceIDs = map[int]bool{
	65534: true, 999: true, 998: true, 997: true, 996: true, 995: true,
	994: true, 993: true, 992: true, 991: true, 990: true, 989: true,
	988: true, 987: true, 986: true, 985: true, 984: true, 983: true,
	982: true, 981: true, 980: true,
	101: true, 102: true, 103: true, 104: true, 105: true,
	106: true, 107: true, 108: true, 109: true, 110: true,
	170: true, 171: true, 172: true, 173: true, 174: true,
	175: true, 176: true, 177: true, 178: true, 179: true,
}

func findAvailableServiceID(start, end int) (int, error) {
	for id := start; id >= end; id-- {
		if reservedServiceIDs[id] {
			continue
		}
		if _, err := user.LookupId(strconv.Itoa(id)); err == nil {
			continue
		}
		if _, err := user.LookupGroupId(strconv.Itoa(id)); err == nil {
			continue
		}
		return id, nil
	}
	return 0, fmt.Errorf("no available service UID/GID in safe range %d-%d", end, start)
}

func existingOrAvailableServiceID(name string, start, end int) (int, bool, error) {
	group, err := user.LookupGroup(name)
	if err == nil {
		id, parseErr := strconv.Atoi(group.Gid)
		if parseErr != nil || id < end || id > start || reservedServiceIDs[id] {
			return 0, false, fmt.Errorf("existing service group %s has an unsafe GID", name)
		}
		if _, lookupErr := user.LookupId(strconv.Itoa(id)); lookupErr == nil {
			return 0, false, fmt.Errorf("existing service group %s conflicts with a user ID", name)
		}
		return id, false, nil
	}
	if !errors.Is(err, user.UnknownGroupError(name)) {
		return 0, false, fmt.Errorf("inspect service group: %w", err)
	}
	id, err := findAvailableServiceID(start, end)
	return id, true, err
}

func createLinuxServiceAccount(ctx context.Context, service, home string) error {
	id, createGroup, err := existingOrAvailableServiceID(service, 899, 200)
	if err != nil {
		return err
	}
	groupCommand := ""
	userCommand := ""
	if _, err := exec.LookPath("useradd"); err == nil {
		userCommand = "useradd"
	} else if _, err := exec.LookPath("adduser"); err == nil {
		userCommand = "adduser"
	}
	if createGroup {
		if _, err := exec.LookPath("groupadd"); err == nil {
			groupCommand = "groupadd"
		} else if _, err := exec.LookPath("addgroup"); err == nil {
			groupCommand = "addgroup"
		}
	}
	if userCommand == "" || createGroup && groupCommand == "" {
		return fmt.Errorf("%w: Linux useradd/adduser and groupadd/addgroup are required", ErrServiceAccountToolsUnavailable)
	}
	if createGroup {
		if groupCommand == "groupadd" {
			if err := runServiceCommand(ctx, "groupadd", "--system", "--gid", strconv.Itoa(id), service); err != nil {
				return fmt.Errorf("create service group: %w", err)
			}
		} else {
			if err := runServiceCommand(ctx, "addgroup", "-S", "-g", strconv.Itoa(id), service); err != nil {
				return fmt.Errorf("create service group: %w", err)
			}
		}
	}
	if userCommand == "useradd" {
		err = runServiceCommand(ctx, "useradd", "--system", "--uid", strconv.Itoa(id), "--gid", strconv.Itoa(id), "--home-dir", home, "--no-create-home", "--shell", "/sbin/nologin", "--comment", service+" service account", service)
	} else {
		err = runServiceCommand(ctx, "adduser", "-S", "-D", "-H", "-u", strconv.Itoa(id), "-G", service, "-h", home, "-s", "/sbin/nologin", "-g", service+" service account", service)
	}
	if err != nil {
		return fmt.Errorf("create service account: %w", err)
	}
	account, err := user.Lookup(service)
	if err != nil {
		return fmt.Errorf("verify service account: %w", err)
	}
	return validateCreatedServiceAccount(account, service, home)
}

func createMacOSServiceAccount(ctx context.Context, service, home string) error {
	if _, err := exec.LookPath("dscl"); err != nil {
		return fmt.Errorf("%w: dscl is required on macOS", ErrServiceAccountToolsUnavailable)
	}
	id, createGroup, err := existingOrAvailableServiceID(service, 399, 200)
	if err != nil {
		return err
	}
	if createGroup {
		commands := [][]string{
			{"dscl", ".", "-create", "/Groups/" + service},
			{"dscl", ".", "-create", "/Groups/" + service, "PrimaryGroupID", strconv.Itoa(id)},
			{"dscl", ".", "-create", "/Groups/" + service, "Password", "*"},
		}
		for _, command := range commands {
			if err := runServiceCommand(ctx, command[0], command[1:]...); err != nil {
				return fmt.Errorf("create macOS service group: %w", err)
			}
		}
	}
	commands := [][]string{
		{"dscl", ".", "-create", "/Users/" + service},
		{"dscl", ".", "-create", "/Users/" + service, "UniqueID", strconv.Itoa(id)},
		{"dscl", ".", "-create", "/Users/" + service, "PrimaryGroupID", strconv.Itoa(id)},
		{"dscl", ".", "-create", "/Users/" + service, "UserShell", "/usr/bin/false"},
		{"dscl", ".", "-create", "/Users/" + service, "RealName", service + " service account"},
		{"dscl", ".", "-create", "/Users/" + service, "NFSHomeDirectory", home},
		{"dscl", ".", "-create", "/Users/" + service, "Password", "*"},
		{"dscl", ".", "-create", "/Users/" + service, "IsHidden", "1"},
	}
	for _, command := range commands {
		if err := runServiceCommand(ctx, command[0], command[1:]...); err != nil {
			return fmt.Errorf("create macOS service account: %w", err)
		}
	}
	account, err := user.Lookup(service)
	if err != nil {
		return fmt.Errorf("verify macOS service account: %w", err)
	}
	return validateCreatedServiceAccount(account, service, home)
}

func createBSDServiceAccount(ctx context.Context, service, home string) error {
	if runtime.GOOS != "freebsd" {
		return fmt.Errorf("%w: AI.md does not define native account creation commands for %s", ErrServiceAccountToolsUnavailable, runtime.GOOS)
	}
	if _, err := exec.LookPath("pw"); err != nil {
		return fmt.Errorf("%w: pw is required on FreeBSD", ErrServiceAccountToolsUnavailable)
	}
	id, createGroup, err := existingOrAvailableServiceID(service, 899, 200)
	if err != nil {
		return err
	}
	if createGroup {
		err = runServiceCommand(ctx, "pw", "groupadd", "-n", service, "-g", strconv.Itoa(id))
		if err != nil {
			return fmt.Errorf("create BSD service group: %w", err)
		}
	}
	err = runServiceCommand(ctx, "pw", "useradd", "-n", service, "-u", strconv.Itoa(id), "-g", strconv.Itoa(id), "-d", home, "-s", "/usr/sbin/nologin", "-c", service+" service account")
	if err != nil {
		return fmt.Errorf("create BSD service account: %w", err)
	}
	account, err := user.Lookup(service)
	if err != nil {
		return fmt.Errorf("verify BSD service account: %w", err)
	}
	return validateCreatedServiceAccount(account, service, home)
}

func writeServiceFile(path, contents string, executable bool) error {
	mode := os.FileMode(0644)
	if executable {
		mode = 0755
	}
	parent := filepath.Dir(path)
	if err := os.MkdirAll(parent, 0755); err != nil {
		return fmt.Errorf("create service definition directory: %w", err)
	}
	parentInfo, err := os.Lstat(parent)
	if err != nil {
		return fmt.Errorf("inspect service definition directory: %w", err)
	}
	if parentInfo.Mode()&os.ModeSymlink != 0 || !parentInfo.IsDir() {
		return errors.New("service definition parent is not a real directory")
	}
	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return errors.New("service definition path is a symlink")
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect service definition: %w", err)
	}
	temporary, err := os.CreateTemp(parent, ".service-definition-*")
	if err != nil {
		return fmt.Errorf("create service definition: %w", err)
	}
	temporaryPath := temporary.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(temporaryPath)
		}
	}()
	if err := temporary.Chmod(mode); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("set service definition mode: %w", err)
	}
	if _, err := temporary.WriteString(contents); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("write service definition: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("sync service definition: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close service definition: %w", err)
	}
	if err := os.Rename(temporaryPath, path); err != nil {
		return fmt.Errorf("replace service definition: %w", err)
	}
	cleanup = false
	directory, err := os.Open(parent)
	if err != nil {
		return fmt.Errorf("open service definition directory: %w", err)
	}
	defer func() { _ = directory.Close() }()
	if err := directory.Sync(); err != nil {
		return fmt.Errorf("sync service definition directory: %w", err)
	}
	return nil
}

func runServiceCommand(ctx context.Context, command string, args ...string) error {
	output, err := exec.CommandContext(ctx, command, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s failed: %w: %s", command, strings.Join(args, " "), err, strings.TrimSpace(string(output)))
	}
	return nil
}

func serviceMissing(err error) bool {
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "not found") || strings.Contains(message, "does not exist") || strings.Contains(message, "not loaded")
}

func quoteSystemd(value string) string {
	value = strings.ReplaceAll(value, "\\", "\\\\")
	value = strings.ReplaceAll(value, `"`, `\"`)
	value = strings.ReplaceAll(value, "$", "$$")
	value = strings.ReplaceAll(value, "%", "%%")
	return `"` + value + `"`
}

func quoteOpenRC(value string) string { return "'" + strings.ReplaceAll(value, "'", "'\\''") + "'" }
