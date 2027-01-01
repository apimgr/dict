//go:build windows

package svcmgr

import (
	"context"
	"path/filepath"
	"reflect"
	"testing"
)

func TestWindowsServiceAccountNameUsesVirtualServiceAccount(t *testing.T) {
	if got := windowsServiceAccountName("dict"); got != `NT SERVICE\dict` {
		t.Fatalf("service account = %q, want NT SERVICE\\dict", got)
	}
}

func TestWindowsServiceDirectoriesMatchPlatformLayout(t *testing.T) {
	programData := t.TempDir()
	paths, err := windowsServiceDirectories(programData, "apimgr", "dict")
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(programData, "apimgr", "dict")
	data := filepath.Join(root, "data")
	want := []string{
		root,
		filepath.Join(root, "config"),
		data,
		filepath.Join(root, "cache"),
		filepath.Join(root, "logs"),
		filepath.Join(programData, "Backups", "apimgr", "dict"),
		filepath.Join(root, "ssl"),
		filepath.Join(data, "security"),
		filepath.Join(data, "db"),
	}
	if !reflect.DeepEqual(paths, want) {
		t.Fatalf("service directories = %#v, want %#v", paths, want)
	}
}

func TestWindowsServiceDirectoryAndACLValidation(t *testing.T) {
	if _, err := windowsServiceDirectories("relative", "apimgr", "dict"); err == nil {
		t.Fatal("service paths accepted a relative ProgramData directory")
	}
	if _, err := windowsServiceDirectories(t.TempDir(), "../apimgr", "dict"); err == nil {
		t.Fatal("service paths accepted traversal in organization")
	}
	if err := grantWindowsServiceDirectoryAccess(context.Background(), nil, "LocalSystem"); err == nil {
		t.Fatal("ACL update accepted an account outside the VSA namespace")
	}
}

func TestWindowsUserServiceUsesOnLogonTask(t *testing.T) {
	args := userTaskCreateArgs("dict", `C:\Users\A User\dict.exe`, true)
	want := []string{"/Create", "/TN", "dict", "/SC", "ONLOGON", "/TR", `"C:\Users\A User\dict.exe"`, "/F"}
	if !reflect.DeepEqual(args, want) {
		t.Fatalf("user task create arguments = %#v, want %#v", args, want)
	}
}

func TestWindowsUserTaskReplacementRequiresMatchingExecutable(t *testing.T) {
	xml := []byte(`<Task><Actions><Exec><Command>C:\Users\A User\dict.exe</Command></Exec></Actions></Task>`)
	if !scheduledTaskMatches(xml, `C:\Users\A User\dict.exe`) {
		t.Fatal("matching user task executable was rejected")
	}
	if scheduledTaskMatches(xml, `C:\Users\Other\dict.exe`) {
		t.Fatal("unrelated user task executable was accepted")
	}
}

func TestWindowsUserServiceDirectoriesStayInUserProfiles(t *testing.T) {
	appData := filepath.Join(`C:\Users\Operator`, `AppData`, `Roaming`)
	localAppData := filepath.Join(`C:\Users\Operator`, `AppData`, `Local`)
	paths, err := windowsUserServiceDirectories(appData, localAppData, "apimgr", "dict")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		filepath.Join(appData, "apimgr", "dict"),
		filepath.Join(localAppData, "apimgr", "dict"),
		filepath.Join(localAppData, "Backups", "apimgr", "dict"),
	}
	if !reflect.DeepEqual(paths, want) {
		t.Fatalf("user service paths = %#v, want %#v", paths, want)
	}
}

func TestWindowsUserServiceControlUsesTaskScheduler(t *testing.T) {
	command, args, err := windowsUserControlCommand("start", "dict")
	if err != nil {
		t.Fatal(err)
	}
	if command != "schtasks.exe" || !reflect.DeepEqual(args, []string{"/Run", "/TN", "dict"}) {
		t.Fatalf("user task control = %q %#v", command, args)
	}
}
