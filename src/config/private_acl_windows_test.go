//go:build windows

package config

import (
	"errors"
	"reflect"
	"testing"
)

func TestWindowsSystemModeRecognizesElevatedAndServiceIdentities(t *testing.T) {
	for _, test := range []struct {
		name     string
		username string
		elevated bool
		want     bool
	}{
		{name: "service identity", username: windowsServiceAccount, want: true},
		{name: "elevated administrator", username: `HOST\operator`, elevated: true, want: true},
		{name: "ordinary user", username: `HOST\operator`, want: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := windowsSystemModeFor(test.username, test.elevated); got != test.want {
				t.Fatalf("windowsSystemModeFor(%q, %t) = %t, want %t", test.username, test.elevated, got, test.want)
			}
		})
	}
}

func TestEnforcePrivateACLUsesOnlyRequiredSystemPrincipals(t *testing.T) {
	for _, test := range []struct {
		name       string
		directory  bool
		permission string
	}{
		{name: "file", permission: "F"},
		{name: "directory", directory: true, permission: "(OI)(CI)F"},
	} {
		t.Run(test.name, func(t *testing.T) {
			var calls [][]string
			run := func(arguments ...string) error {
				calls = append(calls, append([]string(nil), arguments...))
				return nil
			}
			if err := enforcePrivateACLWith(`C:\ProgramData\apimgr\dict`, test.directory, run); err != nil {
				t.Fatalf("enforcePrivateACLWith() error = %v", err)
			}
			want := [][]string{
				{`C:\ProgramData\apimgr\dict`, "/reset"},
				{
					`C:\ProgramData\apimgr\dict`, "/inheritance:r", "/grant:r",
					windowsServiceAccount + ":" + test.permission,
					`NT AUTHORITY\SYSTEM:` + test.permission,
					`BUILTIN\Administrators:` + test.permission,
				},
			}
			if !reflect.DeepEqual(calls, want) {
				t.Fatalf("icacls calls = %#v, want %#v", calls, want)
			}
		})
	}
}

func TestEnforcePrivateACLStopsWhenResetFails(t *testing.T) {
	wantErr := errors.New("reset failed")
	calls := 0
	err := enforcePrivateACLWith(`C:\ProgramData\apimgr\dict`, false, func(...string) error {
		calls++
		return wantErr
	})
	if !errors.Is(err, wantErr) {
		t.Fatalf("enforcePrivateACLWith() error = %v, want %v", err, wantErr)
	}
	if calls != 1 {
		t.Fatalf("icacls calls = %d, want 1", calls)
	}
}

func TestEnforcePrivateACLReportsProtectionFailure(t *testing.T) {
	wantErr := errors.New("grant failed")
	calls := 0
	err := enforcePrivateACLWith(`C:\ProgramData\apimgr\dict`, true, func(...string) error {
		calls++
		if calls == 2 {
			return wantErr
		}
		return nil
	})
	if !errors.Is(err, wantErr) {
		t.Fatalf("enforcePrivateACLWith() error = %v, want %v", err, wantErr)
	}
	if calls != 2 {
		t.Fatalf("icacls calls = %d, want 2", calls)
	}
}
