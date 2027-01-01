//go:build !windows

package svcmgr

import (
	"context"
	"reflect"
	"testing"

	"os/user"
)

func TestServiceAccountOwnershipPreservesPreExistingIdentities(t *testing.T) {
	account := &user.User{Username: "dict", Uid: "321", Gid: "321"}
	group := &user.Group{Name: "dict", Gid: "321"}
	record := serviceAccountRecord{Name: "dict", UID: 321, GID: 321}
	removeUser, removeGroup, err := serviceAccountRemovalFlagsWithMembership(record, false, "dict", account, group, noOtherGroupMembers)
	if err != nil {
		t.Fatal(err)
	}
	if removeUser || removeGroup {
		t.Fatal("pre-existing service identities were marked for removal")
	}
	if serviceAccountRecordOwns(record, false, "dict", 321, 321) {
		t.Fatal("ownership check accepted a missing record")
	}
}

func TestServiceAccountOwnershipRemovesOnlyRecordedIdentities(t *testing.T) {
	account := &user.User{Username: "dict", Uid: "321", Gid: "321"}
	group := &user.Group{Name: "dict", Gid: "321"}
	record := serviceAccountRecord{Name: "dict", UID: 321, GID: 321, UserCreated: true, GroupCreated: true}
	removeUser, removeGroup, err := serviceAccountRemovalFlagsWithMembership(record, true, "dict", account, group, noOtherGroupMembers)
	if err != nil {
		t.Fatal(err)
	}
	if !removeUser || !removeGroup {
		t.Fatalf("owned identities removal flags = (%t, %t), want (true, true)", removeUser, removeGroup)
	}
	var calls [][]string
	err = deleteRecordedServiceAccountForOS(context.Background(), "linux", "dict", removeUser, removeGroup, func(_ context.Context, command string, args ...string) error {
		calls = append(calls, append([]string{command}, args...))
		return nil
	}, func(string) bool { return true }, func(string) (bool, error) { return true, nil })
	if err != nil {
		t.Fatal(err)
	}
	want := [][]string{{"userdel", "dict"}, {"groupdel", "dict"}}
	if !reflect.DeepEqual(calls, want) {
		t.Fatalf("account removal commands = %#v, want %#v", calls, want)
	}
}

func TestServiceAccountOwnershipDoesNotDeleteChangedIdentity(t *testing.T) {
	account := &user.User{Username: "dict", Uid: "322", Gid: "322"}
	record := serviceAccountRecord{Name: "dict", UID: 321, GID: 321, UserCreated: true, GroupCreated: true}
	if _, _, err := serviceAccountRemovalFlags(record, true, "dict", account, nil); err == nil {
		t.Fatal("changed service identity was accepted for removal")
	}
}

func TestServiceAccountPartialCreationTracksOnlyCreatedGroup(t *testing.T) {
	group := &user.Group{Name: "dict", Gid: "321"}
	record := serviceAccountRecord{Name: "dict", UID: 321, GID: 321, GroupCreated: true}
	removeUser, removeGroup, err := serviceAccountRemovalFlagsWithMembership(record, true, "dict", nil, group, noOtherGroupMembers)
	if err != nil {
		t.Fatal(err)
	}
	if removeUser || !removeGroup {
		t.Fatalf("partial account removal flags = (%t, %t), want (false, true)", removeUser, removeGroup)
	}
}

func noOtherGroupMembers(string, string, string) (bool, error) { return false, nil }
