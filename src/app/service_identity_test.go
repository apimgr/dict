package app

import (
	"testing"

	"github.com/apimgr/dict/src/config"
	"github.com/apimgr/dict/src/svcmgr"
)

func TestResolveServiceIdentityUsesBuildMetadata(t *testing.T) {
	identity, err := resolveServiceIdentity(config.BuildMetadata{InternalName: "Example_Service", InternalOrg: "ExampleOrg"})
	if err != nil {
		t.Fatal(err)
	}
	if identity.name != "Example_Service" || identity.organization != "ExampleOrg" {
		t.Fatalf("service identity = %#v", identity)
	}
	if identity.accountName != "example_service" {
		t.Fatalf("account name = %q", identity.accountName)
	}
	if identity.launchdLabel != "io.github.ExampleOrg.Example_Service" {
		t.Fatalf("launchd label = %q", identity.launchdLabel)
	}
}

func TestResolveServiceIdentityRejectsMissingOrMalformedMetadata(t *testing.T) {
	for _, metadata := range []config.BuildMetadata{
		{},
		{InternalName: "dict"},
		{InternalOrg: "apimgr"},
		{InternalName: "../dict", InternalOrg: "apimgr"},
		{InternalName: "dict", InternalOrg: "apimgr;user"},
	} {
		if _, err := resolveServiceIdentity(metadata); err == nil {
			t.Errorf("resolveServiceIdentity(%#v) succeeded", metadata)
		}
	}
}

func TestConfigureServiceIdentityFailsClosed(t *testing.T) {
	t.Cleanup(func() {
		activeServiceIdentity.Store(nil)
	})
	if err := configureServiceIdentity(config.BuildMetadata{InternalName: "dict", InternalOrg: "apimgr"}); err != nil {
		t.Fatal(err)
	}
	if identity, err := currentServiceIdentity(); err != nil || identity.name != "dict" {
		t.Fatalf("configured identity = %#v, %v", identity, err)
	}
	if err := configureServiceIdentity(config.BuildMetadata{InternalName: "dict"}); err == nil {
		t.Fatal("partial service identity was accepted")
	}
	if _, err := currentServiceIdentity(); err == nil {
		t.Fatal("invalid service identity remained available")
	}
	if err := configureServiceIdentity(config.BuildMetadata{}); err != nil {
		t.Fatal(err)
	}
	if _, err := currentServiceIdentity(); err == nil {
		t.Fatal("missing service identity did not fail closed")
	}
}

func TestServiceStartCommandUsesResolvedIdentity(t *testing.T) {
	t.Cleanup(func() {
		activeServiceIdentity.Store(nil)
	})
	if err := configureServiceIdentity(config.BuildMetadata{InternalName: "Example_Service", InternalOrg: "ExampleOrg"}); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		manager svcmgr.Manager
		want    string
	}{
		{manager: svcmgr.Systemd, want: "systemctl start Example_Service.service"},
		{manager: svcmgr.Launchd, want: "launchctl kickstart system/io.github.ExampleOrg.Example_Service"},
	} {
		if got := serviceStartCommand(test.manager); got != test.want {
			t.Errorf("serviceStartCommand(%q) = %q, want %q", test.manager, got, test.want)
		}
	}
}
