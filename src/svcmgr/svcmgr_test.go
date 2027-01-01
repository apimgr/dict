package svcmgr

import (
	"reflect"
	"runtime"
	"testing"
)

func TestServiceNameValidation(t *testing.T) {
	for _, name := range []string{"dict", "dict-server_2", "a.b"} {
		if !validServiceName(name) {
			t.Errorf("valid service name %q rejected", name)
		}
	}
	for _, name := range []string{"", "../dict", "dict service", "dict;whoami"} {
		if validServiceName(name) {
			t.Errorf("invalid service name %q accepted", name)
		}
	}
}

func TestControlCommandRejectsUnsupportedActions(t *testing.T) {
	if _, _, err := controlCommand(Systemd, "delete", "dict"); err == nil {
		t.Fatal("unsupported service action accepted")
	}
	if _, _, err := controlCommand(Systemd, "stop", "dict"); err != nil {
		t.Fatal(err)
	}
}

func TestControlCommandRejectsMissingServiceIdentity(t *testing.T) {
	if _, _, err := controlCommand(Systemd, "start", ""); err == nil {
		t.Fatal("missing service identity was accepted")
	}
}

func TestSystemInstallCapabilityRejectsInvalidManagerAndIdentity(t *testing.T) {
	if CanInstallSystemService(Manager("unknown"), "dict") {
		t.Fatal("unknown service manager was reported as installable")
	}
	if CanInstallSystemService(Systemd, "../dict") {
		t.Fatal("invalid service identity was reported as installable")
	}
}

func TestServiceDefinitionQuoting(t *testing.T) {
	if got, want := quoteSystemd("/usr/local/bin/dict server"), `"/usr/local/bin/dict server"`; got != want {
		t.Fatalf("systemd path quoting = %q, want %q", got, want)
	}
	if got, want := quoteSystemd(`/usr/local/bin/dict"$HOME%`), `"/usr/local/bin/dict\"$$HOME%%"`; got != want {
		t.Fatalf("systemd special-character quoting = %q, want %q", got, want)
	}
	if got, want := quoteOpenRC("/usr/local/bin/dict'server"), "'/usr/local/bin/dict'\\''server'"; got != want {
		t.Fatalf("OpenRC path quoting = %q, want %q", got, want)
	}
}

func TestUserServiceControlUsesPerUserManagerScope(t *testing.T) {
	command, args, err := userControlCommand(Systemd, "restart", "dict", "io.github.apimgr.dict")
	if err != nil {
		t.Fatal(err)
	}
	if command != "systemctl" || !reflect.DeepEqual(args, []string{"--user", "restart", "dict.service"}) {
		t.Fatalf("systemd user command = %q %v", command, args)
	}
	if runtime.GOOS == "windows" {
		if _, _, err := userControlCommand(Launchd, "restart", "dict", "io.github.apimgr.dict"); err == nil {
			t.Fatal("launchd user control was accepted on Windows")
		}
		return
	}
	command, args, err = userControlCommand(Launchd, "restart", "dict", "io.github.apimgr.dict")
	if err != nil {
		t.Fatal(err)
	}
	target, err := launchdUserTarget("io.github.apimgr.dict")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"kickstart", "-k", target}
	if command != "launchctl" || !reflect.DeepEqual(args, want) {
		t.Fatalf("launchd user command = %q %v, want %q %v", command, args, "launchctl", want)
	}
	command, args, err = userControlCommand(Launchd, "start", "dict", "io.github.apimgr.dict")
	if err != nil {
		t.Fatal(err)
	}
	servicePath, err := launchdUserServicePath("io.github.apimgr.dict")
	if err != nil {
		t.Fatal(err)
	}
	domain := target[:len(target)-len("io.github.apimgr.dict")-1]
	want = []string{"bootstrap", domain, servicePath}
	if command != "launchctl" || !reflect.DeepEqual(args, want) {
		t.Fatalf("launchd user start command = %q %v, want %q %v", command, args, "launchctl", want)
	}
}
