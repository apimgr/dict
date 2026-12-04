package svcmgr

import "testing"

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
