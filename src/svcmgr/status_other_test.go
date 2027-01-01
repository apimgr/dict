//go:build !windows

package svcmgr

import (
	"errors"
	"reflect"
	"testing"
)

func TestServiceStatusCommandsForSupportedManagers(t *testing.T) {
	for _, test := range []struct {
		manager Manager
		command string
		args    []string
	}{
		{Systemd, "systemctl", []string{"show", "dict.service", "--property=LoadState,ActiveState,UnitFileState,MainPID", "--value"}},
		{OpenRC, "rc-service", []string{"dict", "status"}},
		{Runit, "sv", []string{"status", "dict"}},
		{S6, "s6-svstat", []string{"-o", "up,pid", "dict"}},
		{SysV, "/etc/init.d/dict", []string{"status"}},
		{RCD, "service", []string{"dict", "onestatus"}},
		{Launchd, "launchctl", []string{"print", "system/io.github.apimgr.dict"}},
	} {
		command, args := serviceStatusCommand(test.manager, "dict", "apimgr")
		if command != test.command || !reflect.DeepEqual(args, test.args) {
			t.Errorf("serviceStatusCommand(%q) = %q %v; want %q %v", test.manager, command, args, test.command, test.args)
		}
	}
}

func TestParseSystemdServiceStatus(t *testing.T) {
	for _, test := range []struct {
		name   string
		output string
		want   ServiceStatus
	}{
		{"running", "loaded\nactive\nenabled\n1234\n", ServiceStatus{Installed: "installed", State: "running", AutoStart: "enabled", PID: 1234}},
		{"stopped and disabled", "loaded\ninactive\ndisabled\n0\n", ServiceStatus{Installed: "installed", State: "disabled", AutoStart: "disabled"}},
		{"missing", "not-found\ninactive\n\n0\n", ServiceStatus{Installed: "not_installed", State: "stopped", AutoStart: "disabled"}},
		{"invalid", "loaded\nactive\nenabled\nnot-a-pid\n", ServiceStatus{Installed: "installed", State: "unknown", AutoStart: "enabled", FailureClass: "incomplete_status"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := parseSystemdServiceStatus(test.output); !reflect.DeepEqual(got, test.want) {
				t.Fatalf("parseSystemdServiceStatus() = %+v, want %+v", got, test.want)
			}
		})
	}
}

func TestParseRunitAndS6ServiceStatus(t *testing.T) {
	if got := parseRunitServiceStatus("run: /service/dict: (pid 412) 4s", nil); got.State != "running" || got.PID != 412 || got.AutoStart != "enabled" {
		t.Fatalf("running runit status = %+v", got)
	}
	if got := parsePID("run: /service/dict: (pid 412) 4s"); got != 412 {
		t.Fatalf("runit PID = %d, want 412", got)
	}
	if got := parseRunitServiceStatus("down: /service/dict: 2s", nil); got.State != "stopped" {
		t.Fatalf("stopped runit status = %+v", got)
	}
	if got := parseS6ServiceStatus("true 512", nil); got.State != "running" || got.PID != 512 {
		t.Fatalf("running s6 status = %+v", got)
	}
	if got := parseS6ServiceStatus("false 0", nil); got.State != "stopped" || got.AutoStart != "unknown" {
		t.Fatalf("stopped s6 status = %+v", got)
	}
	if got := parseS6ServiceStatus("true 512", errors.New("probe failed")); got.State != "unknown" {
		t.Fatalf("failed s6 status query = %+v", got)
	}
}

func TestParseLaunchdServiceStatus(t *testing.T) {
	run := func(name string, args ...string) ([]byte, error) {
		if name != "launchctl" || len(args) < 2 || args[0] != "print-disabled" {
			t.Fatalf("unexpected launchd status command: %s %v", name, args)
		}
		return []byte("{ io.github.apimgr.dict => enabled }"), nil
	}
	status := parseLaunchdServiceStatus("state = running\npid = 812\n", nil, "io.github.apimgr.dict", run)
	if status.Installed != "installed" || status.State != "running" || status.AutoStart != "enabled" || status.PID != 812 {
		t.Fatalf("running launchd status = %+v", status)
	}
}

func TestNormalizeServiceState(t *testing.T) {
	for _, test := range []struct{ input, want string }{
		{"active", "running"}, {"inactive", "stopped"}, {"disabled", "disabled"}, {"activating", "unknown"},
	} {
		if got := normalizeServiceState(test.input); got != test.want {
			t.Errorf("normalizeServiceState(%q) = %q, want %q", test.input, got, test.want)
		}
	}
}
