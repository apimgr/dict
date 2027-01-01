package app

import "testing"

func TestSupervisedUpdateParentNames(t *testing.T) {
	for _, test := range []struct {
		name string
		want bool
	}{
		{name: "systemd", want: true},
		{name: "launchd", want: true},
		{name: "runsv", want: true},
		{name: "s6-supervise", want: true},
		{name: "daemon", want: true},
		{name: "bash", want: false},
		{name: "openrc", want: false},
		{name: "", want: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := supervisedUpdateParentName(test.name); got != test.want {
				t.Fatalf("supervisor support for %q = %t, want %t", test.name, got, test.want)
			}
		})
	}
}

func TestServerUpdateRestartExitUsesTemporaryFailureStatus(t *testing.T) {
	if err := serverUpdateRestartExit(false); err != nil {
		t.Fatalf("ordinary shutdown result = %v, want nil", err)
	}
	err := serverUpdateRestartExit(true)
	if err == nil || exitCode(err) != 75 {
		t.Fatalf("update restart exit = %v, code %d; want code 75", err, exitCode(err))
	}
}

func TestServerShutdownReasonDistinguishesUpdateRestart(t *testing.T) {
	if got := serverShutdownReason(true); got != "update restart" {
		t.Fatalf("update shutdown reason = %q, want update restart", got)
	}
	if got := serverShutdownReason(false); got != "signal" {
		t.Fatalf("signal shutdown reason = %q, want signal", got)
	}
}

func TestPendingUpdateRecoveryRequiresInstallAuthority(t *testing.T) {
	for _, test := range []struct {
		name            string
		goos            string
		startedElevated bool
		ownsInstall     bool
		want            bool
	}{
		{name: "Unix system root", goos: "linux", startedElevated: true, want: true},
		{name: "Unix system service", goos: "linux", want: false},
		{name: "Unix per-user install", goos: "linux", ownsInstall: true, want: true},
		{name: "Windows service account", goos: "windows", want: false},
		{name: "Windows per-user install", goos: "windows", ownsInstall: true, want: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := canRecoverPendingServerUpdate(test.goos, test.startedElevated, test.ownsInstall); got != test.want {
				t.Fatalf("pending update recovery permission = %t, want %t", got, test.want)
			}
		})
	}
}
