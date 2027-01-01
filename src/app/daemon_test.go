package app

import "testing"

func TestDaemonStartDecisionHonorsManualAndManagedModes(t *testing.T) {
	tests := []struct {
		name      string
		requested bool
		service   string
		child     bool
		managed   bool
		container bool
		want      bool
	}{
		{name: "manual request", requested: true, want: true},
		{name: "not requested", want: false},
		{name: "service command", requested: true, service: "start", want: false},
		{name: "daemon child", requested: true, child: true, want: false},
		{name: "managed process", requested: true, managed: true, want: false},
		{name: "application container", requested: true, container: true, want: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := shouldDaemonizeServer(test.requested, test.service, test.child, test.managed, test.container)
			if got != test.want {
				t.Fatalf("shouldDaemonizeServer() = %t, want %t", got, test.want)
			}
		})
	}
}

func TestDaemonFlagOverridesConfigSetting(t *testing.T) {
	for _, test := range []struct {
		name    string
		want    bool
		visited bool
		setting bool
		flag    bool
	}{
		{name: "flag enables", visited: true, flag: true, want: true},
		{name: "flag disables configured daemon", visited: true, setting: true, want: false},
		{name: "config enables", setting: true, want: true},
		{name: "default stays foreground", want: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := daemonFlagOrSetting(test.flag, test.visited, test.setting); got != test.want {
				t.Fatalf("daemonFlagOrSetting() = %t, want %t", got, test.want)
			}
		})
	}
}

func TestFilterDaemonFlagPreservesOtherArguments(t *testing.T) {
	got := filterDaemonFlag([]string{"--config", "/etc/dict", "--daemon", "--port=8080", "--daemon=true"})
	want := []string{"--config", "/etc/dict", "--port=8080"}
	if len(got) != len(want) {
		t.Fatalf("filtered daemon arguments = %#v, want %#v", got, want)
	}
	for index := range want {
		if got[index] != want[index] {
			t.Fatalf("filtered daemon arguments = %#v, want %#v", got, want)
		}
	}
}
