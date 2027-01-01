//go:build !windows

package svcmgr

import (
	"strings"
	"testing"
)

func TestSystemServiceDefinitionsCoverRequiredManagers(t *testing.T) {
	managers := []Manager{Systemd, OpenRC, SysV, Runit, S6, RCD, Launchd}
	for _, manager := range managers {
		files, err := systemServiceFiles(manager, "apimgr", "dict", "/usr/local/bin/dict")
		if err != nil {
			t.Fatalf("%s definition: %v", manager, err)
		}
		if len(files) == 0 {
			t.Errorf("%s generated no service files", manager)
			continue
		}
		for _, file := range files {
			if file.path == "" || file.contents == "" {
				t.Errorf("%s generated an incomplete service file: %#v", manager, file)
			}
		}
	}
}

func TestSystemServiceDefinitionsFollowManagerContracts(t *testing.T) {
	tests := []struct {
		manager Manager
		want    []string
	}{
		{Systemd, []string{"Description=dict service", "Documentation=https://github.com/apimgr/dict/tree/main/docs", "Environment=\"HOME=", "ProtectSystem=true", "ProtectHome=yes", "WantedBy=multi-user.target"}},
		{OpenRC, []string{"#!/sbin/openrc-run", "pidfile=/var/run/apimgr-dict.pid", "command_background=true", "start_pre()"}},
		{SysV, []string{"### BEGIN INIT INFO", "DAEMON_USER=dict", "start-stop-daemon --start", "--retry 30"}},
		{Runit, []string{"/etc/sv/dict/run", "exec '/usr/local/bin/dict' 2>&1"}},
		{S6, []string{"/etc/s6/sv/dict/run", "s6-log n10 s1000000"}},
		{RCD, []string{"/usr/local/etc/rc.d/dict", "rcvar=dict_enable", "-P ${pidfile} -r -f '/usr/local/bin/dict'"}},
		{Launchd, []string{"/Library/LaunchDaemons/io.github.apimgr.dict.plist", "io.github.apimgr.dict", "KeepAlive"}},
	}
	for _, test := range tests {
		files, err := systemServiceFiles(test.manager, "apimgr", "dict", "/usr/local/bin/dict")
		if err != nil {
			t.Fatalf("%s definition: %v", test.manager, err)
		}
		combined := ""
		for _, file := range files {
			combined += file.path + "\n" + file.contents
		}
		for _, expected := range test.want {
			if !strings.Contains(combined, expected) {
				t.Errorf("%s definition is missing %q", test.manager, expected)
			}
		}
	}
}

func TestUpdateRCConfReplacesOnlyMatchingSetting(t *testing.T) {
	got := updateRCConf("dict_enable=NO\nother_enable=YES\ndict_enable=YES\n", "dict_enable", "YES")
	if strings.Count(got, "dict_enable=") != 1 || !strings.Contains(got, "other_enable=YES") || !strings.Contains(got, `dict_enable="YES"`) {
		t.Fatalf("rc.conf update = %q", got)
	}
}
