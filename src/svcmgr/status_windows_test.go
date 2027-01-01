//go:build windows

package svcmgr

import (
	"errors"
	"testing"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

func TestWindowsAutoStartLabels(t *testing.T) {
	for _, test := range []struct {
		startType uint32
		delayed   bool
		want      string
	}{
		{windows.SERVICE_AUTO_START, false, "enabled"},
		{windows.SERVICE_AUTO_START, true, "enabled"},
		{windows.SERVICE_DEMAND_START, false, "disabled"},
		{windows.SERVICE_DISABLED, false, "disabled"},
		{99, false, "unknown"},
	} {
		if got := windowsAutoStart(test.startType, test.delayed); got != test.want {
			t.Errorf("windowsAutoStart(%d, %t) = %q; want %q", test.startType, test.delayed, got, test.want)
		}
	}
}

func TestWindowsServiceStateLabels(t *testing.T) {
	for _, test := range []struct {
		state svc.State
		want  string
	}{
		{svc.Stopped, "stopped"},
		{svc.StartPending, "start_pending"},
		{svc.StopPending, "stop_pending"},
		{svc.Running, "running"},
		{svc.ContinuePending, "continue_pending"},
		{svc.PausePending, "pause_pending"},
		{svc.Paused, "paused"},
		{svc.State(255), "unknown"},
	} {
		if got := windowsServiceState(test.state); got != test.want {
			t.Errorf("windowsServiceState(%d) = %q; want %q", test.state, got, test.want)
		}
	}
}

func TestWindowsServiceQueryFailureClasses(t *testing.T) {
	for _, test := range []struct {
		err  error
		want string
	}{
		{windows.ERROR_ACCESS_DENIED, "access_denied"},
		{windows.ERROR_SERVICE_DOES_NOT_EXIST, "service_not_installed"},
		{windows.RPC_S_SERVER_UNAVAILABLE, "rpc_unavailable"},
		{errors.New("other SCM failure"), "query_failed"},
	} {
		if got := serviceQueryFailureClass(test.err); got != test.want {
			t.Errorf("serviceQueryFailureClass(%v) = %q; want %q", test.err, got, test.want)
		}
	}
}
