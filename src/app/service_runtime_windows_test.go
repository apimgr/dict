//go:build windows

package app

import (
	"context"
	"errors"
	"testing"
	"time"

	"golang.org/x/sys/windows/svc"
)

func TestWindowsServiceExitCodes(t *testing.T) {
	for _, test := range []struct {
		name string
		err  error
		want uint32
	}{
		{name: "normal shutdown", want: 0},
		{name: "update restart", err: errServerUpdateRestarted, want: 75},
		{name: "usage failure", err: usageError{message: "bad flag"}, want: 2},
		{name: "runtime failure", err: errors.New("startup failed"), want: 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			restart, got := windowsServiceExit(test.err)
			if restart || got != test.want {
				t.Fatalf("service exit = (%t, %d), want (false, %d)", restart, got, test.want)
			}
		})
	}
}

func TestWindowsServiceControlDrainsServerOnStopAndShutdown(t *testing.T) {
	for _, command := range []struct {
		name string
		cmd  svc.Cmd
	}{{"stop", svc.Stop}, {"shutdown", svc.Shutdown}} {
		t.Run(command.name, func(t *testing.T) {
			requests := make(chan svc.ChangeRequest)
			statuses := make(chan svc.Status, 4)
			started := make(chan struct{})
			finished := make(chan struct{})
			result := make(chan [2]uint32, 1)
			service := windowsServiceRuntime{run: func(ctx context.Context) error {
				close(started)
				<-ctx.Done()
				close(finished)
				return nil
			}}
			go func() {
				restart, exitCode := service.Execute(nil, requests, statuses)
				result <- [2]uint32{boolAsUint32(restart), exitCode}
			}()
			if status := <-statuses; status.State != svc.StartPending {
				t.Fatalf("first service status = %v, want start-pending", status.State)
			}
			if status := <-statuses; status.State != svc.Running {
				t.Fatalf("second service status = %v, want running", status.State)
			}
			select {
			case <-started:
			case <-time.After(time.Second):
				t.Fatal("server run did not start")
			}
			requests <- svc.ChangeRequest{Cmd: svc.Interrogate}
			if status := <-statuses; status.State != svc.Running {
				t.Fatalf("interrogate status = %v, want running", status.State)
			}
			requests <- svc.ChangeRequest{Cmd: command.cmd}
			if status := <-statuses; status.State != svc.StopPending {
				t.Fatalf("stop status = %v, want stop-pending", status.State)
			}
			select {
			case <-finished:
			case <-time.After(time.Second):
				t.Fatal("server run did not finish after service control")
			}
			select {
			case got := <-result:
				if got != [2]uint32{0, 0} {
					t.Fatalf("service result = %#v, want normal stop", got)
				}
			case <-time.After(time.Second):
				t.Fatal("service control handler did not return")
			}
		})
	}
}

func boolAsUint32(value bool) uint32 {
	if value {
		return 1
	}
	return 0
}
