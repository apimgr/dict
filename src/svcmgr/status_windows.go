//go:build windows

package svcmgr

import (
	"errors"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

func QueryStatus(serviceName string, _ ...string) ServiceStatus {
	manager, err := mgr.Connect()
	if err != nil {
		return unknownServiceStatus(serviceQueryFailureClass(err))
	}
	defer manager.Disconnect()
	service, err := manager.OpenService(serviceName)
	if err != nil {
		if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			return notInstalledServiceStatus()
		}
		return unknownServiceStatus(serviceQueryFailureClass(err))
	}
	defer service.Close()
	configuration, err := service.Config()
	if err != nil {
		return unknownServiceStatus(serviceQueryFailureClass(err))
	}
	status, err := service.Query()
	if err != nil {
		return unknownServiceStatus(serviceQueryFailureClass(err))
	}
	autoStart := windowsAutoStart(configuration.StartType, configuration.DelayedAutoStart)
	state := windowsServiceState(status.State)
	if state == "stopped" && autoStart == "disabled" {
		state = "disabled"
	}
	servicePID := int(status.ProcessId)
	if state == "running" && servicePID <= 0 {
		return unknownServiceStatus("pid_unavailable")
	}
	return ServiceStatus{Installed: "installed", State: state, AutoStart: autoStart, PID: servicePID}
}

func windowsAutoStart(startType uint32, delayed bool) string {
	if startType == windows.SERVICE_AUTO_START || delayed {
		return "enabled"
	}
	if startType == windows.SERVICE_DISABLED || startType == windows.SERVICE_DEMAND_START {
		return "disabled"
	}
	return "unknown"
}

func windowsServiceState(state svc.State) string {
	switch state {
	case svc.Stopped:
		return "stopped"
	case svc.StartPending:
		return "start_pending"
	case svc.StopPending:
		return "stop_pending"
	case svc.Running:
		return "running"
	case svc.ContinuePending:
		return "continue_pending"
	case svc.PausePending:
		return "pause_pending"
	case svc.Paused:
		return "paused"
	default:
		return "unknown"
	}
}

func serviceQueryFailureClass(err error) string {
	switch {
	case errors.Is(err, windows.ERROR_ACCESS_DENIED):
		return "access_denied"
	case errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST):
		return "service_not_installed"
	case errors.Is(err, windows.RPC_S_SERVER_UNAVAILABLE):
		return "rpc_unavailable"
	default:
		return "query_failed"
	}
}
