//go:build !windows

package svcmgr

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

func QueryStatus(serviceName string, organizations ...string) ServiceStatus {
	if !validServiceName(serviceName) {
		return unknownServiceStatus("invalid_service_name")
	}
	manager, err := Detect()
	if err != nil {
		return unknownServiceStatus("manager_unavailable")
	}
	organization := ""
	if len(organizations) > 0 {
		organization = organizations[0]
	}
	return queryUnixServiceStatus(manager, serviceName, organization, runStatusCommand)
}

func queryUnixServiceStatus(manager Manager, service, organization string, run statusCommandRunner) ServiceStatus {
	switch manager {
	case Systemd:
		command, args := serviceStatusCommand(manager, service, organization)
		output, err := run(command, args...)
		if err != nil {
			return unknownServiceStatus("query_failed")
		}
		return parseSystemdServiceStatus(string(output))
	case OpenRC:
		if !regularServiceFile("/etc/init.d/" + service) {
			return notInstalledServiceStatus()
		}
		command, args := serviceStatusCommand(manager, service, organization)
		return queryScriptServiceStatus(run, command, args, 1, readPIDFile(openRCServicePIDPath(organization, service)), func() string {
			output, err := run("rc-update", "show", "default")
			if err != nil {
				return "unknown"
			}
			if serviceListed(string(output), service) {
				return "enabled"
			}
			return "disabled"
		}())
	case Runit:
		directory, err := runitScanDirectory()
		if err != nil {
			return unknownServiceStatus("scan_directory_unavailable")
		}
		path := filepath.Join(directory, service)
		if _, err := os.Stat(filepath.Join("/etc/sv", service)); err != nil {
			return notInstalledServiceStatus()
		}
		if _, err := os.Lstat(path); err != nil {
			return ServiceStatus{Installed: "installed", State: "disabled", AutoStart: "disabled"}
		}
		command, args := serviceStatusCommand(manager, path, organization)
		output, err := run(command, args...)
		return parseRunitServiceStatus(string(output), err)
	case S6:
		directory, err := s6ScanDirectory()
		if err != nil {
			return unknownServiceStatus("scan_directory_unavailable")
		}
		path := filepath.Join(directory, service)
		if _, err := os.Stat("/etc/s6/sv/" + service); err != nil {
			return notInstalledServiceStatus()
		}
		if _, err := os.Lstat(path); err != nil {
			return ServiceStatus{Installed: "installed", State: "disabled", AutoStart: "disabled"}
		}
		command, args := serviceStatusCommand(manager, path, organization)
		output, err := run(command, args...)
		status := parseS6ServiceStatus(string(output), err)
		if status.State != "unknown" {
			status.AutoStart = "enabled"
		}
		return status
	case SysV:
		path := "/etc/init.d/" + service
		if !regularServiceFile(path) {
			return notInstalledServiceStatus()
		}
		command, args := serviceStatusCommand(manager, service, organization)
		return queryScriptServiceStatus(run, command, args, 3, readPIDFile(sysVServicePIDPath(organization, service)), sysVAutostart(service, run))
	case RCD:
		path := "/usr/local/etc/rc.d/" + service
		if !regularServiceFile(path) {
			return notInstalledServiceStatus()
		}
		command, args := serviceStatusCommand(manager, service, organization)
		return queryScriptServiceStatus(run, command, args, 1, readPIDFile(rcdServicePIDPath(organization, service)), rcDAutostart(service, run))
	case Launchd:
		label := "io.github." + service
		if organization != "" {
			label = "io.github." + organization + "." + service
		}
		path := "/Library/LaunchDaemons/" + label + ".plist"
		if !regularServiceFile(path) {
			return notInstalledServiceStatus()
		}
		command, args := serviceStatusCommand(manager, service, organization)
		output, err := run(command, args...)
		return parseLaunchdServiceStatus(string(output), err, label, run)
	default:
		return unknownServiceStatus("unsupported_manager")
	}
}

type statusCommandRunner func(string, ...string) ([]byte, error)

func serviceStatusCommand(manager Manager, service, organization string) (string, []string) {
	switch manager {
	case Systemd:
		return "systemctl", []string{"show", service + ".service", "--property=LoadState,ActiveState,UnitFileState,MainPID", "--value"}
	case OpenRC:
		return "rc-service", []string{service, "status"}
	case Runit:
		return "sv", []string{"status", service}
	case S6:
		return "s6-svstat", []string{"-o", "up,pid", service}
	case SysV:
		return filepath.Join("/etc/init.d", service), []string{"status"}
	case RCD:
		return "service", []string{service, "onestatus"}
	case Launchd:
		return "launchctl", []string{"print", "system/io.github." + organization + "." + service}
	default:
		return "", nil
	}
}

func runStatusCommand(name string, args ...string) ([]byte, error) {
	return exec.Command(name, args...).CombinedOutput()
}

func parseSystemdServiceStatus(output string) ServiceStatus {
	lines := strings.Split(strings.TrimSpace(output), "\n")
	if len(lines) < 4 || lines[0] == "not-found" || lines[0] != "loaded" {
		return notInstalledServiceStatus()
	}
	state := normalizeServiceState(lines[1])
	autoStart := "unknown"
	if lines[2] == "enabled" || lines[2] == "enabled-runtime" {
		autoStart = "enabled"
	} else if lines[2] == "disabled" || lines[2] == "static" || lines[2] == "masked" {
		autoStart = "disabled"
	}
	pid, _ := strconv.Atoi(strings.TrimSpace(lines[3]))
	if state == "unknown" || autoStart == "unknown" || (state == "running" && pid <= 0) {
		return ServiceStatus{Installed: "installed", State: "unknown", AutoStart: autoStart, PID: 0, FailureClass: "incomplete_status"}
	}
	if state == "stopped" && autoStart == "disabled" {
		state = "disabled"
	}
	return ServiceStatus{Installed: "installed", State: state, AutoStart: autoStart, PID: pid}
}

func queryScriptServiceStatus(run statusCommandRunner, command string, args []string, stoppedExit int, pid int, autoStart string) ServiceStatus {
	output, err := run(command, args...)
	if err == nil {
		if pid <= 0 {
			pid = parsePID(string(output))
		}
		if pid <= 0 {
			return unknownServiceStatus("pid_unavailable")
		}
		return ServiceStatus{Installed: "installed", State: "running", AutoStart: autoStart, PID: pid}
	}
	var exitError *exec.ExitError
	if errors.As(err, &exitError) && (exitError.ExitCode() == stoppedExit || (stoppedExit == 3 && exitError.ExitCode() == 1)) {
		state := "stopped"
		if autoStart == "disabled" {
			state = "disabled"
		}
		return ServiceStatus{Installed: "installed", State: state, AutoStart: autoStart}
	}
	_ = output
	return unknownServiceStatus("query_failed")
}

func parseRunitServiceStatus(output string, err error) ServiceStatus {
	if err != nil {
		var exitError *exec.ExitError
		if !errors.As(err, &exitError) || exitError.ExitCode() != 1 || !strings.HasPrefix(strings.TrimSpace(output), "down:") {
			return unknownServiceStatus("query_failed")
		}
	}
	if !strings.HasPrefix(strings.TrimSpace(output), "run:") {
		return ServiceStatus{Installed: "installed", State: "stopped", AutoStart: "enabled"}
	}
	pid := parsePID(output)
	if pid <= 0 {
		return unknownServiceStatus("pid_unavailable")
	}
	return ServiceStatus{Installed: "installed", State: "running", AutoStart: "enabled", PID: pid}
}

func parseS6ServiceStatus(output string, err error) ServiceStatus {
	if err != nil {
		return unknownServiceStatus("query_failed")
	}
	fields := strings.Fields(strings.TrimSpace(output))
	if len(fields) != 2 || (fields[0] != "true" && fields[0] != "false") {
		return unknownServiceStatus("invalid_status")
	}
	if fields[0] == "false" {
		return ServiceStatus{Installed: "installed", State: "stopped", AutoStart: "unknown"}
	}
	pid, err := strconv.Atoi(fields[1])
	if err != nil || pid <= 0 {
		return unknownServiceStatus("invalid_status")
	}
	return ServiceStatus{Installed: "installed", State: "running", AutoStart: "unknown", PID: pid}
}

func parseLaunchdServiceStatus(output string, err error, service string, run statusCommandRunner) ServiceStatus {
	if err != nil {
		var exitError *exec.ExitError
		if !errors.As(err, &exitError) || exitError.ExitCode() != 113 {
			return unknownServiceStatus("query_failed")
		}
		return ServiceStatus{Installed: "installed", State: "stopped", AutoStart: launchdPlistAutoStart(service)}
	}
	state := "unknown"
	pid := 0
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "state = ") {
			state = normalizeServiceState(strings.TrimPrefix(line, "state = "))
		}
		if strings.HasPrefix(line, "pid = ") {
			pid, _ = strconv.Atoi(strings.TrimPrefix(line, "pid = "))
		}
	}
	if state == "unknown" {
		return unknownServiceStatus("invalid_status")
	}
	autoStart := "enabled"
	label := strings.TrimSpace(service)
	disabled, disableErr := run("launchctl", "print-disabled", "system")
	if disableErr != nil {
		autoStart = "unknown"
	} else if strings.Contains(string(disabled), label+" => disabled") {
		autoStart = "disabled"
	}
	if state == "running" && pid <= 0 {
		return unknownServiceStatus("pid_unavailable")
	}
	return ServiceStatus{Installed: "installed", State: state, AutoStart: autoStart, PID: pid}
}

func launchdPlistAutoStart(label string) string {
	contents, err := os.ReadFile("/Library/LaunchDaemons/" + label + ".plist")
	if err != nil {
		return "unknown"
	}
	text := strings.ReplaceAll(string(contents), "\n", " ")
	keyIndex := strings.Index(text, "<key>RunAtLoad</key>")
	if keyIndex < 0 {
		return "unknown"
	}
	value := strings.TrimSpace(text[keyIndex+len("<key>RunAtLoad</key>"):])
	if strings.HasPrefix(value, "<true/>") {
		return "enabled"
	}
	if strings.HasPrefix(value, "<false/>") {
		return "disabled"
	}
	return "unknown"
}

func normalizeServiceState(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "active", "running", "run", "up":
		return "running"
	case "inactive", "stopped", "down", "dead":
		return "stopped"
	case "disabled":
		return "disabled"
	default:
		return "unknown"
	}
}

func parsePID(value string) int {
	fields := strings.Fields(value)
	for index, field := range fields {
		if strings.HasPrefix(field, "(pid ") && strings.HasSuffix(field, ")") {
			pid, _ := strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(field, "(pid "), ")"))
			return pid
		}
		if field == "(pid" && index+1 < len(fields) {
			pid, _ := strconv.Atoi(strings.TrimSuffix(fields[index+1], ")"))
			return pid
		}
	}
	return 0
}

func serviceListed(output, service string) bool {
	for _, field := range strings.Fields(output) {
		if strings.Trim(field, "*[]()") == service {
			return true
		}
	}
	return false
}

func regularServiceFile(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}

func readPIDFile(path string) int {
	contents, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(contents)))
	if err != nil || pid <= 0 {
		return 0
	}
	return pid
}

func openRCServicePIDPath(organization, service string) string {
	return "/var/run/" + organization + "-" + service + ".pid"
}

func sysVServicePIDPath(organization, service string) string {
	return "/var/run/" + organization + "-" + service + ".pid"
}

func rcdServicePIDPath(organization, service string) string {
	return "/var/run/" + organization + "-" + service + ".pid"
}

func sysVAutostart(service string, run statusCommandRunner) string {
	output, err := run("chkconfig", "--list", service)
	if err == nil {
		if strings.Contains(string(output), "3:on") || strings.Contains(string(output), "5:on") {
			return "enabled"
		}
		return "disabled"
	}
	for _, runlevel := range []string{"2", "3", "4", "5"} {
		matches, globErr := filepath.Glob("/etc/rc" + runlevel + ".d/S*" + service)
		if globErr != nil {
			return "unknown"
		}
		if len(matches) > 0 {
			return "enabled"
		}
	}
	for _, runlevel := range []string{"2", "3", "4", "5"} {
		if _, statErr := os.Stat("/etc/rc" + runlevel + ".d"); statErr != nil {
			return "unknown"
		}
	}
	return "disabled"
}

func rcDAutostart(service string, run statusCommandRunner) string {
	output, err := run("sysrc", "-n", service+"_enable")
	if err != nil {
		return "unknown"
	}
	if strings.EqualFold(strings.TrimSpace(string(output)), "yes") || strings.TrimSpace(string(output)) == "1" {
		return "enabled"
	}
	return "disabled"
}

