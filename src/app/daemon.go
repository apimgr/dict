package app

import "strings"

func daemonizeServerProcess(requested bool, serviceAction string, args []string, language string) (bool, error) {
	if !shouldDaemonizeServer(requested, serviceAction, daemonChildProcess(), false, false) {
		return false, nil
	}
	managed, container := daemonExecutionContext()
	if !shouldDaemonizeServer(requested, serviceAction, daemonChildProcess(), managed, container) {
		return false, nil
	}
	return startServerDaemon(args, language)
}

func shouldDaemonizeServer(requested bool, serviceAction string, child, managed, container bool) bool {
	return requested && serviceAction == "" && !child && !managed && !container
}

func daemonFlagOrSetting(flagValue, flagVisited, settingValue bool) bool {
	if flagVisited {
		return flagValue
	}
	return settingValue
}

func filterDaemonFlag(args []string) []string {
	filtered := make([]string, 0, len(args))
	for _, arg := range args {
		if arg == "--daemon" || strings.HasPrefix(arg, "--daemon=") {
			continue
		}
		filtered = append(filtered, arg)
	}
	return filtered
}
