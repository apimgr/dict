package app

import "time"

// AppReset is enabled by the current project specification's temporary override.
const AppReset = true

const AppResetCutoff = "202701020133"
const AppResetFloor = ""
const AppResetBaselineCutoff = "202612311211"

func appResetActive() bool {
	return AppReset || validSpecVersion(AppResetFloor)
}

func resetCutoffAt(now time.Time) string {
	cutoff := AppResetBaselineCutoff
	if AppReset && validSpecVersion(AppResetCutoff) && AppResetCutoff <= now.UTC().Format("200601021504") && AppResetCutoff > cutoff {
		cutoff = AppResetCutoff
	}
	if validSpecVersion(AppResetFloor) && AppResetFloor > cutoff {
		cutoff = AppResetFloor
	}
	return cutoff
}

func currentSpecVersionAt(now time.Time) string {
	version := SpecVersion
	if cutoff := resetCutoffAt(now); cutoff > version {
		version = cutoff
	}
	return version
}

func currentSpecVersion() string {
	return currentSpecVersionAt(time.Now())
}

func validSpecVersion(version string) bool {
	if len(version) != 12 {
		return false
	}
	for _, digit := range version {
		if digit < '0' || digit > '9' {
			return false
		}
	}
	return true
}
