package main

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/apimgr/dict/src/common/i18n"
)

var (
	Version      = "devel"
	CommitID     = "N/A"
	BuildEpoch   = "0"
	OfficialSite = ""
	BuildDate    = "N/A"
)

func init() {
	BuildDate = buildDateFromEpoch(BuildEpoch)
}

func buildDateFromEpoch(value string) string {
	epoch, err := strconv.ParseInt(value, 10, 64)
	if err != nil || epoch <= 0 {
		return "N/A"
	}
	return time.Unix(epoch, 0).UTC().Format(time.RFC3339)
}

func clientVersionOutput(binaryName, goVersion, goos, arch string, languages ...string) string {
	language := "en"
	if len(languages) > 0 && strings.TrimSpace(languages[0]) != "" {
		language = languages[0]
	}
	built := BuildDate
	if parsed, err := time.Parse(time.RFC3339, BuildDate); err == nil {
		built = i18n.FormatTimeInZone(parsed, language, clientTimeLocation())
	}
	return fmt.Sprintf("%s %s (%s)\n%s\n%s\n%s\n", binaryName, Version, CommitID,
		clientDiagnostic(language, "version.built", "{build_date}", built),
		clientDiagnostic(language, "version.go", "{go_version}", goVersion),
		clientDiagnostic(language, "version.os_arch", "{goos}", goos, "{goarch}", arch))
}

func clientTimeLocation() *time.Location {
	if name := strings.TrimSpace(os.Getenv("TZ")); name != "" {
		if location, err := time.LoadLocation(name); err == nil {
			return location
		}
	}
	if time.Local != nil {
		return time.Local
	}
	return time.UTC
}
