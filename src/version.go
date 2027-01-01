package main

import (
	"strconv"
	"time"
)

var (
	Version      = "devel"
	CommitID     = "N/A"
	BuildEpoch   = "0"
	OfficialSite = ""
	InternalName = ""
	InternalOrg  = ""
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
