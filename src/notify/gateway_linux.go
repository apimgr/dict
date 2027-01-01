//go:build linux

package notify

import (
	"encoding/binary"
	"net"
	"os"
	"strconv"
	"strings"
)

func defaultGatewayIPv4() string {
	contents, err := os.ReadFile("/proc/net/route")
	if err != nil {
		return ""
	}
	return parseLinuxDefaultGateway(string(contents))
}

func parseLinuxDefaultGateway(contents string) string {
	lines := strings.Split(contents, "\n")
	for _, line := range lines[1:] {
		fields := strings.Fields(line)
		if len(fields) < 4 || fields[1] != "00000000" {
			continue
		}
		flags, err := strconv.ParseUint(fields[3], 16, 32)
		if err != nil || flags&2 == 0 {
			continue
		}
		gateway, err := strconv.ParseUint(fields[2], 16, 32)
		if err != nil || gateway == 0 {
			continue
		}
		var raw [4]byte
		binary.LittleEndian.PutUint32(raw[:], uint32(gateway))
		return net.IP(raw[:]).String()
	}
	return ""
}
