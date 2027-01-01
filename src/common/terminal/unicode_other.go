//go:build !windows

package terminal

import (
	"os"
	"strings"
)

func supportsUTF8Encoding() bool {
	for _, name := range []string{"LC_ALL", "LC_CTYPE", "LANG"} {
		value := strings.TrimSpace(os.Getenv(name))
		if value == "" {
			continue
		}
		value = strings.SplitN(value, "@", 2)[0]
		_, encoding, found := strings.Cut(value, ".")
		if !found {
			return false
		}
		encoding = strings.ToUpper(encoding)
		return encoding == "UTF-8" || encoding == "UTF8"
	}
	return false
}
