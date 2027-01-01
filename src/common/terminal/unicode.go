package terminal

import (
	"os"
)

func SupportsUnicode(enabled, isTTY bool) bool {
	if !enabled || !isTTY || os.Getenv("TERM") == "dumb" {
		return false
	}
	return supportsUTF8Encoding()
}
