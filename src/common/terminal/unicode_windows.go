package terminal

import "golang.org/x/sys/windows"

func supportsUTF8Encoding() bool {
	codePage, err := windows.GetConsoleOutputCP()
	return err == nil && codePage == 65001
}
