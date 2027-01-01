//go:build !windows

package main

import "os"

func replaceClientConfigFile(newPath, target string) error {
	return os.Rename(newPath, target)
}

func replaceCLIFile(newPath, executable string) error {
	return os.Rename(newPath, executable)
}

func cleanupCLIUpdateBackup() {}
