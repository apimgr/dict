//go:build windows

package main

import "os"

func restartClientProcess(path string, args []string) error {
	process, err := os.StartProcess(path, args, &os.ProcAttr{Env: os.Environ(), Files: []*os.File{os.Stdin, os.Stdout, os.Stderr}})
	if err != nil {
		return err
	}
	_ = process.Release()
	os.Exit(0)
	return nil
}
