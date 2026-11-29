//go:build !windows && !linux && !darwin && !freebsd && !openbsd && !netbsd

package main

import "os"

func isFileTerminal(f *os.File) bool {
	if f == nil {
		return false
	}
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) != 0
}
