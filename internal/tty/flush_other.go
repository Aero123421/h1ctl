//go:build !linux && !darwin && !freebsd && !netbsd && !openbsd && !dragonfly && !windows

package tty

import "os"

// flushInput is a no-op where no portable input flush exists; the
// anti-muscle-memory delay still applies.
func flushInput(*os.File) error { return nil }
