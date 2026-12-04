//go:build windows

package tty

import (
	"os"

	"golang.org/x/sys/windows"
)

// flushInput discards unread console input events.
func flushInput(f *os.File) error {
	return windows.FlushConsoleInputBuffer(windows.Handle(f.Fd()))
}
