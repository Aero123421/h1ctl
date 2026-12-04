package tty

import (
	"os"

	"golang.org/x/sys/unix"
)

// flushInput discards unread terminal input (tcflush TCIFLUSH).
func flushInput(f *os.File) error {
	return unix.IoctlSetInt(int(f.Fd()), unix.TCFLSH, unix.TCIFLUSH)
}
