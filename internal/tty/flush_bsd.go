//go:build darwin || freebsd || netbsd || openbsd || dragonfly

package tty

import (
	"os"

	"golang.org/x/sys/unix"
)

// fread is FREAD from <sys/fcntl.h>: TIOCFLUSH with it discards input only.
const fread = 0x1

// flushInput discards unread terminal input (TIOCFLUSH FREAD).
func flushInput(f *os.File) error {
	return unix.IoctlSetPointerInt(int(f.Fd()), unix.TIOCFLUSH, fread)
}
