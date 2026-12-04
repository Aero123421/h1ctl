//go:build !windows

package tty

import (
	"os"

	"golang.org/x/sys/unix"
)

// foreground reports whether this process belongs to the terminal's
// foreground process group. A background process must not prompt: it could
// read a keystroke the human typed for the program in the foreground.
func foreground(f *os.File) bool {
	pgrp, err := unix.IoctlGetInt(int(f.Fd()), unix.TIOCGPGRP)
	return err == nil && pgrp == unix.Getpgrp()
}
