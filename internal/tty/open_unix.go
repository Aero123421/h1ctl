//go:build !windows

package tty

import "os"

// Open opens the controlling terminal (/dev/tty) for reading and writing.
func Open() (Terminal, error) {
	f, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	return &fileTerminal{in: f, out: f}, nil
}
