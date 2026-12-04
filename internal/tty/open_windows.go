//go:build windows

package tty

import "os"

// Open opens the console: CONIN$ for keys and CONOUT$ for output.
func Open() (Terminal, error) {
	in, err := os.OpenFile("CONIN$", os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	out, err := os.OpenFile("CONOUT$", os.O_RDWR, 0)
	if err != nil {
		_ = in.Close()
		return nil, err
	}
	return &fileTerminal{in: in, out: out}, nil
}
