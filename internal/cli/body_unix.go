//go:build unix

package cli

import (
	"os"
	"syscall"
)

// openRegularFile opens path without blocking on FIFOs (including symlinks to
// FIFOs), verifies the opened descriptor is a regular file via Fstat, and
// clears O_NONBLOCK before wrapping the descriptor in *os.File so Go's runtime
// poller never sees a non-blocking non-regular FD.
func openRegularFile(path string) (*os.File, error) {
	var fd int
	var err error
	for {
		fd, err = syscall.Open(path, syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
		if err != syscall.EINTR {
			break
		}
	}
	if err != nil {
		return nil, err
	}
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		_ = syscall.Close(fd)
		return nil, err
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		_ = syscall.Close(fd)
		return nil, errNotRegularBody
	}
	if err := syscall.SetNonblock(fd, false); err != nil {
		_ = syscall.Close(fd)
		return nil, err
	}
	return os.NewFile(uintptr(fd), path), nil
}
