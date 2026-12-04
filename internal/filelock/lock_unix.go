//go:build !windows

package filelock

import (
	"os"
	"syscall"
)

// Lock blocks until f holds an exclusive lock.
func Lock(f *os.File) error { return lock(f, syscall.LOCK_EX) }

// RLock blocks until f holds a shared lock.
func RLock(f *os.File) error { return lock(f, syscall.LOCK_SH) }

// Unlock releases the lock held through f.
func Unlock(f *os.File) error { return syscall.Flock(int(f.Fd()), syscall.LOCK_UN) }

func lock(f *os.File, how int) error {
	for {
		if err := syscall.Flock(int(f.Fd()), how); err != syscall.EINTR {
			return err
		}
	}
}
