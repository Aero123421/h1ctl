//go:build windows

package filelock

import (
	"os"

	"golang.org/x/sys/windows"
)

// wholeFile is the byte-range length that covers any file, including bytes
// appended after the lock is taken.
const wholeFile = ^uint32(0)

// Lock blocks until f holds an exclusive lock.
func Lock(f *os.File) error { return lock(f, windows.LOCKFILE_EXCLUSIVE_LOCK) }

// RLock blocks until f holds a shared lock.
func RLock(f *os.File) error { return lock(f, 0) }

// Unlock releases the lock held through f.
func Unlock(f *os.File) error {
	return windows.UnlockFileEx(windows.Handle(f.Fd()), 0, wholeFile, wholeFile, new(windows.Overlapped))
}

func lock(f *os.File, flags uint32) error {
	return windows.LockFileEx(windows.Handle(f.Fd()), flags, 0, wholeFile, wholeFile, new(windows.Overlapped))
}
