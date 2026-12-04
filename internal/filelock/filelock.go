// Package filelock takes advisory whole-file locks: flock on Unix and
// LockFileEx on Windows. A lock belongs to the open file description (Unix)
// or handle (Windows), so two opens of the same file exclude each other even
// inside one process, and every other process that locks the file waits too.
package filelock
