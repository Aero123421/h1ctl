//go:build !windows

package config

import (
	"fmt"
	"os"
)

// EnsurePrivateDir creates dir (and parents) and restricts dir itself to the
// owner (0700), tightening it if it already existed with looser bits.
func EnsurePrivateDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return os.Chmod(dir, 0o700)
}

// RestrictFile makes path readable and writable by the owner only (0600).
func RestrictFile(path string) error { return os.Chmod(path, 0o600) }

// CheckPrivate reports whether path is inaccessible to group and others.
func CheckPrivate(path string) (bool, string, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return false, "", err
	}
	mode := fi.Mode().Perm()
	if mode&0o077 != 0 {
		return false, fmt.Sprintf("permissions are %04o; expected owner-only (%04o)", mode, mode&0o700), nil
	}
	return true, fmt.Sprintf("permissions are %04o", mode), nil
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
