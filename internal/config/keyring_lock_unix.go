//go:build unix

package config

import (
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"syscall"
)

// openSharedKeyringLock opens a canonical per-UID lock file independent of
// Store.Dir, HOME, XDG_CONFIG_HOME, XDG_RUNTIME_DIR and TMPDIR so concurrent
// Save/Recover operations across different config directories and environments
// always serialize on the same OS lock file.
func openSharedKeyringLock() (*os.File, error) {
	uid := os.Getuid()
	var dir string
	if u, err := user.Current(); err == nil && u.HomeDir != "" && filepath.IsAbs(u.HomeDir) {
		cand := filepath.Join(u.HomeDir, ".h1ctl-lock")
		if err := ensureOwnedDir(cand, uid); err == nil {
			dir = cand
		}
	}
	if dir == "" {
		cand := filepath.Join("/tmp", fmt.Sprintf("h1ctl-lock-%d", uid))
		if err := ensureOwnedDir(cand, uid); err != nil {
			return nil, err
		}
		dir = cand
	}
	path := filepath.Join(dir, "signing-key.lock")
	var fd int
	var err error
	for {
		fd, err = syscall.Open(path, syscall.O_RDWR|syscall.O_CREAT|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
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
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG || int(st.Uid) != uid {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("shared keyring lock %s is not a user-owned regular file", path)
	}
	f := os.NewFile(uintptr(fd), path)
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

func ensureOwnedDir(dir string, uid int) error {
	if err := os.Mkdir(dir, 0o700); err != nil && !os.IsExist(err) {
		return err
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 || !ok || int(st.Uid) != uid {
		return fmt.Errorf("shared lock dir %s is not a directory owned by uid %d", dir, uid)
	}
	return os.Chmod(dir, 0o700)
}
