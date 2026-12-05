//go:build windows

package config

import (
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// openSharedKeyringLock opens a canonical user-scoped lock file via the
// Windows KnownFolder API (independent of Store.Dir and env overrides) so
// concurrent Save/Recover operations across different config directories
// always serialize on the same OS lock file.
func openSharedKeyringLock() (*os.File, error) {
	base, err := windows.KnownFolderPath(windows.FOLDERID_LocalAppData, 0)
	if err != nil || base == "" {
		base, err = os.UserCacheDir()
		if err != nil || base == "" {
			base = os.TempDir()
		}
	}
	dir := filepath.Join(base, "h1ctl-lock")
	if err := EnsurePrivateDir(dir); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "signing-key.lock")
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if err := RestrictFile(path); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}
