//go:build windows

package cli

import (
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"

	"github.com/Aero123421/h1ctl/internal/config"
)

// newPrivateSnapshot creates an exclusive (ShareMode=0), delete-on-close
// temporary file inside an owner-only directory on Windows so no other process
// can open or mutate the snapshot during upload/retries and the OS deletes it
// automatically even if the process crashes.
func newPrivateSnapshot() (*os.File, func(), error) {
	base, err := windows.KnownFolderPath(windows.FOLDERID_LocalAppData, 0)
	if err != nil || base == "" {
		base = os.TempDir()
	}
	dir := filepath.Join(base, "h1ctl-upload")
	if err := config.EnsurePrivateDir(dir); err != nil {
		return nil, nil, err
	}
	var rnd [16]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return nil, nil, err
	}
	name := filepath.Join(dir, "snap-"+hex.EncodeToString(rnd[:])+".tmp")
	ptr, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, nil, err
	}
	h, err := windows.CreateFile(
		ptr,
		windows.GENERIC_READ|windows.GENERIC_WRITE,
		0, // exclusive: no concurrent reader/writer can open by path
		nil,
		windows.CREATE_NEW,
		windows.FILE_ATTRIBUTE_TEMPORARY|windows.FILE_FLAG_DELETE_ON_CLOSE,
		0,
	)
	if err != nil {
		return nil, nil, err
	}
	f := os.NewFile(uintptr(h), name)
	return f, func() {
		_ = f.Close()
	}, nil
}
