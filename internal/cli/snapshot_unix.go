//go:build unix

package cli

import "os"

// newPrivateSnapshot creates a mode-0600 private temporary file and unlinks it
// immediately on Unix so no other process can open or mutate it by path, and
// the OS reclaims it automatically when closed or if the process exits. If
// immediate unlink fails (unusual filesystem), cleanup removes the file after
// closing it.
func newPrivateSnapshot() (*os.File, func(), error) {
	f, err := os.CreateTemp("", "h1ctl-upload-*")
	if err != nil {
		return nil, nil, err
	}
	name := f.Name()
	unlinked := os.Remove(name) == nil
	return f, func() {
		_ = f.Close()
		if !unlinked {
			_ = os.Remove(name)
		}
	}, nil
}
