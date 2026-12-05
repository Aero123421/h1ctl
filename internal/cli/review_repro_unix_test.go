//go:build unix

package cli

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// R13: a symlink pointing to a FIFO passed via --file must be rejected
// immediately without blocking in open().
func TestReviewBodySymlinkToFIFOIsRejectedWithoutBlocking(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "pipe.fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skipf("mkfifo unavailable: %v", err)
	}
	link := filepath.Join(dir, "body.json")
	if err := os.Symlink(fifo, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := readLimited(link, nil, dir)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("symlink to FIFO was accepted")
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("readLimited blocked on symlink to FIFO")
	}
}
