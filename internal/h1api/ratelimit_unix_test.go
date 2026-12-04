//go:build !windows

package h1api

import (
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// A state file that is not a regular file (a FIFO planted in the config
// directory) or is far larger than any real state must not hang or exhaust
// h1ctl while it holds the account's rate lock: it counts as empty.
func TestSharedRateStateIgnoresIrregularAndHugeFiles(t *testing.T) {
	t.Run("fifo", func(t *testing.T) {
		dir := t.TempDir()
		if err := syscall.Mkfifo(statePath(dir, testCreds.Username), 0o600); err != nil {
			t.Skip("mkfifo:", err)
		}
		var hits atomic.Int32
		c, _ := newTestClient(t, countingOK(&hits), Options{RateStateDir: dir})
		done := make(chan struct{})
		go func() {
			runWrites(t, c, 1)
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("a FIFO in place of the rate state blocked the request")
		}
	})
	t.Run("huge", func(t *testing.T) {
		dir := t.TempDir()
		writeState(t, dir, `{"write":[`+stamps(rateBase, 25)+`]}`+strings.Repeat(" ", 2<<20))
		var hits atomic.Int32
		c, ft := newTestClient(t, countingOK(&hits), Options{RateStateDir: dir})
		runWrites(t, c, 25)
		if len(ft.Waits()) != 0 {
			t.Fatalf("waited %v; an oversized state file must count as empty", ft.Waits())
		}
	})
}
