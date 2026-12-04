//go:build !windows

package config

import (
	"os"
	"syscall"
	"testing"
	"time"
)

// A FIFO planted in place of config.json must fail closed at once, not hang
// Load (which may hold the config lock and stall every h1ctl process).
func TestConfigThatIsNotARegularFileFailsClosed(t *testing.T) {
	s, _ := newStore(t)
	mustSave(t, s, Default(), 0)
	if err := os.Remove(s.ConfigPath()); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(s.ConfigPath(), 0o600); err != nil {
		t.Skip("mkfifo:", err)
	}
	done := make(chan Loaded, 1)
	go func() { done <- s.Load() }()
	select {
	case l := <-done:
		if !l.State.FailsClosed() {
			t.Errorf("state = %s, want a fail-closed state", l.State)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Load hung on a FIFO in place of config.json")
	}
}
