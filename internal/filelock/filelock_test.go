package filelock

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func open(t *testing.T, path string) *os.File {
	t.Helper()
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return f
}

// TestSeparateOpensExclude is the property the config store and the rate
// limiter rely on: two opens of one file inside a single process exclude each
// other, so goroutines serialize exactly like separate processes.
func TestSeparateOpensExclude(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.lock")
	first, second := open(t, path), open(t, path)
	if err := Lock(first); err != nil {
		t.Fatal(err)
	}
	acquired := make(chan error, 1)
	go func() { acquired <- Lock(second) }()
	select {
	case err := <-acquired:
		t.Fatalf("second open locked while the first held the lock (err %v)", err)
	case <-time.After(100 * time.Millisecond):
	}
	if err := Unlock(first); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-acquired:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("second open never acquired the lock after the first released it")
	}
	if err := Unlock(second); err != nil {
		t.Fatal(err)
	}
}

func TestSharedLocksCoexist(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.lock")
	a, b := open(t, path), open(t, path)
	if err := RLock(a); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- RLock(b) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a second shared lock blocked behind the first")
	}
	_ = Unlock(a)
	_ = Unlock(b)
}
