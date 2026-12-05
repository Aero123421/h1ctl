package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestZeroStateAndRelativeDirFailClosed(t *testing.T) {
	if !State(0).FailsClosed() {
		t.Fatal("zero State(0) must fail closed")
	}
	if !State(99).FailsClosed() {
		t.Fatal("unknown State(99) must fail closed")
	}
	if _, err := ParseProxyURL("http://:8080"); err == nil {
		t.Fatal("ParseProxyURL accepted empty hostname http://:8080")
	}

	kr := NewMemoryKeyring()
	relStore := Store{Dir: ".config/h1ctl", Keyring: kr}
	if err := relStore.Bind(); err == nil {
		t.Fatal("Bind accepted relative directory")
	}
	if _, err := relStore.Save(Default(), 0); err == nil {
		t.Fatal("Save accepted relative directory")
	}
	if _, err := relStore.Recover(Default()); err == nil {
		t.Fatal("Recover accepted relative directory")
	}
	if (keyRecord{Dir: ".config/h1ctl"}).boundTo(".config/h1ctl") {
		t.Fatal("boundTo matched relative directory")
	}
}

func TestSymlinkConfigIsTamperedNotUnverifiable(t *testing.T) {
	dir := t.TempDir()
	kr := NewMemoryKeyring()
	s := Store{Dir: dir, Keyring: kr}
	if _, err := s.Save(Default(), 0); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(dir, "other.json")
	if err := os.WriteFile(other, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(s.ConfigPath())
	if err := os.Symlink(other, s.ConfigPath()); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	loaded := s.Load()
	if loaded.State != StateTampered {
		t.Fatalf("symlink config state = %s, want tampered (so TUI recovery works)", loaded.State)
	}
}
