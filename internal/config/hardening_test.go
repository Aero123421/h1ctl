package config

import (
	"os"
	"path/filepath"
	"sync"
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

// R08: Save in an old config directory and Recover in a new directory sharing
// the same keyring must be serialized so the old Save cannot overwrite the new
// Recover's signing key.
func TestReviewRecoveryInNewDirSerializesWithOldDirSave(t *testing.T) {
	kr := NewMemoryKeyring()
	oldDir := filepath.Join(t.TempDir(), "old")
	newDir := filepath.Join(t.TempDir(), "new")
	oldStore := Store{Dir: oldDir, Keyring: kr}
	newStore := Store{Dir: newDir, Keyring: kr}

	cfg, err := oldStore.Save(Default(), 0)
	if err != nil {
		t.Fatalf("initial save: %v", err)
	}
	// Run Save in oldDir and Recover(stopped) in newDir concurrently.
	stopped := Default()
	stopped.Mode = ModeStopped
	modified := cfg.Clone()
	modified.Output.MaxFieldLength = 16000

	start := make(chan struct{})
	var saveErr, recErr error
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		<-start
		_, saveErr = oldStore.Save(modified, cfg.Revision)
	}()
	go func() {
		defer wg.Done()
		<-start
		_, recErr = newStore.Recover(stopped)
	}()
	close(start)
	wg.Wait()

	if recErr != nil {
		t.Fatalf("Recover failed: %v", recErr)
	}
	// After Recover succeeds, if oldStore.Save ran second it must have failed
	// because the keyring is now bound to newDir; if oldStore.Save ran first,
	// Recover ran strictly after it. In EVERY ordering, newStore must verify as
	// ModeStopped and oldStore must NOT silently override it.
	loadedNew := newStore.Load()
	if loadedNew.State != StateVerified || loadedNew.Config.Mode != ModeStopped {
		t.Fatalf("newStore = %+v (saveErr=%v), want StateVerified + ModeStopped", loadedNew, saveErr)
	}
	loadedOld := oldStore.Load()
	if loadedOld.State == StateVerified {
		t.Fatalf("oldStore still verified after Recover in newDir: %+v (saveErr=%v)", loadedOld, saveErr)
	}
}
