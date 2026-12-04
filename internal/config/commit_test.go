package config

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// stallingKeyring, while armed, refuses the keychain write that would move
// the signing key's revision forward. A save then stops exactly where a crash
// between the config file rename and the keychain update would stop it.
type stallingKeyring struct {
	*MemoryKeyring
	armed atomic.Bool
}

func (k *stallingKeyring) Set(service, account, secret string) error {
	if k.armed.Load() && account == accountSigningKey && k.advances(secret) {
		return &UnavailableError{Err: errors.New("the keychain stalled")}
	}
	return k.MemoryKeyring.Set(service, account, secret)
}

func (k *stallingKeyring) advances(secret string) bool {
	var next keyRecord
	if err := json.Unmarshal([]byte(secret), &next); err != nil {
		return false
	}
	cur, err := loadKeyRecord(k.MemoryKeyring)
	if err != nil {
		return next.Revision > 0
	}
	return next.Revision > cur.Revision
}

// stall runs fn with the keychain stalling.
func (k *stallingKeyring) stall(fn func()) {
	k.armed.Store(true)
	defer k.armed.Store(false)
	fn()
}

func newStallingStore(t *testing.T) (Store, *stallingKeyring) {
	t.Helper()
	kr := &stallingKeyring{MemoryKeyring: NewMemoryKeyring()}
	return Store{Dir: filepath.Join(t.TempDir(), "h1ctl"), Keyring: kr}, kr
}

// stalledSave saves next from expected while the keychain stalls, leaving
// next's file in place and the keychain behind it.
func stalledSave(t *testing.T, s Store, kr *stallingKeyring, next Config, expected uint64) error {
	t.Helper()
	var err error
	kr.stall(func() { _, err = s.Save(next, expected) })
	if err == nil {
		t.Fatal("Save succeeded although the keychain stalled")
	}
	return err
}

func record(t *testing.T, kr Keyring) keyRecord {
	t.Helper()
	rec, err := loadKeyRecord(kr)
	if err != nil {
		t.Fatal(err)
	}
	return rec
}

func readConfig(t *testing.T, s Store) []byte {
	t.Helper()
	data, err := os.ReadFile(s.ConfigPath())
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func writeConfig(t *testing.T, s Store, data []byte) {
	t.Helper()
	if err := os.WriteFile(s.ConfigPath(), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func removeConfig(t *testing.T, s Store) {
	t.Helper()
	if err := os.Remove(s.ConfigPath()); err != nil {
		t.Fatal(err)
	}
}

func withMode(c Config, m Mode) Config {
	c = c.Clone()
	c.Mode = m
	return c
}

// Review finding H2: Save put the new file in place before the keychain
// revision moved, and Load accepted any verified file at or above the
// keychain's revision. A crash in between left the keychain behind for good,
// so the file that save replaced could be restored later and still pass.
func TestInterruptedSaveIsCompletedAndRollbackStillCaught(t *testing.T) {
	s, kr := newStallingStore(t)
	v1 := mustSave(t, s, Default(), 0)
	previous := readConfig(t, s)
	err := stalledSave(t, s, kr, withMode(v1, ModeStopped), v1.Revision)
	if !strings.Contains(err.Error(), "next h1ctl run") {
		t.Errorf("Save whose keychain update failed: err = %v, want it to say the next run completes the save", err)
	}

	l := wantState(t, s, StateVerified)
	if l.Config.Revision != v1.Revision+1 || l.Config.Mode != ModeStopped {
		t.Errorf("next Load = revision %d, mode %s; want the interrupted save at revision %d",
			l.Config.Revision, l.Config.Mode, v1.Revision+1)
	}
	if rec := record(t, kr); rec.Revision != v1.Revision+1 {
		t.Errorf("keychain revision after the next Load = %d, want %d", rec.Revision, v1.Revision+1)
	}
	writeConfig(t, s, previous)
	if l := s.Load(); l.State != StateTampered {
		t.Errorf("restoring the file the interrupted save replaced: state = %s, want tampered", l.State)
	}
}

// A crash after the pending write was recorded but before the rename: the
// previous file stays in force and the pending entry is dropped.
func TestSaveInterruptedBeforeTheRenameKeepsThePreviousConfig(t *testing.T) {
	s, kr := newStallingStore(t)
	v1 := mustSave(t, s, Default(), 0)
	previous := readConfig(t, s)
	stalledSave(t, s, kr, withMode(v1, ModeStopped), v1.Revision)
	writeConfig(t, s, previous) // the rename never happened

	l := wantState(t, s, StateVerified)
	if l.Config.Revision != v1.Revision || l.Config.Mode != ModeNormal {
		t.Errorf("Load = revision %d, mode %s; want the previous config at revision %d",
			l.Config.Revision, l.Config.Mode, v1.Revision)
	}
	if rec := record(t, kr); rec.Revision != v1.Revision || rec.PendingRevision != 0 {
		t.Errorf("keychain = revision %d, pending %d; want %d with nothing pending",
			rec.Revision, rec.PendingRevision, v1.Revision)
	}
}

func TestSaveInterruptedThenFileDeletedIsTampering(t *testing.T) {
	s, kr := newStallingStore(t)
	v1 := mustSave(t, s, Default(), 0)
	stalledSave(t, s, kr, withMode(v1, ModeStopped), v1.Revision)
	removeConfig(t, s)
	wantState(t, s, StateTampered)
}

func TestFirstSaveInterruptedBeforeTheRenameIsStillFirstRun(t *testing.T) {
	s, kr := newStallingStore(t)
	stalledSave(t, s, kr, Default(), 0)
	removeConfig(t, s) // the rename never happened

	wantState(t, s, StateFirstRun)
	if rec := record(t, kr); rec.PendingRevision != 0 {
		t.Errorf("pending revision = %d after the interrupted first save was settled, want 0", rec.PendingRevision)
	}
	mustSave(t, s, Default(), 0)
	wantState(t, s, StateVerified)
}

// The interrupted save did land, but the keychain cannot record that now:
// Load must not enforce a file the keychain does not vouch for.
func TestUnrecordableCompletionFailsClosed(t *testing.T) {
	s, kr := newStallingStore(t)
	v1 := mustSave(t, s, Default(), 0)
	stalledSave(t, s, kr, withMode(v1, ModeStopped), v1.Revision)

	var l Loaded
	kr.stall(func() { l = s.Load() })
	if l.State != StateUnverifiable || !strings.Contains(l.Problem, "keychain") {
		t.Fatalf("state = %s (%s), want unverifiable because the keychain cannot record the save", l.State, l.Problem)
	}
	if l.Unverified == nil || l.Unverified.Mode != ModeStopped {
		t.Error("the unrecorded config should still be available for display")
	}
	if l := wantState(t, s, StateVerified); l.Config.Mode != ModeStopped {
		t.Errorf("once the keychain works, Load = mode %s, want the completed save", l.Config.Mode)
	}
}

func TestRecoverInterrupted(t *testing.T) {
	setup := func(t *testing.T) (Store, *stallingKeyring, []byte) {
		s, kr := newStallingStore(t)
		mustSave(t, s, Default(), 0)
		garbage := []byte("garbage")
		writeConfig(t, s, garbage)
		var err error
		kr.stall(func() { _, err = s.Recover(withMode(Default(), ModeStopped)) })
		if err == nil {
			t.Fatal("Recover succeeded although the keychain stalled")
		}
		return s, kr, garbage
	}
	t.Run("before its file write", func(t *testing.T) {
		s, kr, garbage := setup(t)
		interrupted := record(t, kr).PendingRevision
		writeConfig(t, s, garbage) // the rename never happened
		wantState(t, s, StateTampered)
		recovered, err := s.Recover(withMode(Default(), ModeStopped))
		if err != nil {
			t.Fatal(err)
		}
		if recovered.Revision <= interrupted {
			t.Errorf("retried recovery reused revision %d (the interrupted one had %d)", recovered.Revision, interrupted)
		}
		wantState(t, s, StateVerified)
	})
	t.Run("after its rename", func(t *testing.T) {
		s, kr, _ := setup(t)
		l := wantState(t, s, StateVerified)
		if l.Config.Mode != ModeStopped || l.Config.Revision != 2 {
			t.Errorf("Load = revision %d, mode %s; want the recovered config at revision 2", l.Config.Revision, l.Config.Mode)
		}
		if rec := record(t, kr); rec.Revision != 2 {
			t.Errorf("keychain revision = %d, want 2", rec.Revision)
		}
	})
}

// signed returns c as a config file signed with key.
func signed(t *testing.T, c Config, key []byte) []byte {
	t.Helper()
	payload, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(envelope{Format: envelopeFormat, Alg: envelopeAlg, Payload: payload,
		HMAC: hexMAC(key, payload)})
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// Every save records its revision in the keychain before the file changes,
// so a signed file ahead of the keychain with nothing pending was not
// written by a save h1ctl knows about.
func TestSignedFileAheadOfTheKeychainIsTampering(t *testing.T) {
	s, kr := newStore(t)
	saved := mustSave(t, s, Default(), 0)
	ahead := withMode(saved, ModeStopped)
	ahead.Revision = saved.Revision + 1
	writeConfig(t, s, signed(t, ahead, record(t, kr).Key))
	wantState(t, s, StateTampered)
}

// The pending MAC pins the file the interrupted save wrote. Another file
// signed at the same revision, such as a temp file an earlier attempt left
// behind, does not complete it.
func TestOtherFileAtThePendingRevisionIsTampering(t *testing.T) {
	s, kr := newStallingStore(t)
	v1 := mustSave(t, s, Default(), 0)
	stalledSave(t, s, kr, withMode(v1, ModeStopped), v1.Revision)
	other := withMode(v1, ModeReadOnly)
	other.Revision = v1.Revision + 1
	writeConfig(t, s, signed(t, other, record(t, kr).Key))
	wantState(t, s, StateTampered)
}

// While the keychain remembers an interrupted save's revision, no other
// config is signed with it: the interrupted file may still exist somewhere.
func TestSaveAfterAnInterruptedSaveSkipsItsRevision(t *testing.T) {
	s, kr := newStallingStore(t)
	v1 := mustSave(t, s, Default(), 0)
	previous := readConfig(t, s)
	stalledSave(t, s, kr, withMode(v1, ModeStopped), v1.Revision)
	writeConfig(t, s, previous) // the rename never happened
	saved := mustSave(t, s, withMode(v1, ModeReadOnly), v1.Revision)
	if interrupted := v1.Revision + 1; saved.Revision <= interrupted {
		t.Errorf("save after the interrupted one reused revision %d (the interrupted save had %d)", saved.Revision, interrupted)
	}
	wantState(t, s, StateVerified)
}

// racingKeyring runs between once, right after the first read of the
// signing key returns: another process finishing a write between Load's
// keychain read and its file read.
type racingKeyring struct {
	Keyring
	once    sync.Once
	between func()
}

func (k *racingKeyring) Get(service, account string) (string, error) {
	v, err := k.Keyring.Get(service, account)
	if account == accountSigningKey {
		k.once.Do(k.between)
	}
	return v, err
}

// Load reads the keychain and the file at two moments. A Save or Recover
// that finishes in another process in between must not look like tampering.
func TestConcurrentWriteBetweenLoadReadsIsNotTampering(t *testing.T) {
	for name, write := range map[string]func(Store, Config) (Config, error){
		"save":    func(s Store, c Config) (Config, error) { return s.Save(c, c.Revision) },
		"recover": func(s Store, c Config) (Config, error) { return s.Recover(c) },
	} {
		t.Run(name, func(t *testing.T) {
			writer, mem := newStore(t)
			base := mustSave(t, writer, Default(), 0)
			var wrote Config
			reader := Store{Dir: writer.Dir, Keyring: &racingKeyring{Keyring: mem, between: func() {
				var err error
				if wrote, err = write(writer, withMode(base, ModeStopped)); err != nil {
					t.Errorf("concurrent %s: %v", name, err)
				}
			}}}
			l := wantState(t, reader, StateVerified)
			if l.Config.Revision != wrote.Revision || l.Config.Mode != ModeStopped {
				t.Errorf("Load = revision %d, mode %s; want the concurrent %s at revision %d",
					l.Config.Revision, l.Config.Mode, name, wrote.Revision)
			}
		})
	}
}

// A Load between an interrupted save and the next save settles the write as
// lost and clears it from the keychain. Its revision must still never be
// signed again: a sealed copy of the lost write (a temp file the crash left,
// or a copy taken during the save) would otherwise verify in place of the
// real config at that same revision.
func TestRevisionOfALostSaveIsNeverReused(t *testing.T) {
	s, kr := newStallingStore(t)
	v1 := mustSave(t, s, Default(), 0)
	previous := readConfig(t, s)
	stalledSave(t, s, kr, withMode(v1, ModeStopped), v1.Revision)
	lost := readConfig(t, s)       // what the interrupted save sealed
	writeConfig(t, s, previous)    // the rename never happened
	wantState(t, s, StateVerified) // Load settles the write as lost
	saved := mustSave(t, s, withMode(v1, ModeReadOnly), v1.Revision)
	if interrupted := v1.Revision + 1; saved.Revision <= interrupted {
		t.Errorf("the save after Load settled the lost write reused revision %d (the lost write had %d)",
			saved.Revision, interrupted)
	}
	writeConfig(t, s, lost)
	if l := s.Load(); l.State != StateTampered {
		t.Errorf("swapping in the lost save's sealed file: state = %s (mode %s), want tampered", l.State, l.Config.Mode)
	}
}
