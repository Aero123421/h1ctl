package config

import (
	"errors"
	"path/filepath"
	"testing"
	"time"
)

// slowKeyring answers reads after a delay, the way a real OS keychain does,
// which widens the window between a Save reading its revision and writing.
type slowKeyring struct {
	Keyring
	delay time.Duration
}

func (k slowKeyring) Get(service, account string) (string, error) {
	time.Sleep(k.delay)
	return k.Keyring.Get(service, account)
}

// Review finding H1: Save, Recover and Bind took no lock, so two processes
// saving from one revision both passed the conflict check and the second
// silently replaced the first.
func TestConcurrentSavesFromOneRevisionConflict(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "h1ctl")
	kr := slowKeyring{Keyring: NewMemoryKeyring(), delay: 5 * time.Millisecond}
	// Two Stores on one directory and one keychain: two h1ctl processes.
	stores := []Store{{Dir: dir, Keyring: kr}, {Dir: dir, Keyring: kr}}
	modes := []Mode{ModeReadOnly, ModeStopped}
	base := mustSave(t, stores[0], Default(), 0)
	for round := range 5 {
		start := make(chan struct{})
		errs := make(chan error, len(stores))
		for i, s := range stores {
			c := base.Clone()
			c.Mode = modes[i]
			go func() {
				<-start
				_, err := s.Save(c, base.Revision)
				errs <- err
			}()
		}
		close(start)
		var saved, conflicts int
		for range stores {
			switch err := <-errs; {
			case err == nil:
				saved++
			case errors.Is(err, ErrConflict):
				conflicts++
			default:
				t.Fatalf("round %d: Save: %v", round, err)
			}
		}
		if saved != 1 || conflicts != 1 {
			t.Fatalf("round %d: %d saves succeeded and %d conflicted, want exactly one of each", round, saved, conflicts)
		}
		l := wantState(t, stores[0], StateVerified)
		rec, err := loadKeyRecord(kr)
		if err != nil {
			t.Fatal(err)
		}
		if want := base.Revision + 1; l.Config.Revision != want || rec.Revision != want {
			t.Fatalf("round %d: file revision %d, keychain revision %d, want both %d",
				round, l.Config.Revision, rec.Revision, want)
		}
		base = l.Config
	}
}
