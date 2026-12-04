package config

import (
	"fmt"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	gokeyring "github.com/zalando/go-keyring"
)

// heldBackend is a keychain whose calls wait until the test releases them,
// like a macOS access prompt nobody has answered yet.
type heldBackend struct {
	mu    sync.Mutex
	value string
	calls []string
	held  chan struct{}
}

func newHeldBackend(t *testing.T, value string) (*heldBackend, func()) {
	b := &heldBackend{value: value, held: make(chan struct{})}
	release := sync.OnceFunc(func() { close(b.held) })
	t.Cleanup(release)
	return b, release
}

func (b *heldBackend) enter(call string) {
	b.mu.Lock()
	b.calls = append(b.calls, call)
	b.mu.Unlock()
	<-b.held
}

func (b *heldBackend) Get(_, _ string) (string, error) {
	b.enter("get")
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.value, nil
}

func (b *heldBackend) Set(_, _, secret string) error {
	b.enter("set " + secret)
	b.mu.Lock()
	defer b.mu.Unlock()
	b.value = secret
	return nil
}

func (b *heldBackend) Delete(_, _ string) error {
	b.enter("delete")
	b.mu.Lock()
	defer b.mu.Unlock()
	b.value = ""
	return nil
}

func (b *heldBackend) log() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return slices.Clone(b.calls)
}

var keychainTestEntries atomic.Int64

// testAccount names a keychain entry no other test or run uses: calls to one
// entry share a process-wide slot.
func testAccount(t *testing.T) string {
	return fmt.Sprintf("%s-%d", t.Name(), keychainTestEntries.Add(1))
}

// Review finding M2: a Set that timed out kept running, so a later Set could
// reach the keychain before it and the stale value could land last.
func TestKeychainTimeoutHoldsLaterCallsBack(t *testing.T) {
	backend, release := newHeldBackend(t, "")
	account := testAccount(t)
	impatient := osKeyring{backend: backend, timeout: 50 * time.Millisecond}

	if err := impatient.Set(KeyringService, account, "stale"); !IsUnavailable(err) {
		t.Fatalf("held Set: err = %v, want *UnavailableError", err)
	}
	if err := impatient.Set(KeyringService, account, "newer"); !IsUnavailable(err) {
		t.Fatalf("Set behind a held one: err = %v, want *UnavailableError", err)
	}
	if got := backend.log(); !slices.Equal(got, []string{"set stale"}) {
		t.Fatalf("backend calls while the first Set was held = %q, want only that Set", got)
	}

	release()
	patient := osKeyring{backend: backend, timeout: time.Minute}
	if err := patient.Set(KeyringService, account, "fresh"); err != nil {
		t.Fatal(err)
	}
	if v, err := patient.Get(KeyringService, account); err != nil || v != "fresh" {
		t.Fatalf("Get = %q, %v; want the newest value", v, err)
	}
	if got, want := backend.log(), []string{"set stale", "set fresh", "get"}; !slices.Equal(got, want) {
		t.Errorf("backend calls = %q, want %q", got, want)
	}
}

// Review finding M2: a Get that timed out still wrote the late result into a
// variable its caller had already returned, a data race under -race. The
// backend is released from a separate goroutine, so nothing orders that
// late write after the caller's read.
func TestKeychainTimeoutDropsALateGet(t *testing.T) {
	backend, release := newHeldBackend(t, "secret")
	go func() {
		time.Sleep(60 * time.Millisecond)
		release()
	}()
	account := testAccount(t)
	impatient := osKeyring{backend: backend, timeout: 20 * time.Millisecond}
	v, err := impatient.Get(KeyringService, account)
	switch {
	case err == nil && v != "secret":
		t.Fatalf("Get = %q, want the backend value or a timeout", v)
	case err != nil && (!IsUnavailable(err) || v != ""):
		t.Fatalf("timed-out Get = %q, %v; want \"\" and *UnavailableError", v, err)
	}
	// Let the late call finish before touching the backend again: taking the
	// backend's lock now would order the late write after the read above and
	// hide the race from the detector.
	time.Sleep(100 * time.Millisecond)
	patient := osKeyring{backend: backend, timeout: time.Minute}
	if v, err := patient.Get(KeyringService, account); err != nil || v != "secret" {
		t.Fatalf("Get after the held one = %q, %v; want the backend value", v, err)
	}
}

// slowSetBackend answers at once, except that while held it blocks every
// Set until released, like a keychain prompt answered late.
type slowSetBackend struct {
	mu      sync.Mutex
	value   string
	held    chan struct{} // nil: not held
	landed  chan struct{} // closed when a held Set has written
	release func()
}

func (b *slowSetBackend) hold() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.held, b.landed = make(chan struct{}), make(chan struct{})
	b.release = sync.OnceFunc(func() { close(b.held) })
}

func (b *slowSetBackend) Get(_, _ string) (string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.value == "" {
		return "", gokeyring.ErrNotFound
	}
	return b.value, nil
}

func (b *slowSetBackend) Set(_, _, secret string) error {
	b.mu.Lock()
	held, landed := b.held, b.landed
	b.mu.Unlock()
	if held != nil {
		<-held
	}
	b.mu.Lock()
	b.value = secret
	b.mu.Unlock()
	if landed != nil {
		close(landed)
	}
	return nil
}

func (b *slowSetBackend) Delete(_, _ string) error { return nil }

// Review finding (H1 + M2 across processes): a keychain write that timed out
// keeps running. If the config lock were released at once, another process
// could save, and the stale write would then land on top of its newer
// record. The lock is therefore held until the timed-out write has landed.
func TestTimedOutKeychainWriteKeepsTheConfigLock(t *testing.T) {
	// The lock is held for at most one more timeout after the write timed
	// out; the probe below runs well inside that window even on a slow,
	// race-instrumented runner.
	const timeout = time.Second
	b := &slowSetBackend{}
	s := Store{Dir: filepath.Join(t.TempDir(), "h1ctl"), Keyring: osKeyring{backend: b, timeout: timeout}}
	v1 := mustSave(t, s, Default(), 0)

	b.hold()
	saveDone := make(chan error, 1)
	go func() {
		_, err := s.Save(withMode(v1, ModeStopped), v1.Revision)
		saveDone <- err
	}()
	time.Sleep(timeout + 100*time.Millisecond) // the pending-write Set has timed out
	other := Store{Dir: s.Dir, Keyring: NewMemoryKeyring()}
	bound := make(chan struct{})
	go func() {
		_ = other.Bind() // needs the config lock, like another process's save
		close(bound)
	}()
	select {
	case <-bound:
		t.Fatal("another writer took the config lock while a timed-out keychain write was still in flight")
	case <-time.After(300 * time.Millisecond):
	}
	b.release()
	<-b.landed
	select {
	case <-bound:
	case <-time.After(5 * time.Second):
		t.Fatal("the config lock was never released after the stale write landed")
	}
	if err := <-saveDone; err == nil {
		t.Error("Save whose keychain write timed out reported success")
	}
}

// waitIdle holds the config lock back only for a write that may still land:
// a read that outlived its timeout cannot change the entry, so it adds no
// further wait to Load on a hung keychain.
func TestWaitIdleWaitsForWritesNotReads(t *testing.T) {
	b, release := newHeldBackend(t, "v")
	k := osKeyring{backend: b, timeout: 100 * time.Millisecond}
	account := testAccount(t)
	if _, err := k.Get("svc", account); !IsUnavailable(err) {
		t.Fatalf("held Get: err = %v, want a timeout", err)
	}
	start := time.Now()
	if !k.waitIdle("svc", account) || time.Since(start) > 50*time.Millisecond {
		t.Errorf("waitIdle waited %s for a read", time.Since(start))
	}
	release()

	b2, release2 := newHeldBackend(t, "v")
	k2 := osKeyring{backend: b2, timeout: 100 * time.Millisecond}
	account2 := testAccount(t)
	if err := k2.Set("svc", account2, "x"); !IsUnavailable(err) {
		t.Fatalf("held Set: err = %v, want a timeout", err)
	}
	if k2.waitIdle("svc", account2) {
		t.Error("waitIdle reported idle while a timed-out write was still running")
	}
	release2()
	deadline := time.Now().Add(5 * time.Second)
	for !k2.waitIdle("svc", account2) {
		if time.Now().After(deadline) {
			t.Fatal("waitIdle never saw the write finish")
		}
	}
}
