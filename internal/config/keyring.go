package config

import (
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	gokeyring "github.com/zalando/go-keyring"
)

// KeyringService is the service name every h1ctl keychain entry uses.
const KeyringService = "h1ctl"

// Keychain accounts. Credentials and the config signing key are separate
// entries so logging out never invalidates the signed config.
const (
	accountCredentials = "api-credentials"
	accountSigningKey  = "config-signing-key"
)

// Keyring abstracts the OS keychain so tests can inject an in-memory one.
type Keyring interface {
	Get(service, account string) (string, error)
	Set(service, account, secret string) error
	Delete(service, account string) error
}

// ErrNotFound means the keychain works but holds no such entry.
var ErrNotFound = errors.New("not found in the OS keychain")

// UnavailableError means the keychain backend itself failed: no Secret
// Service on a headless Linux box, a locked keychain, a timeout, ...
type UnavailableError struct{ Err error }

func (e *UnavailableError) Error() string { return "OS keychain unavailable: " + e.Err.Error() }

// Unwrap returns the backend error.
func (e *UnavailableError) Unwrap() error { return e.Err }

// IsUnavailable reports whether err means the keychain could not be used.
func IsUnavailable(err error) bool {
	var u *UnavailableError
	return errors.As(err, &u)
}

// keyringTimeout bounds a single keychain call, including the wait for an
// earlier call to the same entry. It is generous because macOS may show an
// access prompt the user has to answer.
const keyringTimeout = 2 * time.Minute

// OSKeyring returns the platform keychain: macOS Keychain, Windows Credential
// Manager or the Linux Secret Service.
func OSKeyring() Keyring { return osKeyring{backend: goKeyring{}, timeout: keyringTimeout} }

// keychainBackend is the raw keychain API, with go-keyring's errors.
type keychainBackend interface {
	Get(service, account string) (string, error)
	Set(service, account, secret string) error
	Delete(service, account string) error
}

type goKeyring struct{}

func (goKeyring) Get(service, account string) (string, error) { return gokeyring.Get(service, account) }

func (goKeyring) Set(service, account, secret string) error {
	return gokeyring.Set(service, account, secret)
}

func (goKeyring) Delete(service, account string) error { return gokeyring.Delete(service, account) }

// osKeyring bounds every call by timeout and keeps the calls to one entry in
// the order they were made.
type osKeyring struct {
	backend keychainBackend
	timeout time.Duration
}

func (k osKeyring) Get(service, account string) (string, error) {
	return k.call(service, account, false, func() (string, error) { return k.backend.Get(service, account) })
}

func (k osKeyring) Set(service, account, secret string) error {
	_, err := k.call(service, account, true, func() (string, error) { return "", k.backend.Set(service, account, secret) })
	return err
}

func (k osKeyring) Delete(service, account string) error {
	_, err := k.call(service, account, true, func() (string, error) { return "", k.backend.Delete(service, account) })
	return err
}

// keychainEntry is the process-wide state of one keychain entry. A call holds
// slot until the backend really returns, even after its caller gave up
// waiting, so a call that timed out can never land after a later one: a
// stale Set would otherwise roll the entry back. writes counts the Set and
// Delete calls whose backend call has not returned yet.
type keychainEntry struct {
	slot   chan struct{}
	writes atomic.Int32
}

var (
	entriesMu sync.Mutex
	entries   = map[string]*keychainEntry{}
)

func entryFor(service, account string) *keychainEntry {
	entriesMu.Lock()
	defer entriesMu.Unlock()
	key := service + "\x00" + account
	e, ok := entries[key]
	if !ok {
		e = &keychainEntry{slot: make(chan struct{}, 1)}
		entries[key] = e
	}
	return e
}

// idleWaiter is a Keyring whose writes can outlive their timeout and that
// can wait for them to finish.
type idleWaiter interface {
	waitIdle(service, account string) bool
}

// waitIdle waits until no write to the entry (service, account) is still
// running in this process, for at most k.timeout, and reports whether none
// is. The config store holds its cross-process lock across this wait, so a
// write that timed out cannot land after another process wrote the entry. A
// read still running is harmless and not waited for.
func (k osKeyring) waitIdle(service, account string) bool {
	e := entryFor(service, account)
	if e.writes.Load() == 0 {
		return true
	}
	timer := time.NewTimer(k.timeout)
	defer timer.Stop()
	select {
	case e.slot <- struct{}{}:
		<-e.slot
		return true
	case <-timer.C:
		return false
	}
}

type keychainResult struct {
	val string
	err error
}

// call runs op while holding the entry's slot. Waiting for the slot and for
// op together take at most k.timeout; past that the call fails closed with
// an *UnavailableError and op's late result is dropped. write marks a Set or
// Delete.
func (k osKeyring) call(service, account string, write bool, op func() (string, error)) (string, error) {
	deadline := time.NewTimer(k.timeout)
	defer deadline.Stop()
	e := entryFor(service, account)
	select {
	case e.slot <- struct{}{}:
	case <-deadline.C:
		return "", &UnavailableError{Err: errors.New("timed out waiting for an earlier keychain call to finish")}
	}
	if write {
		e.writes.Add(1)
	}
	done := make(chan keychainResult, 1)
	go func() {
		defer func() {
			if write {
				e.writes.Add(-1)
			}
			<-e.slot // the backend returned: let the next call to this entry in
		}()
		val, err := op()
		done <- keychainResult{val, err}
	}()
	select {
	case r := <-done:
		return r.val, keychainError(r.err)
	case <-deadline.C:
		return "", &UnavailableError{Err: errors.New("timed out waiting for the keychain")}
	}
}

// keychainError maps go-keyring errors onto ErrNotFound and UnavailableError.
func keychainError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, gokeyring.ErrNotFound):
		return ErrNotFound
	case errors.Is(err, gokeyring.ErrSetDataTooBig):
		return fmt.Errorf("secret too large for the OS keychain: %w", err)
	}
	return &UnavailableError{Err: err}
}

// MemoryKeyring is an in-memory Keyring for tests and keychain-less runs.
// Setting Unavailable makes every call fail like a missing Secret Service.
type MemoryKeyring struct {
	mu          sync.Mutex
	secrets     map[string]string
	Unavailable error
}

// NewMemoryKeyring returns an empty in-memory keyring.
func NewMemoryKeyring() *MemoryKeyring { return &MemoryKeyring{secrets: map[string]string{}} }

func (m *MemoryKeyring) key(service, account string) string { return service + "\x00" + account }

// Get implements Keyring.
func (m *MemoryKeyring) Get(service, account string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.Unavailable != nil {
		return "", &UnavailableError{Err: m.Unavailable}
	}
	v, ok := m.secrets[m.key(service, account)]
	if !ok {
		return "", ErrNotFound
	}
	return v, nil
}

// Set implements Keyring.
func (m *MemoryKeyring) Set(service, account, secret string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.Unavailable != nil {
		return &UnavailableError{Err: m.Unavailable}
	}
	m.secrets[m.key(service, account)] = secret
	return nil
}

// Delete implements Keyring.
func (m *MemoryKeyring) Delete(service, account string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.Unavailable != nil {
		return &UnavailableError{Err: m.Unavailable}
	}
	k := m.key(service, account)
	if _, ok := m.secrets[k]; !ok {
		return ErrNotFound
	}
	delete(m.secrets, k)
	return nil
}
