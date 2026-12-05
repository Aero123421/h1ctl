package config

import (
	"crypto/hmac"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"

	"github.com/Aero123421/h1ctl/internal/filelock"
)

// State is the trust state of the configuration for one invocation.
type State int

// Config states. Every state except Verified and FirstRun restricts tools:
// NoKeychain forces read-only mode; Tampered and Unverifiable deny everything
// (exit code 7).
const (
	// StateFirstRun: the keychain works but no signed config exists yet.
	// Defaults apply.
	StateFirstRun State = iota + 1
	// StateVerified: the config file's signature and revision verified.
	StateVerified
	// StateNoKeychain: the keychain is unreachable and no config file
	// exists (CI, headless). Defaults apply in forced read-only mode.
	StateNoKeychain
	// StateTampered: the signature failed, the file disappeared, its
	// revision differs from the keychain's (an older signed file was
	// restored, or a file no recorded save wrote appeared), or the content
	// is invalid.
	StateTampered
	// StateUnverifiable: a config file exists but cannot be checked (the
	// keychain is unreachable or the file is unreadable), or a save reached
	// the disk but the keychain cannot record it.
	StateUnverifiable
)

// String returns the machine name used in JSON output.
func (s State) String() string {
	switch s {
	case StateFirstRun:
		return "first-run"
	case StateVerified:
		return "verified"
	case StateNoKeychain:
		return "no-keychain"
	case StateTampered:
		return "tampered"
	case StateUnverifiable:
		return "unverifiable"
	}
	return "unknown"
}

// FailsClosed reports whether every tool must be denied in this state.
// Uses an allowlist so the zero value or any unknown State fails closed.
func (s State) FailsClosed() bool {
	return s != StateVerified && s != StateFirstRun && s != StateNoKeychain
}

// Loaded is the result of loading the configuration.
type Loaded struct {
	State State
	// Config is the configuration to enforce: the verified file, or the
	// defaults. Never the content of an unverified file.
	Config Config
	// Unverified holds the parsed on-disk config when the state fails
	// closed but the file still parses, so the TUI can show it during
	// recovery. It must never be enforced.
	Unverified *Config
	// Problem explains NoKeychain, Tampered and Unverifiable states.
	Problem string
	// KeyFingerprint identifies the signing key (empty when none).
	KeyFingerprint string
}

// ErrConflict means the config file changed on disk after it was loaded.
var ErrConflict = errors.New("the config file changed since it was loaded; reload and try again")

// Store reads and writes the signed config in Dir, using Keyring for the
// signing key.
type Store struct {
	Dir     string
	Keyring Keyring
}

// DefaultDir returns os.UserConfigDir()/h1ctl, requiring an absolute path so
// a relative HOME / AppData can never weaken keychain directory binding.
func DefaultDir() (string, error) {
	base, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	if !filepath.IsAbs(base) {
		return "", fmt.Errorf("config directory %q must be an absolute path", base)
	}
	return filepath.Clean(filepath.Join(base, "h1ctl")), nil
}

// ConfigPath returns the config file path.
func (s Store) ConfigPath() string { return filepath.Join(s.Dir, "config.json") }

// AuditPath returns the audit log path.
func (s Store) AuditPath() string { return filepath.Join(s.Dir, "audit.jsonl") }

// Load determines the trust state and the config to enforce. It never
// returns an error: every failure becomes a fail-closed state with Problem
// set.
//
// Load accepts exactly these combinations of keychain record and file:
//
//   - No signing key and no file: StateFirstRun.
//   - A key that never saved, at revision 0, and no file: StateFirstRun.
//   - An unreachable keychain and no file: StateNoKeychain.
//   - A file that verifies with the key at exactly the keychain's revision:
//     StateVerified.
//
// A record that holds a pending write to revision P (see Save) is settled
// first:
//
//   - The file verifies at P and carries the pending MAC: the write landed.
//     The keychain moves to P and the file is StateVerified. If the
//     keychain cannot record that, the state is StateUnverifiable.
//   - The file verifies at the keychain's revision: the write never landed.
//     The pending entry is dropped (best effort) and the file is
//     StateVerified.
//   - No file, a key that never saved, revision 0: an interrupted first
//     save. The pending entry is dropped and the state is StateFirstRun.
//
// Everything else fails closed: StateUnverifiable when the keychain or the
// file cannot be read, StateTampered otherwise.
//
// Load reads without the config lock first. When that read finds a pending
// write, or anything but StateVerified, StateFirstRun or StateNoKeychain,
// Load takes the lock and decides on a second read, so a Save or Recover
// that finishes in another process between the keychain read and the file
// read is never reported as tampering. If the lock cannot be taken, the
// first verdict stands.
func (s Store) Load() Loaded {
	snap := s.read()
	l := s.judge(snap)
	if !snap.pending() && !l.State.FailsClosed() {
		return l
	}
	// Do not create directories or lock files in an unrelated directory when
	// the keychain is already bound elsewhere or s.Dir is not absolute.
	if !filepath.IsAbs(s.Dir) || (snap.keyErr == nil && !snap.rec.boundTo(s.Dir)) {
		return l
	}
	unlock, err := s.lock()
	if err != nil {
		return l
	}
	defer unlock()
	snap = s.read()
	if snap.pending() && snap.rec.boundTo(s.Dir) {
		rec, err := s.settle(snap.rec, snap.data, snap.fileErr)
		if err != nil {
			return snap.fail(StateUnverifiable,
				"the last config save reached the disk, but the keychain could not record it: "+err.Error())
		}
		snap.rec = rec
	}
	return s.judge(snap)
}

// snapshot is one read of the keychain record and the config file.
type snapshot struct {
	rec     keyRecord
	keyErr  error
	data    []byte
	fileErr error
}

func (s Store) read() snapshot {
	var snap snapshot
	snap.rec, snap.keyErr = loadKeyRecord(s.Keyring)
	snap.data, snap.fileErr = s.readConfig()
	return snap
}

const maxConfigBytes = 1 << 20

var errNotRegularFile = errors.New("not a regular file")

// readConfig reads the config file. Anything but a regular file in its place
// (a FIFO would block the read, maybe under the config lock) is rejected with
// errNotRegularFile so Load fails closed as tampered rather than unverifiable.
func (s Store) readConfig() ([]byte, error) {
	fi, err := os.Lstat(s.ConfigPath())
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is %w", s.ConfigPath(), errNotRegularFile)
	}
	f, err := os.Open(s.ConfigPath())
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if fi, err = f.Stat(); err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is %w", s.ConfigPath(), errNotRegularFile)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxConfigBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxConfigBytes {
		return nil, fmt.Errorf("%s exceeds %d bytes", s.ConfigPath(), maxConfigBytes)
	}
	return data, nil
}

// pending reports whether the record holds a write in progress.
func (snap snapshot) pending() bool { return snap.keyErr == nil && snap.rec.PendingRevision != 0 }

// fail returns a fail-closed result that still shows the file's content
// when it parses.
func (snap snapshot) fail(state State, problem string) Loaded {
	l := Loaded{State: state, Config: Default(), Problem: problem}
	if snap.fileErr == nil {
		if env, err := parseEnvelope(snap.data); err == nil {
			if c, err := decodePayload(env.Payload); err == nil {
				l.Unverified = &c
			}
		}
	}
	if snap.keyErr == nil {
		l.KeyFingerprint = snap.rec.fingerprint()
	}
	return l
}

// judge applies Load's accepted set to one snapshot, leaving any pending
// write aside: it accepts a file only at exactly the keychain's revision.
func (s Store) judge(snap snapshot) Loaded {
	rec, keyErr := snap.rec, snap.keyErr
	fileMissing := errors.Is(snap.fileErr, fs.ErrNotExist)
	if snap.fileErr != nil && !fileMissing {
		if errors.Is(snap.fileErr, errNotRegularFile) && !IsUnavailable(keyErr) {
			return snap.fail(StateTampered, fmt.Sprintf("cannot read %s: %v", s.ConfigPath(), snap.fileErr))
		}
		return snap.fail(StateUnverifiable, fmt.Sprintf("cannot read %s: %v", s.ConfigPath(), snap.fileErr))
	}
	switch {
	case IsUnavailable(keyErr):
		if fileMissing {
			return Loaded{State: StateNoKeychain, Config: Default(), Problem: keyErr.Error()}
		}
		return snap.fail(StateUnverifiable, "the config file exists but cannot be verified: "+keyErr.Error())
	case errors.Is(keyErr, ErrNotFound):
		if fileMissing {
			return Loaded{State: StateFirstRun, Config: Default()}
		}
		return snap.fail(StateTampered, "the config file exists but its signing key is missing from the keychain")
	case keyErr != nil:
		return snap.fail(StateTampered, keyErr.Error())
	}

	if !rec.boundTo(s.Dir) {
		return snap.fail(StateTampered, fmt.Sprintf("the config directory changed: the keychain expects %s but this run uses %s "+
			"(HOME, XDG_CONFIG_HOME or AppData changed?)", rec.Dir, s.Dir))
	}
	if fileMissing {
		if !rec.Saved && rec.Revision == 0 {
			// The key was created (first use, or a first save that never
			// finished) but no config was written yet.
			return Loaded{State: StateFirstRun, Config: Default(), KeyFingerprint: rec.fingerprint()}
		}
		return snap.fail(StateTampered, "the config file was deleted (the keychain expects revision "+
			fmt.Sprint(rec.Revision)+")")
	}
	c, _, err := openConfig(snap.data, rec.Key)
	if err != nil {
		return snap.fail(StateTampered, err.Error())
	}
	switch {
	case c.Revision < rec.Revision:
		return snap.fail(StateTampered, fmt.Sprintf(
			"an older config file was restored (revision %d, the keychain expects %d)", c.Revision, rec.Revision))
	case c.Revision > rec.Revision:
		return snap.fail(StateTampered, fmt.Sprintf(
			"the config file is at revision %d, but the keychain recorded no save past revision %d", c.Revision, rec.Revision))
	}
	return Loaded{State: StateVerified, Config: c, KeyFingerprint: rec.fingerprint()}
}

// Save signs and writes c. expectedRevision is the revision the caller
// loaded (0 on first run); if the file changed since, Save returns
// ErrConflict. It returns the config as written, with its new revision.
//
// Save holds the config lock throughout, so saves from separate processes
// never interleave. Before it replaces the file, it records the new
// revision and the new file's MAC in the keychain as pending; only after the
// file is in place does the keychain's revision move. Whatever point a crash
// stops it at, Load can tell from the keychain whether the save reached the
// disk.
func (s Store) Save(c Config, expectedRevision uint64) (Config, error) {
	if !filepath.IsAbs(s.Dir) {
		return Config{}, fmt.Errorf("config directory %q must be an absolute path", s.Dir)
	}
	c, err := prepare(c)
	if err != nil {
		return Config{}, err
	}
	unlock, err := s.lock()
	if err != nil {
		return Config{}, err
	}
	defer unlock()
	rec, err := loadKeyRecord(s.Keyring)
	switch {
	case errors.Is(err, ErrNotFound):
		if rec, err = newKeyRecord(0, s.Dir); err != nil {
			return Config{}, err
		}
	case err != nil:
		return Config{}, err
	case !rec.boundTo(s.Dir):
		return Config{}, fmt.Errorf("the signing key belongs to %s, not %s; recover the config instead", rec.Dir, s.Dir)
	}
	// An interrupted save may have sealed its revision into a file that
	// still exists (a leftover temp file), so no revision is signed twice.
	floor := max(rec.Revision, rec.PendingRevision, rec.Sealed, expectedRevision)
	data, fileErr := s.readConfig()
	exists := fileErr == nil
	if !exists && !errors.Is(fileErr, fs.ErrNotExist) {
		return Config{}, fileErr
	}
	if rec.PendingRevision != 0 {
		if rec, err = s.settle(rec, data, fileErr); err != nil {
			return Config{}, fmt.Errorf("completing an interrupted save: %w", err)
		}
	}
	if rec.Revision != expectedRevision || (exists && unverifiedRevision(data) != expectedRevision) || (!exists && expectedRevision != 0) {
		return Config{}, ErrConflict
	}
	if c.Revision, err = nextRevision(floor); err != nil {
		return Config{}, err
	}
	rec.Dir = filepath.Clean(s.Dir)
	return c, s.commit(c, rec)
}

// Recover replaces a tampered or unverifiable config with c, signed by a
// freshly generated key bound to this directory. Use it only after the user
// reviewed c. Revision numbers continue from the keychain's record only: the
// file being replaced is untrusted, so neither its revision nor c's can
// steer the counter (a planted maximum would otherwise wrap it to zero).
func (s Store) Recover(c Config) (Config, error) {
	if !filepath.IsAbs(s.Dir) {
		return Config{}, fmt.Errorf("config directory %q must be an absolute path", s.Dir)
	}
	c, err := prepare(c)
	if err != nil {
		return Config{}, err
	}
	unlock, err := s.lock()
	if err != nil {
		return Config{}, err
	}
	defer unlock()
	var floor uint64
	if old, err := loadKeyRecord(s.Keyring); err == nil {
		floor = max(old.Revision, old.PendingRevision, old.Sealed)
	} else if IsUnavailable(err) {
		return Config{}, err
	}
	if c.Revision, err = nextRevision(floor); err != nil {
		return Config{}, err
	}
	rec, err := newKeyRecord(floor, filepath.Clean(s.Dir))
	if err != nil {
		return Config{}, err
	}
	rec.Saved = true
	return c, s.commit(c, rec)
}

// Bind ties the keychain record to this config directory on first use, so
// a later run pointed at another directory (HOME, XDG_CONFIG_HOME) fails
// closed even before any config was saved. It only acts in the first-run
// state and never touches a record that is already bound.
func (s Store) Bind() error {
	if !filepath.IsAbs(s.Dir) {
		return fmt.Errorf("config directory %q must be an absolute path", s.Dir)
	}
	unlock, err := s.lock()
	if err != nil {
		return err
	}
	defer unlock()
	rec, err := loadKeyRecord(s.Keyring)
	cleanDir := filepath.Clean(s.Dir)
	switch {
	case errors.Is(err, ErrNotFound):
		if rec, err = newKeyRecord(0, cleanDir); err != nil {
			return err
		}
	case err != nil:
		return err
	case rec.Dir != "":
		return nil
	default:
		rec.Dir = cleanDir
	}
	return storeKeyRecord(s.Keyring, rec)
}

var (
	keyringLocksMu sync.Mutex
	keyringLocks   = map[any]*sync.Mutex{}
	fallbackKRLock sync.Mutex
)

func processKeyringMutex(kr Keyring) *sync.Mutex {
	if kr == nil {
		return &fallbackKRLock
	}
	if !reflect.TypeOf(kr).Comparable() {
		return &fallbackKRLock
	}
	keyringLocksMu.Lock()
	defer keyringLocksMu.Unlock()
	m, ok := keyringLocks[kr]
	if !ok {
		m = &sync.Mutex{}
		keyringLocks[kr] = m
	}
	return m
}

// lockKeyring serializes all config-signing-key writers sharing kr, even when
// they target different config directories (e.g. Save in an old directory vs
// Recover in a new directory). Always acquired before the per-directory lock.
func lockKeyring(kr Keyring) (func(), error) {
	mu := processKeyringMutex(kr)
	mu.Lock()
	var osFile *os.File
	if _, isOS := kr.(osKeyring); isOS {
		f, err := openSharedKeyringLock()
		if err != nil {
			mu.Unlock()
			return nil, err
		}
		if err := filelock.Lock(f); err != nil {
			_ = f.Close()
			mu.Unlock()
			return nil, err
		}
		osFile = f
	}
	return func() {
		if osFile != nil {
			_ = filelock.Unlock(osFile)
			_ = osFile.Close()
		}
		mu.Unlock()
	}, nil
}

// lock takes the exclusive config lock, which serializes every writer of
// the config file and its keychain record across processes and directories.
// The lock does not nest, not even within one process: only exported methods
// take it, once, and the helpers they call assume it is held.
func (s Store) lock() (unlock func(), err error) {
	defer func() {
		if err != nil {
			err = fmt.Errorf("cannot lock the config: %w", err)
		}
	}()
	unlockKR, err := lockKeyring(s.Keyring)
	if err != nil {
		return nil, err
	}
	if err := EnsurePrivateDir(s.Dir); err != nil {
		unlockKR()
		return nil, err
	}
	path := filepath.Join(s.Dir, "config.lock")
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		unlockKR()
		return nil, err
	}
	if err = RestrictFile(path); err == nil {
		err = filelock.Lock(f)
	}
	if err != nil {
		_ = f.Close()
		unlockKR()
		return nil, err
	}
	return func() {
		// A keychain write that timed out may still land. Keep other
		// processes out until it has (bounded by the keychain timeout), so
		// it cannot overwrite a record they write after this lock.
		if k, ok := s.Keyring.(idleWaiter); ok {
			k.waitIdle(KeyringService, accountSigningKey)
		}
		_ = filelock.Unlock(f)
		_ = f.Close()
		unlockKR()
	}, nil
}

func prepare(c Config) (Config, error) {
	c = c.Clone()
	c.Version = SchemaVersion
	c.Normalize()
	if err := c.Validate(); err != nil {
		return Config{}, fmt.Errorf("refusing to save an invalid config: %w", err)
	}
	return c, nil
}

// commit writes c, sealed with rec's key, as revision c.Revision. The caller
// holds the config lock. The keychain records the write as pending before
// the file changes and as done after it.
func (s Store) commit(c Config, rec keyRecord) error {
	data, mac, err := sealConfig(c, rec.Key)
	if err != nil {
		return err
	}
	rec.PendingRevision, rec.PendingMAC = c.Revision, mac
	rec.Sealed = max(rec.Sealed, c.Revision)
	if err := storeKeyRecord(s.Keyring, rec); err != nil {
		return err
	}
	if err := WriteFileAtomic(s.ConfigPath(), data); err != nil {
		// The error can come after the rename (syncing the directory), so
		// settle from what is on disk instead of assuming the write was lost.
		cur, curErr := s.readConfig()
		if settled, serr := s.settle(rec, cur, curErr); serr == nil && settled.Revision == c.Revision {
			return nil
		}
		return err
	}
	rec.Revision, rec.Saved = c.Revision, true
	rec.PendingRevision, rec.PendingMAC = 0, ""
	if err := storeKeyRecord(s.Keyring, rec); err != nil {
		return fmt.Errorf("the config was written, but the keychain could not record it; "+
			"the next h1ctl run completes the save: %w", err)
	}
	return nil
}

// settle resolves the write rec records as pending against the file on disk
// (data, fileErr). The caller holds the config lock and has checked that rec
// belongs to this directory. When the disk shows an outcome an interrupted
// write can leave, settle returns rec with the pending write cleared;
// otherwise it returns rec unchanged, and Load judges the mismatch as
// tampering. It fails only when the write landed but the keychain cannot
// record it.
func (s Store) settle(rec keyRecord, data []byte, fileErr error) (keyRecord, error) {
	settled := rec
	settled.PendingRevision, settled.PendingMAC = 0, ""
	switch landed, lost := pendingFate(rec, data, fileErr); {
	case landed:
		settled.Revision, settled.Saved = rec.PendingRevision, true
		if err := storeKeyRecord(s.Keyring, settled); err != nil {
			return rec, err
		}
		return settled, nil
	case lost:
		_ = storeKeyRecord(s.Keyring, settled) // best effort: a later run retries
		return settled, nil
	}
	return rec, nil
}

// pendingFate reports what the file on disk says about rec's pending write:
// landed when the file is that write, lost when the write never reached the
// disk. Neither means the disk shows no state an interrupted write leaves.
func pendingFate(rec keyRecord, data []byte, fileErr error) (landed, lost bool) {
	if errors.Is(fileErr, fs.ErrNotExist) {
		return false, !rec.Saved && rec.Revision == 0 // an interrupted first save
	}
	if fileErr != nil {
		return false, false
	}
	c, tag, err := openConfig(data, rec.Key)
	if err != nil {
		return false, false
	}
	pendingTag, err := hex.DecodeString(rec.PendingMAC)
	landed = err == nil && c.Revision == rec.PendingRevision && hmac.Equal(tag, pendingTag)
	return landed, !landed && c.Revision == rec.Revision
}

// boundTo reports whether the record signs for dir. A record from before
// directories were bound signs for any absolute dir. Relative paths never match.
func (r keyRecord) boundTo(dir string) bool {
	if !filepath.IsAbs(dir) {
		return false
	}
	if r.Dir == "" {
		return true
	}
	if !filepath.IsAbs(r.Dir) {
		return false
	}
	a, b := filepath.Clean(r.Dir), filepath.Clean(dir)
	if runtime.GOOS == "windows" {
		return strings.EqualFold(a, b)
	}
	return a == b
}

// unverifiedRevision reads the revision of a config file without verifying
// it, for conflict detection. A file that does not parse counts as 0.
func unverifiedRevision(data []byte) uint64 {
	env, err := parseEnvelope(data)
	if err != nil {
		return 0
	}
	var probe struct {
		Revision uint64 `json:"revision"`
	}
	_ = json.Unmarshal(env.Payload, &probe)
	return probe.Revision
}
