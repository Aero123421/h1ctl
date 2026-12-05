package audit

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"time"

	"github.com/Aero123421/h1ctl/internal/config"
	"github.com/Aero123421/h1ctl/internal/filelock"
)

// clockSkew is how much older than a window an entry may be before CountSince
// stops looking further back. Entries are appended in time order, so anything
// older than this margin means the window has been fully scanned.
const clockSkew = 5 * time.Minute

// Log is an append-only, hash-chained JSONL audit log at Path.
//
// Each line is one Entry encoded as compact JSON. The hash chain makes edits,
// deletions and reordering of the middle of the log detectable by Verify.
//
// # Hash scheme (compatibility contract)
//
// An entry's hash is
//
//	hex(sha256("h1ctl-audit-v1\n" + canonical))
//
// where canonical is the compact encoding/json encoding of the Entry, with
// fields in declaration order and the hash field set to "". The first entry
// (seq 1) has prev_hash "genesis"; every later entry's prev_hash is the hash
// of the entry before it, and seq counts up from 1 without gaps. Verification
// recomputes each hash from the parsed entry, so whitespace in the stored line
// may differ but content may not.
//
// The chain is unkeyed: it detects accidental damage and edits that do not
// recompute the chain, but a writer with full access to the file can rewrite
// the whole log consistently, and cutting entries off the end is invisible to
// Verify alone. Record VerifyResult.Head elsewhere to pin the tail.
type Log struct {
	// Path is the log file, created with owner-only permissions on first use.
	Path string
	// Now returns the time stamped on new entries; nil means time.Now.
	Now func() time.Time
}

// Open returns the log stored at path. The file is not touched until it is
// used.
func Open(path string) *Log { return &Log{Path: path} }

func (l *Log) now() time.Time {
	if l.Now != nil {
		return l.Now()
	}
	return time.Now()
}

// Append fills Seq, Timestamp, PrevHash and Hash, appends the entry as one
// line durably (write and fsync) under an exclusive cross-process lock, and
// returns the stored entry. Other fields are kept as given, except that
// invalid UTF-8 in strings is replaced with U+FFFD, as JSON storage requires.
//
// A trailing partial line left by a crash does not block appending: the new
// entry starts on a fresh line and chains to the last intact entry, and Verify
// keeps reporting the partial line.
func (l *Log) Append(e Entry) (stored Entry, err error) {
	if err := config.EnsurePrivateDir(filepath.Dir(l.Path)); err != nil {
		return Entry{}, fmt.Errorf("audit: prepare directory: %w", err)
	}
	if fi, err := os.Lstat(l.Path); err == nil && !fi.Mode().IsRegular() {
		return Entry{}, fmt.Errorf("audit: %s is not a regular file", l.Path)
	}
	f, err := os.OpenFile(l.Path, os.O_RDWR|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return Entry{}, fmt.Errorf("audit: open log: %w", err)
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	if err := config.RestrictFile(l.Path); err != nil {
		return Entry{}, fmt.Errorf("audit: restrict log permissions: %w", err)
	}
	err = withLock(f, true, func() (err error) {
		stored, err = l.appendTo(f, e)
		return err
	})
	if err != nil {
		return Entry{}, err
	}
	return stored, nil
}

// appendTo chains e onto the last intact entry of f and writes it. The caller
// holds the exclusive lock.
func (l *Log) appendTo(f *os.File, e Entry) (Entry, error) {
	info, err := f.Stat()
	if err != nil {
		return Entry{}, fmt.Errorf("audit: stat log: %w", err)
	}
	size := info.Size()

	e.Seq, e.PrevHash = 1, Genesis
	var seqOverflow bool
	err = scanLines(f, size, func(line []byte) bool {
		head, err := parseLine(line)
		if err != nil || !sealed(head) {
			return true
		}
		if head.Seq == math.MaxUint64 {
			seqOverflow = true
			return false
		}
		e.Seq, e.PrevHash = head.Seq+1, head.Hash
		return false
	})
	if seqOverflow {
		return Entry{}, errors.New("audit: sequence number overflow")
	}
	if err != nil {
		return Entry{}, fmt.Errorf("audit: read log tail: %w", err)
	}

	e.Timestamp = l.now().UTC().Format(time.RFC3339Nano)
	e.Hash = ""
	if e, err = normalize(e); err != nil {
		return Entry{}, fmt.Errorf("audit: encode entry: %w", err)
	}
	if e.Hash, err = hashOf(e); err != nil {
		return Entry{}, fmt.Errorf("audit: hash entry: %w", err)
	}
	line, err := json.Marshal(e)
	if err != nil {
		return Entry{}, fmt.Errorf("audit: encode entry: %w", err)
	}
	if len(line) > maxLineBytes {
		return Entry{}, fmt.Errorf("audit: entry is %d bytes, limit is %d", len(line), maxLineBytes)
	}

	// One write, so a crash leaves at most one partial line.
	out := make([]byte, 0, len(line)+2)
	if size > 0 {
		var last [1]byte
		if _, err := f.ReadAt(last[:], size-1); err != nil {
			return Entry{}, fmt.Errorf("audit: read log tail: %w", err)
		}
		if last[0] != '\n' {
			out = append(out, '\n')
		}
	}
	out = append(append(out, line...), '\n')
	if _, err := f.Write(out); err != nil {
		return Entry{}, fmt.Errorf("audit: write entry: %w", err)
	}
	if err := f.Sync(); err != nil {
		return Entry{}, fmt.Errorf("audit: sync log: %w", err)
	}
	return e, nil
}

// Read returns the entries that match f, newest first. A missing file is an
// empty log, and lines that do not parse are skipped (Verify reports them).
// With a Limit, only the end of the file is read.
func (l *Log) Read(f Filter) ([]Entry, error) {
	out := []Entry{}
	err := l.scanEntries(func(e Entry) bool {
		if (f.BlockedOnly && !e.Blocked()) || (f.Tool != "" && e.Tool != f.Tool) {
			return true
		}
		out = append(out, e)
		return f.Limit <= 0 || len(out) < f.Limit
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// CountSince counts the entries for tool that were executed at or after since.
// Dry runs, denials, cancellations and other tools do not count. It scans
// backwards and stops once entries are clearly older than the window.
func (l *Log) CountSince(tool string, since time.Time) (int, error) {
	var n int
	err := l.scanEntries(counter(tool, since, &n))
	return n, err
}

// counter returns a newest-first scan callback that counts tool's executed
// entries at or after since, and stops once entries are older than the
// window plus clockSkew.
func counter(tool string, since time.Time, n *int) func(Entry) bool {
	cutoff := since.Add(-clockSkew)
	return func(e Entry) bool {
		t := e.Time()
		if t.IsZero() {
			return true
		}
		if t.Before(cutoff) {
			return false
		}
		if e.Tool == tool && e.Executed() && !t.Before(since) {
			*n++
		}
		return true
	}
}

// ErrLimitReached is returned by Reserve when the tool has used its budget.
var ErrLimitReached = errors.New("audit: limit reached")

// Reserve atomically enforces a per-tool budget and records the start of a
// call. Holding the exclusive lock, it counts e.Tool's executed entries at
// or after since and, if there are fewer than limit, appends e, which must
// be an executed ("started") entry. Concurrent invocations therefore cannot
// all pass the check before any of them is logged.
func (l *Log) Reserve(e Entry, since time.Time, limit int) (stored Entry, err error) {
	if !e.Executed() {
		return Entry{}, errors.New("audit: Reserve needs an executed (started) entry")
	}
	if err := config.EnsurePrivateDir(filepath.Dir(l.Path)); err != nil {
		return Entry{}, fmt.Errorf("audit: prepare directory: %w", err)
	}
	if fi, err := os.Lstat(l.Path); err == nil && !fi.Mode().IsRegular() {
		return Entry{}, fmt.Errorf("audit: %s is not a regular file", l.Path)
	}
	f, err := os.OpenFile(l.Path, os.O_RDWR|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return Entry{}, fmt.Errorf("audit: open log: %w", err)
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	if err := config.RestrictFile(l.Path); err != nil {
		return Entry{}, fmt.Errorf("audit: restrict log permissions: %w", err)
	}
	err = withLock(f, true, func() error {
		info, err := f.Stat()
		if err != nil {
			return fmt.Errorf("audit: stat log: %w", err)
		}
		var n int
		count := counter(e.Tool, since, &n)
		if err := scanLines(f, info.Size(), func(line []byte) bool {
			ent, err := parseLine(line)
			return err != nil || count(ent)
		}); err != nil {
			return fmt.Errorf("audit: read log: %w", err)
		}
		if n >= limit {
			return ErrLimitReached
		}
		stored, err = l.appendTo(f, e)
		return err
	})
	if err != nil {
		return Entry{}, err
	}
	return stored, nil
}

// scanEntries calls fn with each parseable entry, newest first, until fn
// returns false, holding a shared lock. A missing file has no entries.
func (l *Log) scanEntries(fn func(Entry) bool) error {
	f, err := os.Open(l.Path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("audit: open log: %w", err)
	}
	defer f.Close()
	return withLock(f, false, func() error {
		info, err := f.Stat()
		if err != nil {
			return fmt.Errorf("audit: stat log: %w", err)
		}
		err = scanLines(f, info.Size(), func(line []byte) bool {
			e, err := parseLine(line)
			return err != nil || fn(e)
		})
		if err != nil {
			return fmt.Errorf("audit: read log: %w", err)
		}
		return nil
	})
}

// withLock runs fn while f holds an exclusive or shared lock.
func withLock(f *os.File, exclusive bool, fn func() error) error {
	lock := filelock.RLock
	if exclusive {
		lock = filelock.Lock
	}
	if err := lock(f); err != nil {
		return fmt.Errorf("audit: lock log: %w", err)
	}
	err := fn()
	if uerr := filelock.Unlock(f); uerr != nil && err == nil {
		err = fmt.Errorf("audit: unlock log: %w", uerr)
	}
	return err
}
