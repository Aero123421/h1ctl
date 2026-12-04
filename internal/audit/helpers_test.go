package audit

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// epoch is the fixed start of every test clock.
var epoch = time.Date(2026, 1, 2, 3, 4, 5, 123456789, time.UTC)

// clock returns a Now function that moves forward by step on every call.
func clock(start time.Time, step time.Duration) func() time.Time {
	next := start
	return func() time.Time {
		t := next
		next = next.Add(step)
		return t
	}
}

// newLog returns a log in a fresh, not yet existing directory whose clock ticks
// once a second from epoch.
func newLog(t *testing.T) *Log {
	t.Helper()
	l := Open(filepath.Join(t.TempDir(), "h1ctl", "audit.jsonl"))
	l.Now = clock(epoch, time.Second)
	return l
}

// call is a typical executed call to tool.
func call(tool string) Entry {
	return Entry{
		Tool:       tool,
		Program:    "acme",
		Decision:   DecisionAllow,
		Outcome:    OutcomeOK,
		ExitCode:   0,
		DurationMS: 12,
		InputHash:  Digest([]byte("in")),
		OutputHash: Digest([]byte("out")),
	}
}

// started is the "started" record of an executed call to tool: the entry
// the hourly cap counts.
func started(tool string) Entry {
	e := call(tool)
	e.Outcome = OutcomeStarted
	return e
}

func mustAppend(t *testing.T, l *Log, e Entry) Entry {
	t.Helper()
	stored, err := l.Append(e)
	if err != nil {
		t.Fatalf("Append(%s): %v", e.Tool, err)
	}
	return stored
}

// appendN appends n calls to distinct tools and returns what was stored.
func appendN(t *testing.T, l *Log, n int) []Entry {
	t.Helper()
	var out []Entry
	for i := 1; i <= n; i++ {
		out = append(out, mustAppend(t, l, call(fmt.Sprintf("tool.%d", i))))
	}
	return out
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func writeFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// lines splits a log into its lines without newlines.
func lines(data []byte) [][]byte {
	return bytes.Split(bytes.TrimSuffix(data, []byte("\n")), []byte("\n"))
}

// join is the inverse of lines.
func join(ls ...[]byte) []byte {
	return append(bytes.Join(ls, []byte("\n")), '\n')
}

// rawChain builds n valid, newline-terminated log lines without any file I/O.
// pad(i) sets the Program of entry i so tests can vary line lengths.
func rawChain(t *testing.T, n int, pad func(i int) string) ([]Entry, []byte) {
	t.Helper()
	var (
		entries []Entry
		out     bytes.Buffer
		prev    = Genesis
	)
	for i := 1; i <= n; i++ {
		e := call(fmt.Sprintf("tool.%d", i))
		e.Seq, e.PrevHash = uint64(i), prev
		e.Timestamp = epoch.Add(time.Duration(i) * time.Second).UTC().Format(time.RFC3339Nano)
		if pad != nil {
			e.Program = pad(i)
		}
		e = reseal(t, e)
		out.Write(encode(t, e))
		out.WriteByte('\n')
		entries = append(entries, e)
		prev = e.Hash
	}
	return entries, out.Bytes()
}

// reseal recomputes e.Hash so a deliberately wrong entry is still internally
// consistent.
func reseal(t *testing.T, e Entry) Entry {
	t.Helper()
	h, err := hashOf(e)
	if err != nil {
		t.Fatal(err)
	}
	e.Hash = h
	return e
}

func encode(t *testing.T, e Entry) []byte {
	t.Helper()
	line, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	return line
}
