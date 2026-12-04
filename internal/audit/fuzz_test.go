package audit

import (
	"bytes"
	"encoding/json"
	"os"
	"slices"
	"testing"
	"time"
)

// FuzzAuditChain builds a three-entry chain from fuzzed fields, flips one byte
// of the file and checks that Verify agrees with an independent parse of the
// file before and after: it must reject the file unless every line still
// decodes to the very same entries and the final newline survives.
func FuzzAuditChain(f *testing.F) {
	f.Add("reports.get", "acme", "kill_switch", "deny", "blocked", 3, int64(12), "in", "out", uint(5), byte('x'))
	f.Add("", "", "", "", "", 0, int64(0), "", "", uint(0), byte(0))
	f.Add("a<b>&\u2028", "p\xff", "\x00\n\"\\", "allow", "ok", -1, int64(-5), "\xc3", "\xed\xa0\x80", uint(1<<20), byte('\n'))
	f.Add("tool", "prog", "r", "allow", "ok", 0, int64(1), "i", "o", uint(40), byte('S')) // "seq" -> "Seq"
	f.Add("tool", "prog", "r", "allow", "ok", 0, int64(1), "i", "o", uint(2), byte('E'))  // key case
	f.Add("tool", "prog", "r", "allow", "ok", 0, int64(1), "i", "o", uint(1), byte(' '))

	f.Fuzz(func(t *testing.T, tool, program, reason, decision, outcome string, exit int, dur int64, in, out string, pos uint, b byte) {
		// JSON can expand a byte six-fold; skip inputs whose line would pass the cap.
		if 6*(len(tool)+len(program)+len(reason)+len(decision)+len(outcome)+len(in)+len(out)) > maxLineBytes {
			t.Skip("entry would exceed the line limit")
		}
		l := Open(t.TempDir() + "/audit.jsonl")
		l.Now = clock(epoch, time.Second)
		for i := range 3 {
			e := Entry{
				Tool: tool, Program: program, Reason: reason,
				Decision: Decision(decision), Outcome: Outcome(outcome),
				ExitCode: exit + i, DurationMS: dur, InputHash: in, OutputHash: out,
			}
			if _, err := l.Append(e); err != nil {
				t.Fatal(err)
			}
		}
		orig, err := os.ReadFile(l.Path)
		if err != nil {
			t.Fatal(err)
		}
		before, ok := parseLog(orig)
		if !ok || len(before) != 3 {
			t.Fatalf("freshly written log does not parse as 3 entries: %q", orig)
		}
		if res, err := l.Verify(); err != nil || !res.OK || res.Entries != 3 {
			t.Fatalf("fresh chain does not verify: %+v, %v", res, err)
		}

		mutated := bytes.Clone(orig)
		mutated[pos%uint(len(mutated))] = b
		if err := os.WriteFile(l.Path, mutated, 0o600); err != nil {
			t.Fatal(err)
		}
		res, err := l.Verify()
		if err != nil {
			t.Fatal(err)
		}
		after, parses := parseLog(mutated)
		wantOK := parses && slices.Equal(before, after)
		if res.OK != wantOK {
			t.Fatalf("Verify OK = %v, want %v (mutation %q -> %q at %d)\nbefore: %q\nafter:  %q", res.OK, wantOK, orig[pos%uint(len(orig))], b, pos%uint(len(orig)), orig, mutated)
		}
		if res.OK && res.Entries != 3 {
			t.Fatalf("OK with %d entries", res.Entries)
		}
		if !res.OK && (res.BrokenAt < 1 || res.Problem == "") {
			t.Fatalf("failure without a location or reason: %+v", res)
		}
	})
}

// parseLog decodes a log file the way the format defines it, independently of
// the package's own parser: newline-terminated lines, each a single JSON
// object with only known fields.
func parseLog(data []byte) ([]Entry, bool) {
	if len(data) == 0 || data[len(data)-1] != '\n' {
		return nil, false
	}
	var entries []Entry
	for _, line := range bytes.Split(data[:len(data)-1], []byte("\n")) {
		trimmed := bytes.Trim(line, " \t\r\n")
		if len(trimmed) == 0 || trimmed[0] != '{' || !json.Valid(trimmed) {
			return nil, false
		}
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.DisallowUnknownFields()
		var e Entry
		if err := dec.Decode(&e); err != nil {
			return nil, false
		}
		entries = append(entries, e)
	}
	return entries, true
}
