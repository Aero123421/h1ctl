package audit

import (
	"errors"
	"fmt"
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestDigest(t *testing.T) {
	tests := []struct{ in, want string }{
		{"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"},
		{"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
	}
	for _, tt := range tests {
		if got := Digest([]byte(tt.in)); got != tt.want {
			t.Errorf("Digest(%q) = %s, want %s", tt.in, got, tt.want)
		}
	}
}

// TestHashSchemeGolden pins the compatibility contract to a digest computed
// outside Go:
//
//	printf 'h1ctl-audit-v1\n%s' "$CANONICAL" | sha256sum
func TestHashSchemeGolden(t *testing.T) {
	l := newLog(t)
	l.Now = func() time.Time { return time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC) }
	e := call("reports.get")
	e.InputHash, e.OutputHash = Digest([]byte("abc")), Digest(nil)
	got := mustAppend(t, l, e)
	// Canonical form: the stored entry with "hash":"".
	canonical := `{"seq":1,"timestamp":"2026-01-02T03:04:05Z","tool":"reports.get","program":"acme",` +
		`"decision":"allow","reason":"","outcome":"ok","exit_code":0,"duration_ms":12,` +
		`"input_hash":"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",` +
		`"output_hash":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",` +
		`"prev_hash":"genesis","hash":""}`
	if got.Hash != "f4f09e5b5d88d6a9f12a6b8db2d38967f48595ce32ef6a4757685fc9a27a5fc6" {
		t.Errorf("hash = %s", got.Hash)
	}
	line := string(lines(readFile(t, l.Path))[0])
	if want := strings.Replace(canonical, `"hash":""`, `"hash":"`+got.Hash+`"`, 1); line != want {
		t.Errorf("stored line = %s\nwant           %s", line, want)
	}
}

func TestAppendFillsChainFields(t *testing.T) {
	l := newLog(t)
	in := call("reports.get")
	in.Reason, in.ExitCode, in.DurationMS = "kill_switch", 3, 987
	in.Seq, in.Timestamp, in.PrevHash, in.Hash = 99, "bogus", "bogus", "bogus"

	first := mustAppend(t, l, in)
	second := mustAppend(t, l, call("programs.list"))

	if first.Seq != 1 || second.Seq != 2 {
		t.Errorf("seq = %d, %d, want 1, 2", first.Seq, second.Seq)
	}
	if first.Timestamp != "2026-01-02T03:04:05.123456789Z" || second.Timestamp != "2026-01-02T03:04:06.123456789Z" {
		t.Errorf("timestamps = %s, %s", first.Timestamp, second.Timestamp)
	}
	if first.PrevHash != Genesis || second.PrevHash != first.Hash {
		t.Errorf("prev_hash = %q, %q; want genesis then %q", first.PrevHash, second.PrevHash, first.Hash)
	}
	hex64 := regexp.MustCompile(`^[0-9a-f]{64}$`)
	if !hex64.MatchString(first.Hash) || !hex64.MatchString(second.Hash) || first.Hash == second.Hash {
		t.Errorf("hashes = %q, %q", first.Hash, second.Hash)
	}
	wantKept := call("reports.get")
	wantKept.Reason, wantKept.ExitCode, wantKept.DurationMS = "kill_switch", 3, 987
	first.Seq, first.Timestamp, first.PrevHash, first.Hash = 0, "", "", ""
	if first != wantKept {
		t.Errorf("caller fields changed: got %+v, want %+v", first, wantKept)
	}
}

func TestAppendReadRoundTrip(t *testing.T) {
	l := newLog(t)
	stored := appendN(t, l, 5)

	got, err := l.Read(Filter{})
	if err != nil {
		t.Fatal(err)
	}
	want := make([]Entry, len(stored))
	for i, e := range stored {
		want[len(stored)-1-i] = e
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Read = %+v, want %+v (newest first)", got, want)
	}
	res, err := l.Verify()
	if err != nil || !res.OK || res.Entries != 5 || res.Head != stored[4].Hash {
		t.Errorf("Verify = %+v, %v", res, err)
	}
}

func TestAppendReplacesInvalidUTF8(t *testing.T) {
	l := newLog(t)
	e := call("a\xffb")
	e.Reason = "r\xc3"
	stored := mustAppend(t, l, e)
	if stored.Tool != "a\ufffdb" || stored.Reason != "r\ufffd" {
		t.Errorf("stored = %q, %q", stored.Tool, stored.Reason)
	}
	read, err := l.Read(Filter{})
	if err != nil || len(read) != 1 || read[0] != stored {
		t.Errorf("Read = %+v, %v; want the stored entry", read, err)
	}
	if res, err := l.Verify(); err != nil || !res.OK {
		t.Errorf("Verify = %+v, %v", res, err)
	}
}

func TestAppendRejectsOversizeEntry(t *testing.T) {
	l := newLog(t)
	e := call("reports.get")
	e.Program = strings.Repeat("p", maxLineBytes)
	if _, err := l.Append(e); err == nil {
		t.Fatal("Append of a 1 MiB program succeeded, want an error")
	}
	if got, err := l.Read(Filter{}); err != nil || len(got) != 0 {
		t.Errorf("Read after rejected Append = %+v, %v", got, err)
	}
	if res, err := l.Verify(); err != nil || !res.OK || res.Entries != 0 {
		t.Errorf("Verify = %+v, %v", res, err)
	}
}

func TestMissingFileIsEmptyLog(t *testing.T) {
	l := newLog(t)
	if got, err := l.Read(Filter{}); err != nil || got == nil || len(got) != 0 {
		t.Errorf("Read = %#v, %v; want empty non-nil slice", got, err)
	}
	if n, err := l.CountSince("reports.get", epoch); err != nil || n != 0 {
		t.Errorf("CountSince = %d, %v", n, err)
	}
	res, err := l.Verify()
	if err != nil || res != (VerifyResult{OK: true, Head: Genesis}) {
		t.Errorf("Verify = %+v, %v", res, err)
	}
	if _, err := os.Stat(l.Path); !os.IsNotExist(err) {
		t.Errorf("reading created the log file: %v", err)
	}
}

func TestReadFilters(t *testing.T) {
	l := newLog(t)
	appendCall := func(tool string, d Decision, o Outcome) {
		e := call(tool)
		e.Decision, e.Outcome = d, o
		mustAppend(t, l, e)
	}
	appendCall("reports.get", DecisionAllow, OutcomeOK)                   // 1
	appendCall("reports.get", DecisionDeny, OutcomeBlocked)               // 2
	appendCall("programs.list", DecisionApprovalRequired, OutcomeBlocked) // 3
	appendCall("reports.get", DecisionCancelled, OutcomeCancelled)        // 4
	appendCall("intents.create", DecisionDeny, OutcomeBlocked)            // 5
	appendCall("reports.get", DecisionApproved, OutcomeOK)                // 6

	tests := []struct {
		name string
		f    Filter
		want []uint64
	}{
		{"all, newest first", Filter{}, []uint64{6, 5, 4, 3, 2, 1}},
		{"blocked only", Filter{BlockedOnly: true}, []uint64{5, 3, 2}},
		{"tool", Filter{Tool: "reports.get"}, []uint64{6, 4, 2, 1}},
		{"limit", Filter{Limit: 2}, []uint64{6, 5}},
		{"limit larger than log", Filter{Limit: 50}, []uint64{6, 5, 4, 3, 2, 1}},
		{"negative limit is unlimited", Filter{Limit: -1}, []uint64{6, 5, 4, 3, 2, 1}},
		{"blocked and tool", Filter{BlockedOnly: true, Tool: "reports.get"}, []uint64{2}},
		{"blocked tool and limit", Filter{BlockedOnly: true, Limit: 2}, []uint64{5, 3}},
		{"unknown tool", Filter{Tool: "nope"}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := l.Read(tt.f)
			if err != nil {
				t.Fatal(err)
			}
			var seqs []uint64
			for _, e := range got {
				seqs = append(seqs, e.Seq)
			}
			if !reflect.DeepEqual(seqs, tt.want) {
				t.Errorf("seqs = %v, want %v", seqs, tt.want)
			}
		})
	}
}

func TestCountSince(t *testing.T) {
	l := newLog(t)
	l.Now = clock(epoch, time.Minute) // entry k is stamped epoch + (k-1) minutes
	add := func(tool string, d Decision, o Outcome) {
		e := call(tool)
		e.Decision, e.Outcome = d, o
		mustAppend(t, l, e)
	}
	add("reports.get", DecisionAllow, OutcomeStarted)            // 1 +0m  before the window
	add("reports.get", DecisionAllow, OutcomeStarted)            // 2 +1m  counted
	add("reports.get", DecisionAllow, OutcomeOK)                 // 3 +2m  how call 2 ended: not counted again
	add("reports.get", DecisionApproved, OutcomeStarted)         // 4 +3m  counted
	add("reports.get", DecisionApproved, OutcomeError)           // 5 +4m  how call 4 ended
	add("reports.get", DecisionAllow, OutcomeDryRun)             // 6 +5m  dry run
	add("reports.get", DecisionDeny, OutcomeBlocked)             // 7 +6m  denied
	add("reports.get", DecisionApprovalRequired, OutcomeBlocked) // 8 +7m  needs approval
	add("reports.get", DecisionCancelled, OutcomeCancelled)      // 9 +8m  cancelled
	add("programs.list", DecisionAllow, OutcomeStarted)          // 10 +9m other tool
	add("reports.get", DecisionAllow, OutcomeStarted)            // 11 +10m counted

	since := epoch.Add(time.Minute) // entry 2's exact timestamp: the window is inclusive
	if n, err := l.CountSince("reports.get", since); err != nil || n != 3 {
		t.Errorf("CountSince(reports.get) = %d, %v; want 3", n, err)
	}
	if n, err := l.CountSince("programs.list", since); err != nil || n != 1 {
		t.Errorf("CountSince(programs.list) = %d, %v; want 1", n, err)
	}
	if n, err := l.CountSince("reports.get", epoch.Add(11*time.Minute)); err != nil || n != 0 {
		t.Errorf("CountSince after the last entry = %d, %v; want 0", n, err)
	}
	if n, err := l.CountSince("nope", time.Time{}); err != nil || n != 0 {
		t.Errorf("CountSince(nope) = %d, %v; want 0", n, err)
	}
	if n, err := l.CountSince("reports.get", time.Time{}); err != nil || n != 4 {
		t.Errorf("CountSince from the beginning of time = %d, %v; want 4", n, err)
	}
}

func TestReserve(t *testing.T) {
	l := newLog(t)
	for i := range 3 {
		if _, err := l.Reserve(started("intents.delete"), epoch, 3); err != nil {
			t.Fatalf("reservation %d: %v", i+1, err)
		}
	}
	if _, err := l.Reserve(started("intents.delete"), epoch, 3); !errors.Is(err, ErrLimitReached) {
		t.Fatalf("fourth reservation: err = %v, want ErrLimitReached", err)
	}
	if _, err := l.Reserve(started("intents.detach"), epoch, 3); err != nil {
		t.Fatalf("another tool has its own budget: %v", err)
	}
	if _, err := l.Reserve(call("intents.delete"), epoch, 3); err == nil {
		t.Fatal("Reserve accepted an entry that is not a started record")
	}
	assertContiguous(t, l, 4) // the refused reservation wrote nothing
}

func TestCountSinceClockSkew(t *testing.T) {
	since := epoch.Add(time.Hour)
	stamps := []time.Time{
		since.Add(time.Minute),       // 1 in the window, but 30 minutes out of order: the scan stops before it
		since.Add(-30 * time.Minute), // 2 well before the window: the scan stops here
		since.Add(2 * time.Minute),   // 3 counted
		since.Add(-3 * time.Minute),  // 4 slightly early (within the 5 minute skew): skipped, scan continues
		since.Add(4 * time.Minute),   // 5 counted
	}
	l := newLog(t)
	i := 0
	l.Now = func() time.Time { i++; return stamps[i-1] }
	for range stamps {
		mustAppend(t, l, started("reports.get"))
	}
	if n, err := l.CountSince("reports.get", since); err != nil || n != 2 {
		t.Errorf("CountSince = %d, %v; want 2", n, err)
	}
}

func TestCountSinceIgnoresUnparsableTimestamps(t *testing.T) {
	l := newLog(t)
	mustAppend(t, l, started("reports.get"))
	bad := started("reports.get")
	bad.Seq, bad.PrevHash, bad.Timestamp = 2, mustHead(t, l), "not a time"
	writeAppend(t, l.Path, encode(t, reseal(t, bad)))
	mustAppend(t, l, started("reports.get"))

	if n, err := l.CountSince("reports.get", epoch); err != nil || n != 2 {
		t.Errorf("CountSince = %d, %v; want 2 (the bad stamp neither counts nor ends the scan)", n, err)
	}
}

func mustHead(t *testing.T, l *Log) string {
	t.Helper()
	res, err := l.Verify()
	if err != nil {
		t.Fatal(err)
	}
	return res.Head
}

func writeAppend(t *testing.T, path string, line []byte) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.Write(append(line, '\n')); err != nil {
		t.Fatal(err)
	}
}

func TestAppendAfterPartialLine(t *testing.T) {
	for _, tail := range []string{`{"seq":3,"timestamp":"2026-01`, "not json at all", "\x00\x01\xff"} {
		t.Run(fmt.Sprintf("%q", tail), func(t *testing.T) {
			l := newLog(t)
			stored := appendN(t, l, 2)
			f, err := os.OpenFile(l.Path, os.O_WRONLY|os.O_APPEND, 0)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := f.WriteString(tail); err != nil {
				t.Fatal(err)
			}
			f.Close()

			next := mustAppend(t, l, call("reports.get"))
			if next.Seq != 3 || next.PrevHash != stored[1].Hash {
				t.Errorf("new entry seq %d prev %s; want 3 chained to %s", next.Seq, next.PrevHash, stored[1].Hash)
			}
			got, err := l.Read(Filter{})
			if err != nil || len(got) != 3 || got[0] != next || got[2] != stored[0] {
				t.Errorf("Read = %+v, %v; want the 3 intact entries", got, err)
			}
			res, err := l.Verify()
			if err != nil || res.OK || res.BrokenAt != 3 || res.Entries != 2 || res.Head != stored[1].Hash {
				t.Errorf("Verify = %+v, %v; want the partial line 3 reported after 2 intact entries", res, err)
			}
		})
	}
}

func TestAppendAfterUnterminatedValidLine(t *testing.T) {
	l := newLog(t)
	stored := appendN(t, l, 2)
	data := readFile(t, l.Path)
	writeFile(t, l.Path, data[:len(data)-1]) // drop the final newline only

	next := mustAppend(t, l, call("reports.get"))
	if next.Seq != 3 || next.PrevHash != stored[1].Hash {
		t.Errorf("new entry seq %d prev %s; want 3 chained to the unterminated entry", next.Seq, next.PrevHash)
	}
	if res, err := l.Verify(); err != nil || !res.OK || res.Entries != 3 {
		t.Errorf("Verify = %+v, %v; want a valid chain of 3", res, err)
	}
}

func TestAppendSkipsTamperedTail(t *testing.T) {
	l := newLog(t)
	stored := appendN(t, l, 3)
	data := readFile(t, l.Path)
	ls := lines(data)
	ls[2] = []byte(strings.Replace(string(ls[2]), `"acme"`, `"evil"`, 1))
	writeFile(t, l.Path, join(ls...))

	next := mustAppend(t, l, call("reports.get"))
	if next.Seq != 3 || next.PrevHash != stored[1].Hash {
		t.Errorf("new entry seq %d prev %s; want to chain to the last entry whose hash holds", next.Seq, next.PrevHash)
	}
	if res, err := l.Verify(); err != nil || res.OK || res.BrokenAt != 3 {
		t.Errorf("Verify = %+v, %v; want the tampered line 3 reported", res, err)
	}
}

func TestLargeLogAcrossScanChunks(t *testing.T) {
	const n = 2000
	pad := func(i int) string { return strings.Repeat("p", 20+i%97) }
	entries, data := rawChain(t, n, pad)
	if len(data) < 4*scanChunk {
		t.Fatalf("fixture is only %d bytes; need several chunks", len(data))
	}
	l := newLog(t)
	writeFile(t, l.Path, data)

	got, err := l.Read(Filter{})
	if err != nil || len(got) != n {
		t.Fatalf("Read returned %d entries, %v; want %d", len(got), err, n)
	}
	for i, e := range got {
		if e != entries[n-1-i] {
			t.Fatalf("entry %d from the end is %+v, want %+v", i, e, entries[n-1-i])
		}
	}
	top, err := l.Read(Filter{Limit: 3})
	if err != nil || len(top) != 3 || top[0] != entries[n-1] || top[2] != entries[n-3] {
		t.Errorf("Read(Limit 3) = %+v, %v", top, err)
	}
	next := mustAppend(t, l, call("reports.get"))
	if next.Seq != n+1 || next.PrevHash != entries[n-1].Hash {
		t.Errorf("Append after a large log: seq %d prev %s", next.Seq, next.PrevHash)
	}
	if res, err := l.Verify(); err != nil || !res.OK || res.Entries != n+1 {
		t.Errorf("Verify = %+v, %v", res, err)
	}
}

func TestEntryLongerThanScanChunk(t *testing.T) {
	l := newLog(t)
	big := call("reports.get")
	big.Program = strings.Repeat("p", 3*scanChunk/2)
	first := mustAppend(t, l, call("programs.list"))
	second := mustAppend(t, l, big)
	third := mustAppend(t, l, call("scopes.list"))

	got, err := l.Read(Filter{})
	if err != nil || len(got) != 3 || got[0] != third || got[1] != second || got[2] != first {
		t.Fatalf("Read = %d entries, %v; want 3 intact including the %d byte one", len(got), err, len(big.Program))
	}
	if res, err := l.Verify(); err != nil || !res.OK || res.Entries != 3 {
		t.Errorf("Verify = %+v, %v", res, err)
	}
}

func TestOverlongLinesAreSkipped(t *testing.T) {
	junk := []byte(strings.Repeat("x", 2*maxLineBytes+17))
	entries, data := rawChain(t, 3, nil)
	ls := lines(data)

	tests := []struct {
		name string
		file []byte
		want []Entry // newest first
	}{
		{"first line", join(junk, ls[0], ls[1], ls[2]), []Entry{entries[2], entries[1], entries[0]}},
		{"middle", join(ls[0], junk, ls[1], ls[2]), []Entry{entries[2], entries[1], entries[0]}},
		{"unterminated last", append(join(ls...), junk...), []Entry{entries[2], entries[1], entries[0]}},
		{"only", append(append([]byte{}, junk...), '\n'), []Entry{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			l := newLog(t)
			writeFile(t, l.Path, tt.file)
			got, err := l.Read(Filter{})
			if err != nil || !reflect.DeepEqual(got, tt.want) {
				t.Errorf("Read = %+v, %v; want %+v", got, err, tt.want)
			}
			if res, err := l.Verify(); err != nil || res.OK {
				t.Errorf("Verify = %+v, %v; want a reported problem", res, err)
			}
			next := mustAppend(t, l, call("reports.get"))
			if want := uint64(len(tt.want)) + 1; next.Seq != want {
				t.Errorf("Append seq = %d, want %d", next.Seq, want)
			}
		})
	}
}

// sizedLine returns the sealed encoding of e padded through its Program so the
// line is exactly n bytes, and the padded entry.
func sizedLine(t *testing.T, e Entry, n int) (Entry, []byte) {
	t.Helper()
	e.Program = ""
	e.Program = strings.Repeat("p", n-len(encode(t, reseal(t, e))))
	e = reseal(t, e)
	line := encode(t, e)
	if len(line) != n {
		t.Fatalf("sized line is %d bytes, want %d", len(line), n)
	}
	return e, line
}

func TestLineLengthLimitIsExact(t *testing.T) {
	first := call("reports.get")
	first.Seq, first.PrevHash, first.Timestamp = 1, Genesis, epoch.Format(time.RFC3339Nano)
	atLimit, atLimitLine := sizedLine(t, first, maxLineBytes)

	// Append reproduces the fixture exactly, so it accepts a line at the limit.
	l := newLog(t)
	l.Now = func() time.Time { return epoch }
	in := call("reports.get")
	in.Program = atLimit.Program
	if stored := mustAppend(t, l, in); stored != atLimit {
		t.Fatalf("Append stored %d byte program, want the fixture", len(stored.Program))
	}
	if got, err := l.Read(Filter{}); err != nil || len(got) != 1 || got[0] != atLimit {
		t.Errorf("Read of a line at the limit = %d entries, %v", len(got), err)
	}
	if res, err := l.Verify(); err != nil || !res.OK || res.Entries != 1 {
		t.Errorf("Verify of a line at the limit = %+v, %v", res, err)
	}
	over := call("reports.get")
	over.Program = atLimit.Program + "p"
	if _, err := l.Append(over); err == nil {
		t.Error("Append one byte over the limit succeeded")
	}

	// A valid entry one byte over the limit, as another writer could produce,
	// is skipped by Read and reported by Verify whether or not its newline is there.
	second := call("reports.get")
	second.Seq, second.PrevHash, second.Timestamp = 2, atLimit.Hash, epoch.Format(time.RFC3339Nano)
	_, tooLongLine := sizedLine(t, second, maxLineBytes+1)
	for name, tail := range map[string][]byte{
		"terminated":   append(tooLongLine, '\n'),
		"unterminated": tooLongLine,
	} {
		writeFile(t, l.Path, append(append(atLimitLine[:len(atLimitLine):len(atLimitLine)], '\n'), tail...))
		if got, err := l.Read(Filter{}); err != nil || len(got) != 1 || got[0] != atLimit {
			t.Errorf("%s: Read = %d entries, %v; want only the entry at the limit", name, len(got), err)
		}
		if res, err := l.Verify(); err != nil || res.OK || res.BrokenAt != 2 || !strings.Contains(res.Problem, "exceeds") {
			t.Errorf("%s: Verify = %+v, %v; want line 2 reported as too long", name, res, err)
		}
	}
}
