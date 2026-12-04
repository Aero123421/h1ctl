package audit

import (
	"strings"
	"testing"
)

func TestVerifyValidChain(t *testing.T) {
	l := newLog(t)
	stored := appendN(t, l, 4)
	res, err := l.Verify()
	if err != nil {
		t.Fatal(err)
	}
	want := VerifyResult{OK: true, Entries: 4, Head: stored[3].Hash}
	if res != want {
		t.Errorf("Verify = %+v, want %+v", res, want)
	}
}

func TestVerifyEmptyFile(t *testing.T) {
	l := newLog(t)
	writeFile(t, l.Path, nil)
	res, err := l.Verify()
	if err != nil || res != (VerifyResult{OK: true, Head: Genesis}) {
		t.Errorf("Verify = %+v, %v; want OK with head genesis", res, err)
	}
}

func TestVerifyDetectsCorruption(t *testing.T) {
	// Each case rewrites a fresh 4-entry log and names the first bad line and
	// a word the explanation must contain.
	tests := []struct {
		name    string
		mutate  func(t *testing.T, ls [][]byte, stored []Entry) []byte
		broken  int
		problem string
	}{
		{"edited field", func(t *testing.T, ls [][]byte, _ []Entry) []byte {
			ls[1] = []byte(strings.Replace(string(ls[1]), `"acme"`, `"evil"`, 1))
			return join(ls...)
		}, 2, "hash"},
		{"edited first line", func(t *testing.T, ls [][]byte, _ []Entry) []byte {
			ls[0] = []byte(strings.Replace(string(ls[0]), `"exit_code":0`, `"exit_code":9`, 1))
			return join(ls...)
		}, 1, "hash"},
		{"edited hash", func(t *testing.T, ls [][]byte, st []Entry) []byte {
			ls[2] = []byte(strings.Replace(string(ls[2]), st[2].Hash, strings.Repeat("0", 64), 1))
			return join(ls...)
		}, 3, "hash"},
		{"upper-cased hash", func(t *testing.T, ls [][]byte, st []Entry) []byte {
			ls[2] = []byte(strings.Replace(string(ls[2]), st[2].Hash, strings.ToUpper(st[2].Hash), 1))
			return join(ls...)
		}, 3, "hash"},
		{"deleted middle line", func(t *testing.T, ls [][]byte, _ []Entry) []byte {
			return join(ls[0], ls[2], ls[3])
		}, 2, "seq"},
		{"deleted first line", func(t *testing.T, ls [][]byte, _ []Entry) []byte {
			return join(ls[1], ls[2], ls[3])
		}, 1, "seq"},
		{"reordered lines", func(t *testing.T, ls [][]byte, _ []Entry) []byte {
			return join(ls[0], ls[2], ls[1], ls[3])
		}, 2, "seq"},
		{"duplicated line", func(t *testing.T, ls [][]byte, _ []Entry) []byte {
			return join(ls[0], ls[1], ls[1], ls[2])
		}, 3, "seq"},
		{"bad prev_hash", func(t *testing.T, ls [][]byte, st []Entry) []byte {
			ls[2] = []byte(strings.Replace(string(ls[2]), st[1].Hash, strings.Repeat("0", 64), 1))
			return join(ls...)
		}, 3, "prev_hash"},
		{"prev_hash resealed", func(t *testing.T, ls [][]byte, st []Entry) []byte {
			e := st[2]
			e.PrevHash = Genesis
			ls[2] = encode(t, reseal(t, e))
			return join(ls...)
		}, 3, "prev_hash"},
		{"non-contiguous seq", func(t *testing.T, ls [][]byte, st []Entry) []byte {
			e := st[2]
			e.Seq = 4
			ls[2] = encode(t, reseal(t, e))
			return join(ls[:3]...)
		}, 3, "seq"},
		{"seq zero", func(t *testing.T, ls [][]byte, st []Entry) []byte {
			e := st[0]
			e.Seq = 0
			ls[0] = encode(t, reseal(t, e))
			return join(ls...)
		}, 1, "seq"},
		{"garbage line", func(t *testing.T, ls [][]byte, _ []Entry) []byte {
			return join(ls[0], ls[1], []byte("this is not json"), ls[2], ls[3])
		}, 3, "not a valid"},
		{"blank line", func(t *testing.T, ls [][]byte, _ []Entry) []byte {
			return join(ls[0], ls[1], nil, ls[2], ls[3])
		}, 3, "not a valid"},
		{"null line", func(t *testing.T, ls [][]byte, _ []Entry) []byte {
			return join(ls[0], []byte("null"), ls[2], ls[3])
		}, 2, "not a valid"},
		{"array line", func(t *testing.T, ls [][]byte, _ []Entry) []byte {
			return join(ls[0], []byte("[]"), ls[2], ls[3])
		}, 2, "not a valid"},
		{"unknown field", func(t *testing.T, ls [][]byte, _ []Entry) []byte {
			ls[1] = []byte(strings.Replace(string(ls[1]), `{"seq"`, `{"extra":1,"seq"`, 1))
			return join(ls...)
		}, 2, "not a valid"},
		{"trailing data", func(t *testing.T, ls [][]byte, _ []Entry) []byte {
			ls[1] = append(ls[1], []byte(` {"seq":3}`)...)
			return join(ls...)
		}, 2, "not a valid"},
		{"two entries on one line", func(t *testing.T, ls [][]byte, _ []Entry) []byte {
			return join(ls[0], append(append(ls[1], ' '), ls[2]...), ls[3])
		}, 2, "not a valid"},
		{"overlong line", func(t *testing.T, ls [][]byte, _ []Entry) []byte {
			return join(ls[0], ls[1], []byte(strings.Repeat("x", 2*maxLineBytes)), ls[2], ls[3])
		}, 3, "exceeds"},
		{"truncated last line", func(t *testing.T, ls [][]byte, _ []Entry) []byte {
			return join(ls...)[:len(join(ls...))-40]
		}, 4, "newline"},
		{"missing final newline", func(t *testing.T, ls [][]byte, _ []Entry) []byte {
			data := join(ls...)
			return data[:len(data)-1]
		}, 4, "newline"},
		{"newline only", func(t *testing.T, ls [][]byte, _ []Entry) []byte {
			return []byte("\n")
		}, 1, "not a valid"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			l := newLog(t)
			stored := appendN(t, l, 4)
			writeFile(t, l.Path, tt.mutate(t, lines(readFile(t, l.Path)), stored))

			res, err := l.Verify()
			if err != nil {
				t.Fatal(err)
			}
			if res.OK || res.BrokenAt != tt.broken || !strings.Contains(res.Problem, tt.problem) {
				t.Fatalf("Verify = %+v; want broken at line %d with %q in the problem", res, tt.broken, tt.problem)
			}
			if res.Entries != tt.broken-1 {
				t.Errorf("Entries = %d, want the %d intact lines before the break", res.Entries, tt.broken-1)
			}
			wantHead := Genesis
			if tt.broken > 1 {
				wantHead = stored[tt.broken-2].Hash
			}
			if res.Head != wantHead {
				t.Errorf("Head = %s, want %s", res.Head, wantHead)
			}
		})
	}
}

func TestVerifyIgnoresWhitespaceAndKeyCase(t *testing.T) {
	// The hash covers parsed content, so layout changes are not corruption.
	l := newLog(t)
	appendN(t, l, 3)
	ls := lines(readFile(t, l.Path))
	ls[1] = []byte("  " + strings.Replace(string(ls[1]), `"seq"`, `"Seq"`, 1) + "\r")
	writeFile(t, l.Path, join(ls...))
	if res, err := l.Verify(); err != nil || !res.OK || res.Entries != 3 {
		t.Errorf("Verify = %+v, %v; want OK", res, err)
	}
}
