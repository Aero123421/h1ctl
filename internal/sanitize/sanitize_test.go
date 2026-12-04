package sanitize

import (
	"math"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

func TestStringEscapes(t *testing.T) {
	tests := []struct {
		name     string
		in       string
		standard string // expected at Standard
		strict   string // expected at Strict
	}{
		{"ascii", "plain ASCII, 123 ~!", "plain ASCII, 123 ~!", "plain ASCII, 123 ~!"},
		{"empty", "", "", ""},
		{"japanese", "日本語のテキスト", "日本語のテキスト", "日本語のテキスト"},
		{"emoji", "🙂🚀👍🏽", "🙂🚀👍🏽", "🙂🚀👍🏽"},
		{"combining mark", "e\u0301", "e\u0301", "e\u0301"},
		{"replacement char kept", "a\ufffdb", "a\ufffdb", "a\ufffdb"},
		{"tab and newline kept", "a\tb\nc", "a\tb\nc", "a\tb\nc"},
		{"backslash untouched", `\u{202E} \x{FF} \`, `\u{202E} \x{FF} \`, `\u{202E} \x{FF} \`},

		{"CSI color", "\x1b[31mred\x1b[0m", `\u{001B}[31mred\u{001B}[0m`, `\u{001B}[31mred\u{001B}[0m`},
		{"OSC title", "\x1b]0;pwn\x07", `\u{001B}]0;pwn\u{0007}`, `\u{001B}]0;pwn\u{0007}`},
		{"8-bit CSI", "\u009b2J", `\u{009B}2J`, `\u{009B}2J`},
		{"8-bit OSC", "\u009d0;x\u009c", `\u{009D}0;x\u{009C}`, `\u{009D}0;x\u{009C}`},
		{"NUL and DEL", "\x00\x7f", `\u{0000}\u{007F}`, `\u{0000}\u{007F}`},
		{"backspace and bell", "a\bb\ac", `a\u{0008}b\u{0007}c`, `a\u{0008}b\u{0007}c`},
		{"vertical tab and form feed", "\v\f", `\u{000B}\u{000C}`, `\u{000B}\u{000C}`},
		{"CRLF normalized", "x\r\ny", "x\ny", "x\ny"},
		{"lone CR escaped", "x\r\ny\rz", `x` + "\n" + `y\u{000D}z`, `x` + "\n" + `y\u{000D}z`},
		{"CR before CRLF", "\r\r\n", "\\u{000D}\n", "\\u{000D}\n"},
		{"LF then CR", "\n\r", "\n\\u{000D}", "\n\\u{000D}"},
		{"trailing CR", "a\r", `a\u{000D}`, `a\u{000D}`},

		{"tags", "a\U000E0041\U000E007F", `a\u{E0041}\u{E007F}`, `a\u{E0041}\u{E007F}`},
		{"zero width space", "a\u200bb", `a\u{200B}b`, `a\u{200B}b`},
		{"zwj and marks", "\u200c\u200d\u200e\u200f", `\u{200C}\u{200D}\u{200E}\u{200F}`, `\u{200C}\u{200D}\u{200E}\u{200F}`},
		{"invisible operators", "\u2060\u2061\u2064\u206f", `\u{2060}\u{2061}\u{2064}\u{206F}`, `\u{2060}\u{2061}\u{2064}\u{206F}`},
		{"BOM", "\ufeffx", `\u{FEFF}x`, `\u{FEFF}x`},
		{"soft hyphen", "co\u00adop", `co\u{00AD}op`, `co\u{00AD}op`},
		{"grapheme joiner", "a\u034fb", `a\u{034F}b`, `a\u{034F}b`},
		{"mongolian vowel separator", "\u180e", `\u{180E}`, `\u{180E}`},
		{"arabic letter mark", "\u061c", `\u{061C}`, `\u{061C}`},
		{"bidi override", "a\u202eb", `a\u{202E}b`, `a\u{202E}b`},
		{"bidi embeddings", "\u202a\u202b\u202c\u202d", `\u{202A}\u{202B}\u{202C}\u{202D}`, `\u{202A}\u{202B}\u{202C}\u{202D}`},
		{"bidi isolates", "\u2066\u2067\u2068\u2069", `\u{2066}\u{2067}\u{2068}\u{2069}`, `\u{2066}\u{2067}\u{2068}\u{2069}`},

		{"line separator", "a\u2028b\u2029c", "a\u2028b\u2029c", `a\u{2028}b\u{2029}c`},
		{"other format char", "\u0600\U0001d173\ufff9", "\u0600\U0001d173\ufff9", `\u{0600}\u{1D173}\u{FFF9}`},
		{"variation selectors", "a\ufe0f\U000e0100\u180b\u180d\u180f", "a\ufe0f\U000e0100\u180b\u180d\u180f", `a\u{FE0F}\u{E0100}\u{180B}\u{180D}\u{180F}`},
		{"private use", "\ue000\uf8ff\U000f0000\U000ffffd\U00100000\U0010fffd", "\ue000\uf8ff\U000f0000\U000ffffd\U00100000\U0010fffd", `\u{E000}\u{F8FF}\u{F0000}\u{FFFFD}\u{100000}\u{10FFFD}`},
		{"noncharacters", "\ufdd0\ufdef\ufffe\uffff\U0001fffe\U0010ffff", "\ufdd0\ufdef\ufffe\uffff\U0001fffe\U0010ffff", `\u{FDD0}\u{FDEF}\u{FFFE}\u{FFFF}\u{1FFFE}\u{10FFFF}`},
		{"invisible fillers", "\u115f\u1160\u3164\uffa0\u2800\ufffc", "\u115f\u1160\u3164\uffa0\u2800\ufffc", `\u{115F}\u{1160}\u{3164}\u{FFA0}\u{2800}\u{FFFC}`},
		{"ordinary neighbours of strict sets kept", "\u180a\u2027\u202f\u205f\ufdcf\ufdf0\ufe10\u00ac\u00ae", "\u180a\u2027\u202f\u205f\ufdcf\ufdf0\ufe10\u00ac\u00ae", "\u180a\u2027\u202f\u205f\ufdcf\ufdf0\ufe10\u00ac\u00ae"},

		{"invalid lone byte", "\xff", `\x{FF}`, `\x{FF}`},
		{"invalid in text", "a\xc3", `a\x{C3}`, `a\x{C3}`},
		{"invalid truncated sequence", "\xf0\x9f", `\x{F0}\x{9F}`, `\x{F0}\x{9F}`},
		{"encoded surrogate", "\xed\xa0\x80", `\x{ED}\x{A0}\x{80}`, `\x{ED}\x{A0}\x{80}`},
		{"overlong", "\xc0\xaf", `\x{C0}\x{AF}`, `\x{C0}\x{AF}`},
		{"invalid then valid", "\x80日", `\x{80}日`, `\x{80}日`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for _, c := range []struct {
				level Level
				want  string
			}{{Standard, tt.standard}, {Strict, tt.strict}} {
				got, cut := String(tt.in, Options{Level: c.level})
				if got != c.want || cut {
					t.Errorf("String(%q, level %d) = (%q, %v), want (%q, false)", tt.in, c.level, got, cut, c.want)
				}
			}
		})
	}
}

func TestStringZeroLevelFailsStrict(t *testing.T) {
	got, _ := String("a\ufe0f", Options{})
	if want := `a\u{FE0F}`; got != want {
		t.Errorf("String with zero Level = %q, want %q", got, want)
	}
}

// TestStringEveryCodePoint checks the whole Unicode range against the
// transcribed requirement.
func TestStringEveryCodePoint(t *testing.T) {
	for _, level := range []Level{Standard, Strict} {
		for r := rune(0); r <= utf8.MaxRune; r++ {
			if r >= 0xD800 && r <= 0xDFFF {
				continue
			}
			in := string(r)
			want := in
			if oracleEscapes(r, level) {
				want = oracleEscape(r)
			}
			if got, _ := String(in, Options{Level: level}); got != want {
				t.Fatalf("level %d: String(U+%04X) = %q, want %q", level, r, got, want)
			}
		}
	}
}

func TestStringKeepsInputWhenClean(t *testing.T) {
	in := strings.Repeat("clean 日本語 text\n", 100)
	allocs := testing.AllocsPerRun(10, func() { String(in, Options{Level: Strict}) })
	if allocs != 0 {
		t.Errorf("clean input allocated %v times, want 0", allocs)
	}
}

func TestStringIdempotentWithoutLimit(t *testing.T) {
	in := "a\x1b[31m\u202e\r\n\r\xff\ufe0f\U000e0041 日本"
	for _, level := range []Level{Standard, Strict} {
		once, _ := String(in, Options{Level: level})
		twice, _ := String(once, Options{Level: level})
		if once != twice {
			t.Errorf("level %d: second pass changed %q to %q", level, once, twice)
		}
	}
}

func TestStringTruncation(t *testing.T) {
	tests := []struct {
		name      string
		in        string
		limit     int
		want      string
		wantTrunc bool
	}{
		{"short string untouched", "hello", 10, "hello", false},
		{"exactly at limit", "hello", 5, "hello", false},
		{"one over", "hello!", 5, "hello [...truncated 1 chars]", true},
		{"basic", "hello world", 5, "hello [...truncated 6 chars]", true},
		{"zero is unlimited", strings.Repeat("x", 50), 0, strings.Repeat("x", 50), false},
		{"negative is unlimited", strings.Repeat("x", 50), -3, strings.Repeat("x", 50), false},
		{"runes not bytes", "日本語テキスト", 3, "日本語 [...truncated 4 chars]", true},
		{"emoji", "🙂🚀🙂", 2, "🙂🚀 [...truncated 1 chars]", true},
		{"escape that fits whole", "ab\x1bcd", 10, `ab\u{001B} [...truncated 2 chars]`, true},
		{"escape split avoided", "ab\x1bcd", 9, "ab [...truncated 3 chars]", true},
		{"escape alone too long", "\x1bx", 3, " [...truncated 2 chars]", true},
		{"stops at first token that does not fit", "a\x1bb", 4, "a [...truncated 2 chars]", true},
		{"escaped output fits exactly", "\x1b", 8, `\u{001B}`, false},
		{"escaped output over by one", "\x1b", 7, " [...truncated 1 chars]", true},
		{"CRLF is one two-rune token", "a\r\nb", 2, "a\n [...truncated 1 chars]", true},
		{"CRLF cut before", "a\r\nb", 1, "a [...truncated 3 chars]", true},
		{"invalid byte token", "\xff\xfe", 6, `\x{FF} [...truncated 1 chars]`, true},
		{"invalid byte too long", "\xff", 5, " [...truncated 1 chars]", true},
		{"invalid bytes count one each", "ab\xff\xfe\xfd", 2, "ab [...truncated 3 chars]", true},
		{"after truncated prefix replacement", "\x1b\x1b", 8, `\u{001B} [...truncated 1 chars]`, true},
		{"limit one", "xyz", 1, "x [...truncated 2 chars]", true},
		{"huge limit", "a\x1bb", math.MaxInt, `a\u{001B}b`, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, cut := String(tt.in, Options{Level: Standard, MaxFieldLength: tt.limit})
			if got != tt.want || cut != tt.wantTrunc {
				t.Errorf("String(%q, limit %d) = (%q, %v), want (%q, %v)", tt.in, tt.limit, got, cut, tt.want, tt.wantTrunc)
			}
		})
	}
}

func TestStringTruncatesHugeInputQuickly(t *testing.T) {
	in := strings.Repeat("A\u202e", 5<<20) // 15 MiB
	got, cut := String(in, Options{Level: Strict, MaxFieldLength: 8000})
	if !cut {
		t.Fatal("expected truncation")
	}
	body, _, ok := strings.Cut(got, " [...truncated ")
	if !ok || utf8.RuneCountInString(body) > 8000 {
		t.Errorf("body has %d runes", utf8.RuneCountInString(body))
	}
	if !strings.HasSuffix(got, " chars]") {
		t.Errorf("missing suffix: %q", got[len(got)-30:])
	}
}

func BenchmarkString(b *testing.B) {
	unit := "The quick brown fox jumps over the lazy dog. 日本語のテキスト 🙂\n" +
		"\x1b[31mred\x1b[0m zero\u200bwidth bidi\u202eflip tag\U000E0041 \xff bad\r\n"
	mixed := strings.Repeat(unit, (1<<20)/len(unit)+1)[:1<<20]
	clean := strings.Repeat("The quick brown fox 日本語 🙂\n", (1<<20)/38+1)
	for _, bc := range []struct {
		name string
		in   string
		opts Options
	}{
		{"mixed/standard", mixed, Options{Level: Standard}},
		{"mixed/strict", mixed, Options{Level: Strict}},
		{"mixed/limited", mixed, Options{Level: Strict, MaxFieldLength: 8000}},
		{"clean/strict", clean, Options{Level: Strict}},
	} {
		b.Run(bc.name, func(b *testing.B) {
			b.SetBytes(int64(len(bc.in)))
			b.ReportAllocs()
			for b.Loop() {
				String(bc.in, bc.opts)
			}
		})
	}
}

// TestDefaultIgnorableListMatchesGo derives Default_Ignorable_Code_Point from
// Go's own Unicode tables with the formula in the header of
// DerivedCoreProperties.txt and compares it with the transcribed list, so a Go
// release that moves to a newer Unicode version flags a stale list.
func TestDefaultIgnorableListMatchesGo(t *testing.T) {
	derived := func(r rune) bool {
		in := unicode.Is(unicode.Other_Default_Ignorable_Code_Point, r) || unicode.Is(unicode.Cf, r) ||
			unicode.Is(unicode.Variation_Selector, r)
		out := unicode.Is(unicode.White_Space, r) || (r >= 0xFFF9 && r <= 0xFFFB) ||
			(r >= 0x13430 && r <= 0x13440) || unicode.Is(unicode.Prepended_Concatenation_Mark, r)
		return in && !out
	}
	count := 0
	for r := rune(0); r <= utf8.MaxRune; r++ {
		listed := inRanges(r, defaultIgnorable)
		if listed {
			count++
		}
		if listed != derived(r) {
			t.Fatalf("U+%04X: transcribed list says %v, Go %s tables say %v; refresh defaultIgnorable from DerivedCoreProperties-%s.txt",
				r, listed, unicode.Version, derived(r), unicode.Version)
		}
	}
	if count != 4174 {
		t.Fatalf("defaultIgnorable has %d code points, DerivedCoreProperties 17.0.0 lists 4174", count)
	}
}

func TestStrictEscapesEveryDefaultIgnorable(t *testing.T) {
	for _, rr := range defaultIgnorable {
		for r := rr.lo; r <= rr.hi; r++ {
			if got, _ := String(string(r), Options{Level: Strict}); got != oracleEscape(r) {
				t.Fatalf("Strict String(U+%04X) = %q, want %q", r, got, oracleEscape(r))
			}
		}
	}
}

func TestSingleLineEscapesLineBreaks(t *testing.T) {
	for _, level := range []Level{Standard, Strict} {
		got, _ := String("Bug\n  account   @other\tx\r\ny\rz", Options{Level: level, SingleLine: true})
		want := `Bug\u{000A}  account   @other\u{0009}x\u{000D}\u{000A}y\u{000D}z`
		if got != want {
			t.Fatalf("level %d: got %q, want %q", level, got, want)
		}
		if again, _ := String(got, Options{Level: level, SingleLine: true}); again != got {
			t.Fatalf("level %d: SingleLine not idempotent: %q -> %q", level, got, again)
		}
	}
	// Without SingleLine, tab and LF stay and CRLF folds.
	if got, _ := String("a\tb\r\nc", Options{Level: Strict}); got != "a\tb\nc" {
		t.Fatalf("multi-line output changed: %q", got)
	}
}

func TestSingleLineEveryASCII(t *testing.T) {
	for r := rune(0); r < 0x80; r++ {
		want := string(r)
		if oracleEscapesLine(r, Strict) {
			want = oracleEscape(r)
		}
		if got, _ := String(string(r), Options{Level: Strict, SingleLine: true}); got != want {
			t.Fatalf("SingleLine String(U+%04X) = %q, want %q", r, got, want)
		}
	}
}
