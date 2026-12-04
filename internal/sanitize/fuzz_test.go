package sanitize

import (
	"regexp"
	"strconv"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

var truncationSuffix = regexp.MustCompile(`(?s)^(.*) \[\.\.\.truncated (\d+) chars\]$`)

// FuzzSanitize checks, for both levels and with and without a limit, that
// String is total, its output is clean, and truncation is consistent with the
// unlimited output.
func FuzzSanitize(f *testing.F) {
	seeds := []string{
		"", "plain", "日本語 🙂", "\x1b[31mred\x1b[0m", "\x1b]0;title\x07", "\x9b2J\x9d0;x\x9c",
		"a\u202eb\u2066c\u2069", "tag\U000E0041\U000E007F", "zw\u200b\u200d\ufeff\u00ad\u034f\u180e",
		"\xff\xfe\xed\xa0\x80\xc0\xaf\xf0\x9f", "x\r\ny\rz\r\r\n\n\r", "\u2028\u2029\ufe0f\ue000\ufdd0\U0010ffff\u3164",
		"\\u{202E} \\x{FF}", " [...truncated 5 chars]", "\x00\x7f\b\a\v\f",
	}
	for _, s := range seeds {
		f.Add(s, uint8(0))
		f.Add(s, uint8(3))
		f.Add(s, uint8(20))
	}
	f.Fuzz(func(t *testing.T, s string, limit uint8) {
		for _, level := range []Level{Standard, Strict} {
			full := checkUnlimited(t, s, level)
			if limit > 0 {
				checkLimited(t, s, full, level, int(limit))
			}
			checkSingleLine(t, s, level)
		}
	})
}

// checkSingleLine checks that SingleLine output can never break a line: it is
// clean, free of tab, LF and CR, and idempotent.
func checkSingleLine(t *testing.T, s string, level Level) {
	t.Helper()
	out, _ := String(s, Options{Level: level, SingleLine: true})
	assertClean(t, level, out)
	if strings.ContainsAny(out, "\t\n\r") {
		t.Fatalf("level %d: SingleLine output %q contains a line break or tab", level, out)
	}
	if again, _ := String(out, Options{Level: level, SingleLine: true}); again != out {
		t.Fatalf("level %d: SingleLine not idempotent: %q -> %q -> %q", level, s, out, again)
	}
}

func checkUnlimited(t *testing.T, s string, level Level) string {
	t.Helper()
	full, cut := String(s, Options{Level: level})
	if cut {
		t.Fatalf("level %d: unlimited output reported truncation for %q", level, s)
	}
	assertClean(t, level, full)
	if again, _ := String(full, Options{Level: level}); again != full {
		t.Fatalf("level %d: not idempotent: %q -> %q -> %q", level, s, full, again)
	}
	// Nothing is deleted: every input rune yields output, except the CR that
	// CRLF folds into LF.
	if got, min := utf8.RuneCountInString(full), utf8.RuneCountInString(s)-strings.Count(s, "\r\n"); got < min {
		t.Fatalf("level %d: %q lost runes: output %q has %d, want at least %d", level, s, full, got, min)
	}
	return full
}

func checkLimited(t *testing.T, s, full string, level Level, limit int) {
	t.Helper()
	got, cut := String(s, Options{Level: level, MaxFieldLength: limit})
	if !utf8.ValidString(got) {
		t.Fatalf("level %d limit %d: invalid UTF-8 output %q for %q", level, limit, got, s)
	}
	fullRunes := utf8.RuneCountInString(full)
	if !cut {
		if got != full || fullRunes > limit {
			t.Fatalf("level %d limit %d: not truncated but got %q, unlimited %q (%d runes) for %q", level, limit, got, full, fullRunes, s)
		}
		return
	}
	m := truncationSuffix.FindStringSubmatch(got)
	if m == nil {
		t.Fatalf("level %d limit %d: truncated output %q has no suffix", level, limit, got)
	}
	body, n := m[1], m[2]
	if fullRunes <= limit {
		t.Fatalf("level %d limit %d: truncated although output fits (%d runes): %q", level, limit, fullRunes, s)
	}
	if utf8.RuneCountInString(body) > limit {
		t.Fatalf("level %d limit %d: body %q exceeds the limit", level, limit, body)
	}
	if !strings.HasPrefix(full, body) {
		t.Fatalf("level %d limit %d: body %q is not a prefix of %q", level, limit, body, full)
	}
	if len(s) <= 256 && !representedPrefix(s, body, n, level) {
		t.Fatalf("level %d limit %d: no prefix of %q sanitizes to %q with %s runes left", level, limit, s, body, n)
	}
}

// representedPrefix reports whether some whole-token prefix of s sanitizes to
// body while leaving exactly n input runes unrepresented.
func representedPrefix(s, body, n string, level Level) bool {
	want, err := strconv.Atoi(n)
	if err != nil || want == 0 {
		return false
	}
	for i := 0; i <= len(s); {
		if got, _ := String(s[:i], Options{Level: level}); got == body && utf8.RuneCountInString(s[i:]) == want {
			return true
		}
		if i == len(s) {
			break
		}
		_, size := utf8.DecodeRuneInString(s[i:])
		i += size
	}
	return false
}

// assertClean fails if out contains a rune the level must escape.
func assertClean(t *testing.T, level Level, out string) {
	t.Helper()
	if !utf8.ValidString(out) {
		t.Fatalf("level %d: invalid UTF-8 output %q", level, out)
	}
	for _, r := range out {
		if oracleEscapes(r, level) {
			t.Fatalf("level %d: output %q contains forbidden U+%04X", level, out, r)
		}
		if unicode.IsControl(r) && r != '\t' && r != '\n' {
			t.Fatalf("level %d: output %q contains control U+%04X", level, out, r)
		}
	}
}
