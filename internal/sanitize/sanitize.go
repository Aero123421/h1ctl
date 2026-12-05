// Package sanitize neutralizes untrusted text before h1ctl prints it.
//
// Text from HackerOne (and text an agent supplies that a human will read)
// can carry terminal escape sequences, bidirectional overrides, Unicode tag
// characters and other invisible code points. They either reprogram the
// terminal or hide instructions from the human reviewing the output. This
// package rewrites each such code point as a visible escape so proof-of-concept
// payloads stay inspectable: nothing is deleted silently.
package sanitize

import (
	"strconv"
	"strings"
	"unicode/utf8"
)

// Level selects how many code points String escapes.
type Level int

const (
	// Standard escapes terminal controls, Unicode tags, zero-width and
	// invisible format characters, and bidirectional controls.
	Standard Level = iota + 1
	// Strict escapes everything Standard does plus every other invisible
	// or format-affecting code point. A zero or unknown Level behaves as
	// Strict, so a forgotten option fails toward more escaping.
	Strict
)

// Options configures String and Value.
type Options struct {
	Level Level
	// MaxFieldLength is the maximum number of runes of escaped output kept
	// before the truncation suffix. Zero or negative means unlimited.
	MaxFieldLength int
	// FieldOffset skips the first FieldOffset runes of escaped output for
	// strings that exceed MaxFieldLength, allowing callers to read subsequent
	// slices of truncated fields without raising the per-call limit. Short
	// fields (whose escaped output fits within MaxFieldLength) are returned
	// unchanged so IDs, handles and metadata stay intact.
	FieldOffset int
	// SingleLine also escapes tab, line feed and every carriage return, for
	// text shown in a one-line field (a prompt row, a table cell) where a raw
	// line break could forge a row of its own.
	SingleLine bool
}

const (
	// maxEscape is the length of the longest escape, `\u{10FFFF}`.
	maxEscape = 10
	upperHex  = "0123456789ABCDEF"

	truncatedPrefix = " [...truncated "
	truncatedSuffix = " chars]"
	offsetPrefix    = "[...from offset "
	offsetMid       = "] "
)

// String returns the sanitized form of s and whether it was truncated.
//
// Controls and invisible code points become \u{XXXX} (at least four upper-case
// hex digits) and each byte of invalid UTF-8 becomes \x{XX}. CRLF is
// normalized to LF; any other CR is escaped. With opts.SingleLine, tab, LF and
// CR are all escaped and CRLF is not folded. Backslashes are left alone, which
// keeps String idempotent when no limit applies.
//
// When the escaped text exceeds opts.MaxFieldLength runes, String cuts it
// before the first whole token that does not fit and appends
// " [...truncated N chars]", where N counts the input runes (each invalid byte
// as one) that the output does not represent. The suffix is not counted
// against the limit.
func String(s string, opts Options) (string, bool) {
	strict, single := opts.Level != Standard, opts.SingleLine
	limit := opts.MaxFieldLength
	if opts.FieldOffset > 0 && limit > 0 {
		return stringWithOffset(s, strict, single, limit, opts.FieldOffset)
	}

	var (
		b       strings.Builder
		flushed int // s[:flushed] is already accounted for in b
		runes   int // output runes produced so far
		buf     [maxEscape]byte
	)
	for i := 0; i < len(s); {
		// Skip a run of plain ASCII first; it is by far the common case.
		j := i
		for j < len(s) && plain(s[j], single) {
			j++
		}
		runes += j - i
		if limit > 0 && runes > limit {
			return truncateAt(&b, s, flushed, j-(runes-limit)), true
		}
		if i = j; i == len(s) {
			break
		}

		rep, size := classify(s, i, strict, single, &buf)
		width := 1
		if rep != nil {
			width = len(rep)
		}
		if runes += width; limit > 0 && runes > limit {
			return truncateAt(&b, s, flushed, i), true
		}
		if rep != nil {
			if flushed == 0 {
				b.Grow(outputHint(len(s), limit))
			}
			b.WriteString(s[flushed:i])
			b.Write(rep)
			flushed = i + size
		}
		i += size
	}
	if flushed == 0 {
		return s, false
	}
	b.WriteString(s[flushed:])
	return b.String(), false
}

// truncateAt finishes b with the unflushed input s[flushed:at] and the
// truncation suffix for everything from at onward.
func truncateAt(b *strings.Builder, s string, flushed, at int) string {
	b.Grow(at - flushed + len(truncatedPrefix) + len(truncatedSuffix) + 20)
	b.WriteString(s[flushed:at])
	b.WriteString(truncatedPrefix)
	b.WriteString(strconv.Itoa(utf8.RuneCountInString(s[at:])))
	b.WriteString(truncatedSuffix)
	return b.String()
}

// stringWithOffset sanitizes s while skipping the first offset runes of
// escaped output for strings that exceed limit. Short strings (escaped length
// <= limit) are returned unchanged so non-truncated fields such as IDs and
// handles are never corrupted. Escape tokens are never split across boundaries;
// when an escape token straddles offset, actualStart reports its true start
// position and actualEnd gives the exact next --field-offset to continue
// without dropping any characters.
func stringWithOffset(s string, strict, single bool, limit, offset int) (string, bool) {
	var (
		// first holds the sanitized prefix up to limit runes so short strings
		// can be returned unchanged without a second pass.
		first       strings.Builder
		firstDone   bool
		slice       strings.Builder
		totalRunes  int
		sliceRunes  int
		actualStart = -1
		buf         [maxEscape]byte
	)
	// emitToken appends a single indivisible token (one Unicode rune or one
	// escape sequence of width w) into first (if still <= limit) and slice
	// (if its end crosses offset). Returns false if the slice window is full
	// and we should stop before this token.
	emitToken := func(tok string, w int) bool {
		nextTotal := totalRunes + w
		if !firstDone {
			if nextTotal <= limit {
				first.WriteString(tok)
			} else {
				firstDone = true
				first.Reset()
			}
		}
		if nextTotal > offset {
			if sliceRunes+w > limit {
				return false
			}
			if actualStart < 0 {
				actualStart = totalRunes
			}
			slice.WriteString(tok)
			sliceRunes += w
		}
		totalRunes = nextTotal
		return true
	}

	for i := 0; i < len(s); {
		j := i
		for j < len(s) && plain(s[j], single) {
			j++
		}
		if runLen := j - i; runLen > 0 {
			run := s[i:j]
			if !firstDone {
				if totalRunes+runLen <= limit {
					first.WriteString(run)
				} else {
					firstDone = true
					first.Reset()
				}
			}
			// Handle the overlap of [totalRunes, totalRunes+runLen) with
			// [offset, offset+limit).
			if totalRunes+runLen > offset {
				startInRun := max(0, offset-totalRunes)
				if actualStart < 0 {
					actualStart = totalRunes + startInRun
				}
				avail := runLen - startInRun
				need := limit - sliceRunes
				if avail > need {
					slice.WriteString(run[startInRun : startInRun+need])
					stopAt := i + startInRun + need
					actualEnd := totalRunes + startInRun + need
					return formatOffsetSlice(slice.String(), actualStart, utf8.RuneCountInString(s[stopAt:]), actualEnd), true
				}
				slice.WriteString(run[startInRun:])
				sliceRunes += avail
			}
			totalRunes += runLen
			i = j
			if i == len(s) {
				break
			}
		}

		rep, size := classify(s, i, strict, single, &buf)
		tok := s[i : i+size]
		w := 1
		if rep != nil {
			tok = string(rep)
			w = len(rep)
		}
		if !emitToken(tok, w) {
			if actualStart < 0 {
				actualStart = totalRunes
			}
			return formatOffsetSlice(slice.String(), actualStart, utf8.RuneCountInString(s[i:]), totalRunes), true
		}
		i += size
	}

	if !firstDone {
		// Entire escaped string fit within limit: return untouched.
		return first.String(), false
	}
	if slice.Len() == 0 {
		return "[...offset " + strconv.Itoa(offset) + " past end of " + strconv.Itoa(totalRunes) + "-char field]", false
	}
	return formatOffsetSlice(slice.String(), actualStart, 0, 0), false
}

func formatOffsetSlice(body string, start, remaining, nextOffset int) string {
	var b strings.Builder
	b.Grow(len(offsetPrefix) + 12 + len(offsetMid) + len(body) + len(truncatedPrefix) + len(truncatedSuffix) + 40)
	b.WriteString(offsetPrefix)
	b.WriteString(strconv.Itoa(start))
	if body == "" {
		b.WriteByte(']')
	} else {
		b.WriteString(offsetMid)
		b.WriteString(body)
	}
	if remaining > 0 {
		b.WriteString(truncatedPrefix)
		b.WriteString(strconv.Itoa(remaining))
		b.WriteString(" chars; next --field-offset ")
		b.WriteString(strconv.Itoa(nextOffset))
		b.WriteByte(']')
	}
	return b.String()
}

// outputHint estimates the output size so the builder rarely regrows without
// reserving the whole input when a small limit will cut it short. The
// comparison avoids overflowing for limits such as math.MaxInt.
func outputHint(n, limit int) int {
	if limit > 0 && limit < n/utf8.UTFMax {
		return limit * utf8.UTFMax
	}
	return n
}

// plain reports whether b is an ASCII byte that is kept as is.
func plain(b byte, single bool) bool {
	return b >= 0x20 && b < 0x7F || !single && (b == '\t' || b == '\n')
}

// classify returns the replacement for the token starting at s[i] and the
// number of input bytes it consumes. The replacement is nil when the token is
// kept unchanged. The caller guarantees s[i] is not plain.
func classify(s string, i int, strict, single bool, buf *[maxEscape]byte) (rep []byte, size int) {
	c := s[i]
	if c < utf8.RuneSelf {
		if !single && c == '\r' && i+1 < len(s) && s[i+1] == '\n' {
			return append(buf[:0], '\n'), 2
		}
		return appendRuneEscape(buf[:0], rune(c)), 1
	}
	r, n := utf8.DecodeRuneInString(s[i:])
	switch {
	case r == utf8.RuneError && n == 1:
		return appendByteEscape(buf[:0], c), 1
	case escapes(r, strict) || (single && (r == 0x2028 || r == 0x2029)):
		return appendRuneEscape(buf[:0], r), n
	}
	return nil, n
}

// appendRuneEscape appends `\u{XXXX}` for r.
func appendRuneEscape(dst []byte, r rune) []byte {
	dst = append(dst, '\\', 'u', '{')
	digits := 4
	for v := uint32(r) >> 16; v != 0; v >>= 4 {
		digits++
	}
	for shift := 4 * (digits - 1); shift >= 0; shift -= 4 {
		dst = append(dst, upperHex[uint32(r)>>shift&0xF])
	}
	return append(dst, '}')
}

// appendByteEscape appends `\x{XX}` for one byte of invalid UTF-8.
func appendByteEscape(dst []byte, c byte) []byte {
	return append(dst, '\\', 'x', '{', upperHex[c>>4], upperHex[c&0xF], '}')
}
