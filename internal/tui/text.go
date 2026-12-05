package tui

import (
	"strings"
	"unicode"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/Aero123421/h1ctl/internal/config"
	"github.com/Aero123421/h1ctl/internal/sanitize"
)

// width is the cell width of s (wide CJK runes count two cells).
func width(s string) int { return lipgloss.Width(s) }

// padRight pads s with spaces to w cells.
func padRight(s string, w int) string {
	if gap := w - width(s); gap > 0 {
		return s + strings.Repeat(" ", gap)
	}
	return s
}

// clip shortens s to at most w cells, marking the cut with an ASCII tail.
func clip(s string, w int) string {
	if w <= 0 {
		return ""
	}
	if width(s) <= w {
		return s
	}
	if w <= 3 {
		return ansi.Truncate(s, w, "")
	}
	return ansi.Truncate(s, w, "...")
}

// wrap breaks plain text s into lines of at most w cells. Latin words break
// at spaces (a word wider than w is split); each wide (CJK) rune may start a
// line, except that closing punctuation such as 。 or 、 stays with the rune
// before it, as Japanese line breaking (kinsoku) requires. Explicit newlines
// are kept.
func wrap(s string, w int) []string {
	if w <= 0 {
		return nil
	}
	var out []string
	for _, para := range strings.Split(s, "\n") {
		out = append(out, wrapParagraph(para, w)...)
	}
	return out
}

// noLineStart lists punctuation that must not begin a line.
const noLineStart = "、。，．・：；？！ー」』）】〕〉》｝),.:;?!"

// wrapParagraph lays out one paragraph greedily over units: Latin words,
// single wide runes, and closing punctuation glued to the unit before it.
func wrapParagraph(para string, w int) []string {
	var (
		lines []string
		line  strings.Builder
		lw    int
	)
	flush := func() {
		lines = append(lines, strings.TrimRight(line.String(), " "))
		line.Reset()
		lw = 0
	}
	for _, u := range wrapUnits(para) {
		uw := width(u)
		switch {
		case u == " ":
			// Keep a paragraph's indentation; drop spaces that would start
			// a continuation line or overflow this one.
			if (lw > 0 || len(lines) == 0) && lw < w {
				line.WriteString(u)
				lw++
			}
			continue
		case lw+uw <= w:
		case uw <= w:
			flush()
		default: // a single word wider than the line: split it by runes
			for _, r := range u {
				if rw := width(string(r)); lw+rw > w {
					flush()
				}
				line.WriteRune(r)
				lw += width(string(r))
			}
			continue
		}
		line.WriteString(u)
		lw += uw
	}
	if line.Len() > 0 || len(lines) == 0 {
		flush()
	}
	return lines
}

// wrapUnits splits a paragraph into the indivisible pieces wrapParagraph
// places: spaces, runs of narrow non-space runes, and wide runes, with
// line-start-forbidden punctuation appended to the preceding piece.
func wrapUnits(para string) []string {
	var units []string
	for _, r := range para {
		n := len(units)
		switch {
		case r == ' ':
			units = append(units, " ")
		case n > 0 && units[n-1] != " " && strings.ContainsRune(noLineStart, r):
			units[n-1] += string(r)
		case width(string(r)) < 2 && n > 0 && units[n-1] != " " && width(lastRune(units[n-1])) < 2:
			units[n-1] += string(r)
		default:
			units = append(units, string(r))
		}
	}
	return units
}

func lastRune(s string) string {
	r := []rune(s)
	if len(r) == 0 {
		return ""
	}
	return string(r[len(r)-1])
}

// wrapMax wraps s to w cells and keeps at most n lines, marking the cut.
func wrapMax(s string, w, n int) []string {
	lines := wrap(s, w)
	if len(lines) > n {
		lines = lines[:n]
		lines[n-1] = clip(lines[n-1]+" ...", w)
	}
	return lines
}

// disp renders text from outside the TUI (config values, audit log fields,
// Backend errors and names) for one line: every control, invisible, bidi
// and tag code point, and tab, line feed and carriage return, shows as a
// visible escape, so the text can neither reprogram the terminal nor forge
// a row. Apply it when rendering, to the raw text before any styling; the
// model keeps raw values so editing and saving round-trip them.
func disp(s string) string {
	out, _ := sanitize.String(s, sanitize.Options{Level: sanitize.Strict, SingleLine: true})
	return out
}

// window returns the items starting at off that fit in h lines.
func window[T any](lines []T, off, h int) []T {
	if h <= 0 || off >= len(lines) {
		return nil
	}
	off = max(off, 0)
	return lines[off:min(len(lines), off+h)]
}

// follow adjusts a scroll offset so line idx is visible in a window of h
// lines over n lines, moving as little as possible.
func follow(off, idx, h, n int) int {
	if h <= 0 {
		return 0
	}
	if idx < off {
		off = idx
	}
	if idx >= off+h {
		off = idx - h + 1
	}
	return max(0, min(off, n-h))
}

// fitScreen pads or cuts content to exactly h lines of at most w cells. It
// is the last guard of the layout invariant, not a substitute for layout.
func fitScreen(lines []string, w, h int) string {
	out := make([]string, h)
	for i := range out {
		if i < len(lines) {
			out[i] = ansi.Truncate(lines[i], w, "")
		}
	}
	return strings.Join(out, "\n")
}

// field is a single-line text input. It only appends and deletes at the
// end: no cursor movement and no Ctrl shortcuts (SPEC.md forbids every Ctrl
// key except Ctrl+C), which is all a handle, username or token needs.
type field struct {
	value []rune
	limit int
	// secret fields render all but the last four characters as '*'.
	secret bool
}

// key applies a key press and reports whether the field consumed it.
func (f *field) key(msg tea.KeyPressMsg) bool {
	if msg.String() == "backspace" {
		if len(f.value) > 0 {
			f.value = f.value[:len(f.value)-1]
		}
		return true
	}
	// On Windows, AltGr is reported as Ctrl+Alt with non-empty printable Text.
	isAltGr := msg.Mod&(tea.ModCtrl|tea.ModAlt) == (tea.ModCtrl | tea.ModAlt)
	if (!isAltGr && msg.Mod&(tea.ModCtrl|tea.ModAlt) != 0) || msg.Text == "" {
		return false
	}
	f.insert(msg.Text)
	return true
}

// insert appends the printable runes of s (pastes may carry newlines and
// control characters, which are dropped).
func (f *field) insert(s string) {
	for _, r := range s {
		if !unicode.IsPrint(r) || (f.limit > 0 && len(f.value) >= f.limit) {
			continue
		}
		f.value = append(f.value, r)
	}
}

func (f field) String() string { return string(f.value) }

func (f *field) clear() { f.value = nil }

// render shows the value (masked when secret) and, when focused, an ASCII
// cursor. Values wider than w keep their end visible.
func (f field) render(th theme, focused bool, w int) string {
	v := string(f.value)
	if f.secret {
		v = config.MaskSecret(v)
	}
	v = disp(v)
	cursor := ""
	if focused {
		cursor = "_"
	}
	if width(v)+len(cursor) > w {
		v = ansi.TruncateLeft(v, width(v)+len(cursor)-w, "")
	}
	return th.title.Render(v) + th.accent.Render(cursor)
}
