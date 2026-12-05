package tty

import (
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Aero123421/h1ctl/internal/sanitize"
	"github.com/Aero123421/h1ctl/internal/tools"
	"github.com/charmbracelet/x/ansi"
	"github.com/mattn/go-runewidth"
)

// SubmissionDelay is how long a submission approval prompt ignores keys, so a
// reflexive "y" typed before the details were read can never submit a report.
const SubmissionDelay = time.Second

// ErrCancelled is returned when the human aborts input with Ctrl+C or Ctrl+D.
var ErrCancelled = errors.New("cancelled")

// Prompt describes one approval request. Every string except the registry
// text is untrusted (agent arguments, HackerOne titles) and is sanitized
// before it reaches the terminal.
type Prompt struct {
	Tool tools.Tool
	// Account is the HackerOne username the call would run as, so the
	// human notices if stored credentials were swapped.
	Account string
	Program string
	// Title, State and Severity describe what a submission tool would submit;
	// empty when unknown.
	Title    string
	State    string
	Severity string
	// Summary is a one-line rendering of the flags; Detail is the full
	// input shown when the human presses v.
	Summary string
	Detail  string
	// Upload names the real file an upload would send, with its size.
	Upload string
	// Lang selects the prompt language ("en" or "ja").
	Lang string
}

var (
	// lineOpts escapes line breaks and tabs too, so a value can never start
	// a prompt row of its own.
	lineOpts = sanitize.Options{Level: sanitize.Strict, MaxFieldLength: 300, SingleLine: true}
	// detailPageLines is how many wrapped lines one "v" press shows before
	// paging to the next slice, so the human can inspect the entire input
	// (including long PoCs and fetched intents) without truncation.
	detailPageLines = 40
	detailFullOpts  = sanitize.Options{Level: sanitize.Strict}
	detailOpts      = sanitize.Options{Level: sanitize.Strict, MaxFieldLength: 20000}
)

// Approve shows p on t and reports whether the human explicitly answered y.
// Input typed before the question appears is flushed; Enter and every other
// key cancel. For submission tools the question only appears after
// SubmissionDelay, and keys pressed during the delay are discarded. If the
// terminal output fails, the human may not have seen the question, so Approve
// cancels with an error instead of reading an answer. sleep is injectable for
// tests (nil means time.Sleep).
func Approve(t Terminal, p Prompt, sleep func(time.Duration)) (bool, error) {
	if sleep == nil {
		sleep = time.Sleep
	}
	msg := promptText(p.Lang)
	w := &crlfWriter{t: t}
	cols := width(t)

	w.printf("\n%s\n", strings.Join(wrapCells(msg.header(p.Tool.Submission()), max(1, cols-1)), "\n"))
	labelWidth := msg.labelWidth()
	// Values wrap here, at the terminal's width, with every continuation
	// indented to the value column: left to the terminal, a long value would
	// soft-wrap and its tail could start a line that reads as a row. On very
	// narrow terminals where the value column would be cramped, the value
	// starts on the next line indented 4 cells so no line ever exceeds cols.
	indent := 2 + labelWidth + 1
	row := func(label, value string) {
		if value == "" {
			return
		}
		if avail := cols - indent - 1; avail >= 12 {
			lines := wrapCells(value, avail)
			w.printf("  %s %s\n", padLabel(label, labelWidth), lines[0])
			for _, l := range lines[1:] {
				w.printf("%s%s\n", strings.Repeat(" ", indent), l)
			}
			return
		}
		w.printf("  %s\n", label)
		for _, l := range wrapCells(value, max(1, cols-5)) {
			w.printf("    %s\n", l)
		}
	}
	row(msg.tool, fmt.Sprintf("%s  (%s)", p.Tool.ID, p.Tool.Category.Title().In(p.Lang)))
	if p.Account != "" {
		row(msg.account, "@"+clean(p.Account, lineOpts))
	}
	if p.Tool.Submission() {
		row(msg.title, orUnknown(clean(p.Title, lineOpts), msg.unknown))
		row(msg.program, orUnknown(clean(p.Program, lineOpts), msg.programUnknown))
		if p.State != "" {
			row(msg.state, clean(p.State, lineOpts))
		}
		row(msg.severity, orUnknown(clean(p.Severity, lineOpts), msg.unknown))
	} else {
		row(msg.program, clean(p.Program, lineOpts))
	}
	row(msg.input, clean(p.Summary, lineOpts)+"  "+msg.viewHint)
	row(msg.upload, clean(p.Upload, lineOpts))
	row(msg.effect, p.Tool.Risk.In(p.Lang))
	w.printf("\n")

	if p.Tool.Submission() {
		w.printf("%s\n", strings.Join(wrapCells(msg.wait, max(1, cols-1)), "\n"))
		sleep(SubmissionDelay)
	}
	if err := t.Flush(); err != nil {
		return false, fmt.Errorf("flushing terminal input: %w", err)
	}
	restore, err := t.Raw()
	if err != nil {
		return false, fmt.Errorf("terminal raw mode: %w", err)
	}
	defer func() {
		_ = t.Flush() // drop the tail of escape sequences (arrow keys)
		restore()
	}()

	question := strings.Join(wrapCells(msg.question(p.Tool), max(1, cols-2)), "\n")
	var detailWrapped []string
	detailPage := 0
	for {
		w.printf("%s ", question)
		if w.err != nil {
			return false, fmt.Errorf("writing the prompt: %w", w.err)
		}
		var key [1]byte
		n, err := t.Read(key[:])
		if n == 0 || err != nil {
			w.printf("\n%s\n", strings.Join(wrapCells(msg.cancelled, max(1, cols-1)), "\n"))
			return false, nil
		}
		switch key[0] {
		case 'y', 'Y':
			w.printf("y\n")
			if w.err != nil {
				return false, fmt.Errorf("writing the prompt: %w", w.err)
			}
			return true, nil
		case 'v', 'V':
			if detailWrapped == nil {
				detailWrapped = wrapDetailLines(p.Detail, cols)
			}
			totalPages := max(1, (len(detailWrapped)+detailPageLines-1)/detailPageLines)
			w.printf("v\n\n%s\n\n", msg.formatDetailPage(detailWrapped, detailPage, totalPages, cols))
			detailPage = (detailPage + 1) % totalPages
			if err := t.Flush(); err != nil {
				return false, fmt.Errorf("flushing terminal input: %w", err)
			}
		default:
			w.printf("\n%s\n", strings.Join(wrapCells(msg.cancelled, max(1, cols-1)), "\n"))
			return false, nil
		}
	}
}

// Confirm asks question on t and reports whether the human explicitly
// answered y. Input typed before the question appeared is flushed, and any
// other key (Enter included) declines. A failed write cancels with an error.
func Confirm(t Terminal, question string) (bool, error) {
	w := &crlfWriter{t: t}
	w.printf("\n%s [y/N] ", clean(question, detailOpts))
	if w.err != nil {
		return false, fmt.Errorf("writing the question: %w", w.err)
	}
	if err := t.Flush(); err != nil {
		return false, fmt.Errorf("flushing terminal input: %w", err)
	}
	restore, err := t.Raw()
	if err != nil {
		return false, fmt.Errorf("terminal raw mode: %w", err)
	}
	defer func() {
		_ = t.Flush()
		restore()
	}()
	var key [1]byte
	n, err := t.Read(key[:])
	if n == 1 && err == nil && (key[0] == 'y' || key[0] == 'Y') {
		w.printf("y\n")
		if w.err != nil {
			return false, fmt.Errorf("writing the question: %w", w.err)
		}
		return true, nil
	}
	w.printf("\n")
	return false, nil
}

// ReadLine reads one line of input in raw mode. With mask == 0 the input is
// echoed; otherwise every character is echoed as mask (for tokens).
// Backspace edits, Enter submits, Ctrl+C or Ctrl+D aborts with ErrCancelled,
// and escape sequences are ignored.
func ReadLine(t Terminal, prompt string, mask rune) (string, error) {
	w := &crlfWriter{t: t}
	w.printf("%s", prompt)
	if err := t.Flush(); err != nil {
		return "", err
	}
	restore, err := t.Raw()
	if err != nil {
		return "", err
	}
	defer restore()

	const maxLen = 4096
	var buf []byte
	const (
		escNone = iota
		escStart
		escSeq
	)
	esc := escNone
	for {
		if w.err != nil {
			return "", fmt.Errorf("writing prompt: %w", w.err)
		}
		var b [1]byte
		if n, err := t.Read(b[:]); n == 0 || err != nil {
			w.printf("\n")
			return "", ErrCancelled
		}
		c := b[0]
		if c == 0x03 || c == 0x04 {
			w.printf("\n")
			return "", ErrCancelled
		}
		switch {
		case esc == escStart:
			if c == '[' || c == 'O' {
				esc = escSeq
			} else {
				// Standalone Esc or Alt+<key>: consume at most one escaped byte
				// unless Enter was pressed right after Esc.
				esc = escNone
				if c == '\r' || c == '\n' {
					w.printf("\n")
					return string(buf), nil
				}
			}
		case esc == escSeq:
			// CSI/SS3 sequences end with a final byte in 0x40..0x7E.
			if c >= 0x40 && c <= 0x7e {
				esc = escNone
			}
		case c == 0x1b:
			esc = escStart
		case c == '\r' || c == '\n':
			w.printf("\n")
			return string(buf), nil
		case c == 0x7f || c == 0x08:
			if len(buf) > 0 {
				r, size := utf8.DecodeLastRune(buf)
				buf = buf[:len(buf)-size]
				cells := 1
				if mask == 0 {
					cells = max(1, ansi.StringWidth(string(r)))
				}
				w.printf("%s", strings.Repeat("\b \b", cells))
			}
		case c < 0x20:
			// Ignore other control bytes.
		case len(buf) < maxLen:
			buf = append(buf, c)
			// Echo once per complete rune (multi-byte input arrives bytewise).
			if start := lastRuneStart(buf); utf8.FullRune(buf[start:]) {
				if mask != 0 {
					w.printf("%c", mask)
				} else {
					r, _ := utf8.DecodeRune(buf[start:])
					w.printf("%c", r)
				}
			}
		}
	}
}

func lastRuneStart(b []byte) int {
	for i := len(b) - 1; i >= 0 && i >= len(b)-utf8.UTFMax; i-- {
		if b[i] < 0x80 || b[i] >= 0xc0 {
			return i
		}
	}
	return len(b) - 1
}

func clean(s string, opts sanitize.Options) string {
	out, _ := sanitize.String(s, opts)
	return out
}

// padLabel pads label with spaces to width terminal cells; double-width
// (Japanese) labels count two cells per character.
func padLabel(label string, width int) string {
	return label + strings.Repeat(" ", max(0, width-ansi.StringWidth(label)))
}

func orUnknown(s, unknown string) string {
	if s == "" {
		return unknown
	}
	return s
}

// crlfWriter writes text with \r\n line endings, which raw-mode terminals
// need, and remembers the first error.
type crlfWriter struct {
	t   Terminal
	err error
}

func (w *crlfWriter) printf(format string, args ...any) {
	if w.err != nil {
		return
	}
	s := strings.ReplaceAll(fmt.Sprintf(format, args...), "\r\n", "\n")
	_, w.err = w.t.Write([]byte(strings.ReplaceAll(s, "\n", "\r\n")))
}

// promptMessages is the prompt text in one language.
type promptMessages struct {
	headerAsk, headerHuman                                        string
	tool, account, title, program, state, severity, input, upload string
	effect, unknown, programUnknown                               string
	viewHint, wait, cancelled                                     string
	runQuestion, humanQuestion                                    string
	detailStart, detailEnd, detailPageFmt, detailEndPageFmt       string
}

// labelWidth is the display width of the widest row label, and at least 9
// cells, so every value starts in the same column.
func (m promptMessages) labelWidth() int {
	w := 9
	for _, l := range []string{m.tool, m.account, m.title, m.program, m.state, m.severity, m.input, m.upload, m.effect} {
		w = max(w, ansi.StringWidth(l))
	}
	return w
}

// wrapDetailLines sanitizes and wraps detail once for cols so pages can be
// formatted on demand without eagerly materializing all page strings.
func wrapDetailLines(detail string, cols int) []string {
	var wrapped []string
	wrapW := max(1, cols-5)
	for _, line := range strings.Split(clean(detail, detailFullOpts), "\n") {
		wrapped = append(wrapped, wrapCells(line, wrapW)...)
	}
	return wrapped
}

// formatDetailPage renders page p (0-based) of wrapped detail lines, wrapping
// header and footer markers to cols so no line ever overflows narrow terminals.
func (m promptMessages) formatDetailPage(wrapped []string, p, totalPages, cols int) string {
	markerW := max(1, cols-3)
	writeMarker := func(b *strings.Builder, s string, trailingNL bool) {
		lines := wrapCells(s, markerW)
		for i, l := range lines {
			b.WriteString("  " + l)
			if i+1 < len(lines) || trailingNL {
				b.WriteByte('\n')
			}
		}
	}
	start := min(len(wrapped), p*detailPageLines)
	end := min(len(wrapped), start+detailPageLines)
	var b strings.Builder
	if p == 0 {
		writeMarker(&b, m.detailStart, true)
	}
	for _, part := range wrapped[start:end] {
		b.WriteString("  | " + part + "\n")
	}
	switch {
	case totalPages == 1:
		writeMarker(&b, m.detailEnd, false)
	case p+1 < totalPages:
		writeMarker(&b, fmt.Sprintf(m.detailPageFmt, p+1, totalPages), false)
	default:
		writeMarker(&b, fmt.Sprintf(m.detailEndPageFmt, m.detailEnd, p+1, totalPages), false)
	}
	return b.String()
}

// defaultWidth is assumed when the terminal does not report its width.
const defaultWidth = 80

// width returns the terminal's width in cells, or defaultWidth when it does
// not report one. Narrow terminals (< 40 cols) keep their real width (clamped
// to at least 20) so wrapCells never lets values soft-wrap onto column 0.
func width(t Terminal) int {
	if s, ok := t.(interface{ Width() int }); ok {
		if w := s.Width(); w > 0 {
			return max(20, w)
		}
	}
	return defaultWidth
}

// conservativeWidth counts East Asian Ambiguous runes as 2 cells so values
// wrap safely on both Western and CJK terminals without terminal soft-wrap
// row forgery.
var eastAsianWidth = &runewidth.Condition{EastAsianWidth: true}

func cellWidth(s string) int {
	return max(ansi.StringWidth(s), eastAsianWidth.StringWidth(s))
}

// wrapCells splits s, which holds no control characters, into lines of at
// most w terminal cells (wide and East Asian Ambiguous characters count two).
// It breaks at the last space that fits, dropping that space, and inside a
// word only when the word alone is wider than w.
func wrapCells(s string, w int) []string {
	var lines []string
	var cur []rune
	cells := 0
	for _, r := range s {
		var rw int
		if r >= 0x20 && r < 0x7f {
			rw = 1
		} else {
			rw = cellWidth(string(r))
		}
		if cells+rw > w && len(cur) > 0 {
			cut, rest := len(cur), len(cur)
			if i := lastSpace(cur); i > 0 {
				cut, rest = i, i+1
			}
			lines = append(lines, string(cur[:cut]))
			cur = append([]rune(nil), cur[rest:]...)
			cells = cellWidth(string(cur))
		}
		cur = append(cur, r)
		cells += rw
	}
	return append(lines, string(cur))
}

func lastSpace(rs []rune) int {
	for i := len(rs) - 1; i >= 0; i-- {
		if rs[i] == ' ' {
			return i
		}
	}
	return -1
}

func (m promptMessages) header(submission bool) string {
	if submission {
		return m.headerHuman
	}
	return m.headerAsk
}

func (m promptMessages) question(t tools.Tool) string {
	if t.Submission() {
		return fmt.Sprintf(m.humanQuestion, t.ID)
	}
	return fmt.Sprintf(m.runQuestion, t.ID)
}

func promptText(lang string) promptMessages {
	if lang == "ja" {
		return promptMessages{
			headerAsk:        "h1ctl needs your OK (承認が必要です)",
			headerHuman:      "h1ctl needs your OK (レポート提出の確認)",
			tool:             "ツール",
			account:          "アカウント",
			upload:           "送信ファイル",
			title:            "タイトル",
			program:          "プログラム",
			state:            "状態",
			severity:         "深刻度",
			input:            "入力",
			effect:           "影響",
			unknown:          "(不明)",
			programUnknown:   "(不明 — HackerOne API が返さないため HackerOne 画面で提出先を確認してください)",
			viewHint:         "(v で全体を表示)",
			wait:             "内容を確認してください。1 秒間はキー入力を無視します。",
			cancelled:        "キャンセルしました。何も送信していません。",
			runQuestion:      "%s を実行しますか? y で実行、それ以外のキーでキャンセル [y/N]",
			humanQuestion:    "%s を実行してプログラムに送信しますか? y で実行、それ以外のキーでキャンセル [y/N]",
			detailStart:      "--- full input (入力の全体、サニタイズ済み) ---",
			detailEnd:        "--- end of input (入力ここまで) ---",
			detailPageFmt:    "--- %d/%d ページ (v で次ページ) ---",
			detailEndPageFmt: "%s (%d/%d ページ)",
		}
	}
	return promptMessages{
		headerAsk:        "h1ctl needs your OK",
		headerHuman:      "h1ctl needs your OK: REPORT SUBMISSION",
		tool:             "tool",
		account:          "account",
		upload:           "upload",
		title:            "title",
		program:          "program",
		state:            "state",
		severity:         "severity",
		input:            "input",
		effect:           "effect",
		unknown:          "(unknown)",
		programUnknown:   "(unknown — not returned by HackerOne; verify target program on HackerOne)",
		viewHint:         "(press v to view the full input)",
		wait:             "Take a moment to read this. Keys are ignored for 1 second.",
		cancelled:        "Cancelled. Nothing was sent.",
		runQuestion:      "Run %s? y runs it, any other key cancels [y/N]",
		humanQuestion:    "Run %s and send it to the program? y runs it, any other key cancels [y/N]",
		detailStart:      "--- full input (sanitized) ---",
		detailEnd:        "--- end of input ---",
		detailPageFmt:    "--- page %d/%d (press v for next page) ---",
		detailEndPageFmt: "%s (page %d/%d)",
	}
}
