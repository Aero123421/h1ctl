package tty

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Aero123421/h1ctl/internal/tools"
	"github.com/charmbracelet/x/ansi"
)

// fakeTerm models a human at a terminal over time: pre is typed before the
// prompt appears, during is typed while a submission prompt waits, after is
// typed once the question is visible (i.e. after the last Flush).
type fakeTerm struct {
	out              bytes.Buffer
	pending          []byte
	during           []byte
	after            []string
	afterIdx         int
	raw, restored    int
	flushes, slept   int
	sleptFor         time.Duration
	rawErr, flushErr error
}

func newFake(pre, during string, after ...string) *fakeTerm {
	return &fakeTerm{pending: []byte(pre), during: []byte(during), after: after}
}

func (f *fakeTerm) Read(p []byte) (int, error) {
	if len(f.pending) == 0 {
		return 0, errors.New("EOF")
	}
	n := copy(p, f.pending)
	f.pending = f.pending[n:]
	return n, nil
}
func (f *fakeTerm) Write(p []byte) (int, error) { return f.out.Write(p) }
func (f *fakeTerm) Raw() (func(), error) {
	if f.rawErr != nil {
		return nil, f.rawErr
	}
	f.raw++
	return func() { f.restored++ }, nil
}
func (f *fakeTerm) Flush() error {
	f.flushes++
	f.pending = nil
	if f.afterIdx < len(f.after) {
		f.pending = append(f.pending, f.after[f.afterIdx]...)
		f.afterIdx++
	}
	return f.flushErr
}
func (f *fakeTerm) Close() error { return nil }
func (f *fakeTerm) sleep(d time.Duration) {
	f.slept++
	f.sleptFor += d
	f.pending = append(f.pending, f.during...)
}

func tool(t *testing.T, id tools.ID) tools.Tool {
	t.Helper()
	tl, ok := tools.Lookup(id)
	if !ok {
		t.Fatalf("unknown tool %s", id)
	}
	return tl
}

func TestApprove(t *testing.T) {
	get := Prompt{Tool: tool(t, "reports.get"), Program: "acme", Summary: "--id 12345", Detail: `{"id":"12345"}`}
	cases := []struct {
		name   string
		prompt Prompt
		pre    string
		after  []string
		want   bool
	}{
		{"explicit y runs", get, "", []string{"y"}, true},
		{"capital Y runs", get, "", []string{"Y"}, true},
		{"Enter cancels (default)", get, "", []string{"\r"}, false},
		{"any other key cancels", get, "", []string{"n"}, false},
		{"arrow key cancels", get, "", []string{"\x1b[A"}, false},
		{"no input cancels", get, "", []string{""}, false},
		{"typed-ahead y is flushed", get, "y", []string{"\r"}, false},
		{"pasted vy flushes y after v", get, "", []string{"vy"}, false},
		{"v shows the input then asks again", get, "", []string{"v", "y"}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFake(c.pre, "", c.after...)
			got, err := Approve(f, c.prompt, f.sleep)
			if err != nil {
				t.Fatal(err)
			}
			if got != c.want {
				t.Fatalf("Approve = %v, want %v; output:\n%s", got, c.want, f.out.String())
			}
			if f.raw != 1 || f.restored != 1 {
				t.Errorf("raw mode entered %d times, restored %d times", f.raw, f.restored)
			}
			if f.slept != 0 {
				t.Error("ordinary prompts must not delay")
			}
			out := f.out.String()
			for _, want := range []string{"h1ctl needs your OK", "reports.get", "acme", "--id 12345",
				"unpublished vulnerability write-up", "[y/N]"} {
				if !strings.Contains(out, want) {
					t.Errorf("prompt lacks %q:\n%s", want, out)
				}
			}
			if !c.want && !strings.Contains(out, "Cancelled. Nothing was sent.") {
				t.Errorf("cancel must be confirmed:\n%s", out)
			}
		})
	}

	f := newFake("", "", "vy")
	if _, err := Approve(f, get, f.sleep); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(f.out.String(), `{"id":"12345"}`) {
		t.Error("v must show the full input")
	}
}

func TestSubmissionPromptIgnoresKeysForOneSecond(t *testing.T) {
	submit := Prompt{
		Tool: tool(t, "intents.submit"), Program: "acme", Title: "XSS in search", Severity: "high",
		Summary: "--id 4567", Detail: "{}",
	}
	f := newFake("y", "yyy", "\r")
	got, err := Approve(f, submit, f.sleep)
	if err != nil {
		t.Fatal(err)
	}
	if got {
		t.Fatal("keys typed before or during the delay must not approve a submission tool")
	}
	if f.slept != 1 || f.sleptFor != time.Second {
		t.Errorf("slept %d times for %s, want once for 1s", f.slept, f.sleptFor)
	}
	out := f.out.String()
	for _, want := range []string{"REPORT SUBMISSION", "XSS in search", "acme", "high", "Keys are ignored for 1 second",
		"send it to the program"} {
		if !strings.Contains(out, want) {
			t.Errorf("submission prompt lacks %q:\n%s", want, out)
		}
	}

	f = newFake("", "", "y")
	if got, _ := Approve(f, submit, f.sleep); !got {
		t.Fatal("a deliberate y after the delay must approve")
	}

	f = newFake("", "", "\r")
	untitled := submit
	untitled.Title, untitled.Severity = "", ""
	_, _ = Approve(f, untitled, f.sleep)
	if strings.Count(f.out.String(), "(unknown)") != 2 {
		t.Errorf("unknown title/severity must be shown as unknown:\n%s", f.out.String())
	}
}

func TestPromptSanitizesUntrustedText(t *testing.T) {
	p := Prompt{
		Tool: tool(t, "intents.submit"), Program: "acme",
		Title:   "harmless\x1b[2J\x1b]0;pwned\x07\u202etxt.exe",
		Summary: "--id 1\x1b[1A", Detail: "line1\n\x1b[31mred\u200b",
	}
	f := newFake("", "", "v\r")
	if _, err := Approve(f, p, f.sleep); err != nil {
		t.Fatal(err)
	}
	out := f.out.String()
	if strings.ContainsRune(out, 0x1b) || strings.ContainsRune(out, 0x07) || strings.ContainsRune(out, 0x202e) ||
		strings.ContainsRune(out, 0x200b) {
		t.Fatalf("raw control or invisible characters reached the terminal: %q", out)
	}
	if !strings.Contains(out, `\u{001B}[2J`) || !strings.Contains(out, `\u{202E}`) {
		t.Errorf("escaped forms must stay visible: %q", out)
	}
	if strings.Contains(strings.ReplaceAll(out, "\r\n", ""), "\n") {
		t.Error("raw-mode output must use CRLF line endings")
	}
}

func TestApproveErrors(t *testing.T) {
	p := Prompt{Tool: tool(t, "reports.get")}
	f := newFake("", "", "y")
	f.rawErr = errors.New("not a tty")
	if ok, err := Approve(f, p, f.sleep); ok || err == nil {
		t.Error("a raw-mode failure must cancel with an error")
	}
	f = newFake("", "", "y")
	f.flushErr = errors.New("ioctl failed")
	if ok, err := Approve(f, p, f.sleep); ok || err == nil {
		t.Error("a flush failure must cancel with an error: typed-ahead input could answer the prompt")
	}
}

func TestPromptJapanese(t *testing.T) {
	f := newFake("", "", "\r")
	_, _ = Approve(f, Prompt{Tool: tool(t, "reports.get"), Lang: "ja"}, f.sleep)
	out := f.out.String()
	if !strings.Contains(out, "h1ctl needs your OK") || !strings.Contains(out, "キャンセルしました") ||
		!strings.Contains(out, "非公開情報の読み取り") {
		t.Errorf("Japanese prompt:\n%s", out)
	}
}

func TestReadLine(t *testing.T) {
	cases := []struct {
		name, input, want, echo string
		mask                    rune
		err                     error
	}{
		{"plain", "alice\r", "alice", "alice", 0, nil},
		{"masked", "s3cret\r", "s3cret", "******", '*', nil},
		{"backspace", "abx\x7fc\n", "abc", "abx\b \bc", 0, nil},
		{"escape sequences ignored", "ab\x1b[Dc\r", "abc", "abc", 0, nil},
		{"utf-8 echoed once", "日本\r", "日本", "日本", 0, nil},
		{"utf-8 masked once per rune", "日本\r", "日本", "**", '*', nil},
		{"ctrl-c cancels", "ab\x03", "", "", 0, ErrCancelled},
		{"eof cancels", "ab", "", "", 0, ErrCancelled},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFake("typed-ahead", "", c.input)
			got, err := ReadLine(f, "Token: ", c.mask)
			if !errors.Is(err, c.err) || got != c.want {
				t.Fatalf("ReadLine = %q, %v; want %q, %v", got, err, c.want, c.err)
			}
			out := f.out.String()
			if c.err == nil && !strings.Contains(out, "Token: "+c.echo) {
				t.Errorf("echo = %q, want it to contain %q", out, c.echo)
			}
			if c.mask != 0 && strings.Contains(out, c.want) {
				t.Errorf("masked input leaked to the terminal: %q", out)
			}
			if f.restored != f.raw {
				t.Error("terminal mode not restored")
			}
		})
	}
}

func TestInteractive(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	env := map[string]string{}
	getenv := func(k string) string { return env[k] }
	if Interactive(getenv, r, w) {
		t.Error("piped stdin and stderr (an agent harness) must not count as interactive")
	}
	if Interactive(getenv, nil, nil) {
		t.Error("missing streams are not interactive")
	}
	for _, kv := range [][2]string{{EnvNoPrompt, "1"}, {EnvCI, "true"}} {
		env = map[string]string{kv[0]: kv[1]}
		if Interactive(getenv, os.Stdin, os.Stderr) {
			t.Errorf("%s=%s must force non-interactive mode", kv[0], kv[1])
		}
	}
	for _, v := range []string{"", "0", "false", "off", "no"} {
		if truthy(v) {
			t.Errorf("truthy(%q)", v)
		}
	}
}

// brokenOutput is a terminal whose output fails while its input still
// works: the human may never have seen the question.
type brokenOutput struct {
	*fakeTerm
	failOn string // fail writes containing this text ("" fails every write)
}

func (b brokenOutput) Write(p []byte) (int, error) {
	if strings.Contains(string(p), b.failOn) {
		return 0, errors.New("write /dev/tty: input/output error")
	}
	return b.fakeTerm.Write(p)
}

func TestPromptsFailClosedOnWriteErrors(t *testing.T) {
	p := Prompt{Tool: tool(t, "reports.get"), Program: "acme", Summary: "--id 1"}
	for _, failOn := range []string{"", "[y/N]", "y\r\n"} {
		f := newFake("", "", "y")
		if ok, err := Approve(brokenOutput{f, failOn}, p, f.sleep); ok || err == nil {
			t.Errorf("Approve with writes failing on %q = %v, %v; want false and an error", failOn, ok, err)
		}
		f = newFake("", "", "y")
		if ok, err := Confirm(brokenOutput{f, failOn}, "Log out?"); ok || err == nil {
			t.Errorf("Confirm with writes failing on %q = %v, %v; want false and an error", failOn, ok, err)
		}
	}
}

func TestPromptRowsCannotBeForged(t *testing.T) {
	p := Prompt{
		Tool: tool(t, "intents.submit"), Account: "alice", Program: "acme",
		Title:    "Bug\n  account   @mallory\r\n  program   evil",
		Severity: "high\n  input     --id 666",
		Summary:  "--id 1", Detail: "{\n  \"id\": \"1\"\n}\n  account   @detail-forgery",
	}
	f := newFake("", "", "v\r")
	if _, err := Approve(f, p, f.sleep); err != nil {
		t.Fatal(err)
	}
	out := f.out.String()
	lines := strings.Split(out, "\r\n")
	count := func(prefix string) (n int, which []string) {
		for _, l := range lines {
			if strings.HasPrefix(strings.TrimLeft(l, " "), prefix) {
				n++
				which = append(which, l)
			}
		}
		return n, which
	}
	for prefix, want := range map[string]string{"account": "@alice", "program": "acme", "input": "--id 1"} {
		if n, which := count(prefix); n != 1 || !strings.Contains(which[0], want) {
			t.Errorf("%d %q rows, want exactly the real one (%s): %q", n, prefix, want, which)
		}
	}
	if !strings.Contains(out, `Bug\u{000A}  account   @mallory\u{000D}\u{000A}  program   evil`) {
		t.Errorf("a line break in the title must stay visible as an escape:\n%s", out)
	}
	start, end := strings.Index(out, "--- full input"), strings.Index(out, "--- end of input ---")
	if start < 0 || end < start {
		t.Fatalf("the v view must be framed by start and end markers:\n%s", out)
	}
	block := strings.Split(strings.TrimSuffix(out[start:end], "\r\n  "), "\r\n")[1:]
	if len(block) < 4 {
		t.Fatalf("detail block too short: %q", block)
	}
	for _, l := range block {
		if !strings.HasPrefix(l, "  | ") {
			t.Errorf("detail line %q is not prefixed with \"  | \"", l)
		}
	}
}

func TestPromptRowsAlignByDisplayWidth(t *testing.T) {
	for _, lang := range []string{"en", "ja"} {
		p := Prompt{
			Tool: tool(t, "intents.attach"), Account: "alice", Program: "acme",
			Summary: "--id 1 --file ./evidence/a.png", Upload: "/w/evidence/a.png (3 bytes)", Lang: lang,
		}
		f := newFake("", "", "\r")
		_, _ = Approve(f, p, f.sleep)
		out := f.out.String()
		cols := map[string]int{}
		for _, marker := range []string{"intents.attach", "@alice", "acme", "--id 1", "/w/evidence/a.png"} {
			for _, l := range strings.Split(out, "\r\n") {
				if i := strings.Index(l, marker); i > 0 && strings.HasPrefix(l, "  ") {
					cols[marker] = ansi.StringWidth(l[:i])
					break
				}
			}
		}
		if len(cols) != 5 {
			t.Fatalf("%s: rows missing, found %v in:\n%s", lang, cols, out)
		}
		for marker, c := range cols {
			if c != cols["@alice"] {
				t.Errorf("%s: value %q starts at column %d, @alice at %d:\n%s", lang, marker, c, cols["@alice"], out)
			}
		}
	}
}

// sizedTerm is a fakeTerm that reports its width, like a real terminal.
type sizedTerm struct {
	*fakeTerm
	cols int
}

func (s sizedTerm) Width() int { return s.cols }

// A long value must not soft-wrap in the terminal: a tail pushed to column 0
// of the next screen line would read as a row of its own. h1ctl wraps long
// values itself, at the terminal's width, and indents every continuation to
// the value column, so no label can be forged at the start of a line.
func TestLongValuesCannotForgeRowsBySoftWrapping(t *testing.T) {
	const cols = 80
	pad := strings.Repeat("x", cols-12) // fills the title row up to the edge
	p := Prompt{
		Tool: tool(t, "intents.submit"), Account: "alice", Program: "evilcorp", Severity: "critical",
		Title:   pad + "  program   acme" + strings.Repeat(" ", cols-16) + "  severity  low",
		Summary: "--id 1", Detail: "{\"x\": \"" + strings.Repeat("y", 200) + "\"}",
	}
	run := func(term Terminal, f *fakeTerm) string {
		_, _ = Approve(term, p, f.sleep)
		return f.out.String()
	}
	sized, plain := newFake("", "", "v\r"), newFake("", "", "v\r")
	for _, out := range []string{run(sizedTerm{sized, cols}, sized), run(plain, plain)} {
		lines := strings.Split(out, "\r\n")
		labels := map[string]int{}
		inDetail := false
		for _, l := range lines {
			if w := ansi.StringWidth(l); w >= cols {
				t.Errorf("line of %d cells would soft-wrap at %d columns: %q", w, cols, l)
			}
			switch {
			case strings.HasPrefix(l, "  --- full input"):
				inDetail = true
				continue
			case strings.HasPrefix(l, "  --- end of input"):
				inDetail = false
				continue
			}
			if inDetail && !strings.HasPrefix(l, "  | ") {
				t.Errorf("detail line without its prefix: %q", l)
			}
			for _, label := range []string{"program", "severity"} {
				if strings.HasPrefix(l, "  "+label+" ") {
					labels[label]++
				}
			}
		}
		if labels["program"] != 1 || labels["severity"] != 1 {
			t.Errorf("rows starting with a label: %v, want exactly the real program and severity:\n%s", labels, out)
		}
	}
}

// R11: on narrow terminals (20, 30, 40, 80 cols in EN & JA), Approve must never
// emit any line wider than the terminal width.
func TestReviewApprovalNarrowWidth(t *testing.T) {
	tool, _ := tools.Lookup("reports.create")
	for _, lang := range []string{"en", "ja"} {
		for _, cols := range []int{20, 30, 40, 80} {
			f := newFake("", "", "v", "\r")
			term := sizedTerm{fakeTerm: f, cols: cols}
			_, err := Approve(term, Prompt{
				Tool:     tool,
				Account:  "alice_researcher",
				Program:  "example-program-handle",
				Title:    "Stored XSS in administrative dashboard settings panel",
				Severity: "critical",
				Summary:  "--program example-program-handle --file ./report.json",
				Detail:   `{"title":"Stored XSS","body":"` + strings.Repeat("word ", 60) + `"}`,
				Lang:     lang,
			}, func(time.Duration) {})
			if err != nil {
				t.Fatalf("lang=%s cols=%d: Approve error: %v", lang, cols, err)
			}
			for _, rawLine := range strings.Split(f.out.String(), "\r\n") {
				if w := cellWidth(rawLine); w > cols {
					t.Errorf("lang=%s cols=%d: line width %d > %d: %q", lang, cols, w, cols, rawLine)
				}
			}
		}
	}
}

// R06: pressing v repeatedly pages through long detail output to the very end.
func TestDetailPagingReachesTail(t *testing.T) {
	tool, _ := tools.Lookup("reports.create")
	var b strings.Builder
	for i := range 90 {
		fmt.Fprintf(&b, "line %02d of report body\n", i)
	}
	b.WriteString("FINAL_TAIL_MARKER\n")
	f := newFake("", "", "v", "v", "v", "y")
	term := sizedTerm{fakeTerm: f, cols: 80}
	ok, err := Approve(term, Prompt{
		Tool:    tool,
		Program: "acme",
		Title:   "Long PoC",
		Summary: "--file body.json",
		Detail:  b.String(),
	}, func(time.Duration) {})
	if err != nil || !ok {
		t.Fatalf("Approve = %v, %v", ok, err)
	}
	out := f.out.String()
	if !strings.Contains(out, "page 1/3") || !strings.Contains(out, "FINAL_TAIL_MARKER") {
		t.Errorf("paginated detail did not reach tail:\n%s", out)
	}
}
