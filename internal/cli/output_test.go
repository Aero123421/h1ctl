package cli

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/Aero123421/h1ctl/internal/audit"
	"github.com/Aero123421/h1ctl/internal/config"
	"github.com/Aero123421/h1ctl/internal/tools"
)

// brokenStdout fails every write, like a full disk behind a redirect.
type brokenStdout struct{}

func (brokenStdout) Write([]byte) (int, error) {
	return 0, errors.New("write /dev/stdout: no space left on device")
}

func TestStdoutWriteFailureExitsInternal(t *testing.T) {
	h := newHarness(t)
	h.login()
	h.configure(func(c *config.Config) { c.Tools["intents.create"] = tools.Allow })
	h.stdin = `{"description":"x"}`
	var stderr bytes.Buffer
	env := h.environment([]string{"intents", "create", "--program", "acme", "--file", "-"}, nil, &stderr)
	env.Stdout = brokenStdout{}
	if code := Run(context.Background(), env); code != ExitInternal {
		t.Fatalf("exit %d, want %d when stdout cannot be written", code, ExitInternal)
	}
	if !strings.Contains(stderr.String(), "could not write the result to stdout") {
		t.Errorf("stderr must say the result was lost: %q", stderr.String())
	}
	var posts int
	for _, q := range h.reqs() {
		if q.Method == "POST" {
			posts++
		}
	}
	if posts != 1 {
		t.Errorf("the mutation was sent %d times, want exactly once (never retried)", posts)
	}
	if e := h.auditEntries()[0]; e.Tool != "intents.create" || e.Outcome != audit.OutcomeOK {
		t.Errorf("the completed call must still be audited as ok: %+v", e)
	}

	for _, args := range [][]string{{"version"}, {"tools"}, {"--help"}, {"guide"}} {
		stderr.Reset()
		env := h.environment(args, nil, &stderr)
		env.Stdout = brokenStdout{}
		if code := Run(context.Background(), env); code != ExitInternal {
			t.Errorf("%v: exit %d with a broken stdout, want %d", args, code, ExitInternal)
		}
	}
}

func TestErrorDetailsAreMarkedUntrusted(t *testing.T) {
	h := newHarness(t)
	h.login()
	r := h.run("programs", "get", "--program", "missing")
	wantCode(t, r, ExitAPI, codeNotFound)
	m, _ := r.env["meta"].(map[string]any)
	if m["untrusted"] != true || m["notice"] != untrustedNotice || m["truncated"] != false {
		t.Errorf("an error with HackerOne details must carry meta.untrusted: %s", r.stdout)
	}

	long := strings.Repeat("A", 3000)
	h.route("GET", "/v1/hackers/programs", jsonRoute(422, `{"errors":[{"status":422,"detail":"`+long+`"}]}`))
	r = h.run("programs", "list")
	if m, _ := r.env["meta"].(map[string]any); m["untrusted"] != true || m["truncated"] != true {
		t.Errorf("a truncated detail must set meta.truncated: %s", r.stdout)
	}

	r = h.run("programs", "get")
	wantCode(t, r, ExitUsage, codeUsage)
	if _, ok := r.env["meta"]; ok {
		t.Errorf("an error without third-party text must not carry meta: %s", r.stdout)
	}
}

func TestConfigNeedsAnInteractiveSession(t *testing.T) {
	h := newHarness(t)
	h.tuiTerminal = true  // stdin and stdout are terminals...
	h.interactive = false // ...but CI, H1CTL_NO_PROMPT or a background job
	r := h.run("config")
	wantCode(t, r, ExitPolicy, codeInteractiveRequired)
	r = h.run()
	if r.code != ExitOK || !strings.Contains(r.stdout, "Usage:") {
		t.Errorf("bare h1ctl outside an interactive session must print help: %d %q", r.code, r.stdout)
	}
	if len(h.tuiRuns) != 0 {
		t.Fatalf("the TUI started %d times without an interactive session", len(h.tuiRuns))
	}
}

func TestConfigSummaryIsSanitized(t *testing.T) {
	h := newHarness(t)
	h.tuiTerminal, h.interactive = true, true
	h.tuiSummary = "Saved 1 change: constraints.allowed_attach_dirs +ev\x1b]0;pwned\x07\x1b[2J" +
		string(rune(0x202E)) + "fdp.exe" + string(rune(0xE0041))
	r := h.run("config")
	if r.code != ExitOK {
		t.Fatalf("exit %d: %s", r.code, r.stderr)
	}
	for _, bad := range []rune{0x1b, 0x07, 0x202E, 0xE0041} {
		if strings.ContainsRune(r.stdout, bad) {
			t.Errorf("summary printed raw U+%04X: %q", bad, r.stdout)
		}
	}
	if !strings.Contains(r.stdout, `\u{001B}]0;pwned\u{0007}`) || !strings.Contains(r.stdout, `\u{202E}fdp.exe`) {
		t.Errorf("summary must keep payloads visible as escapes: %q", r.stdout)
	}
}
