package tui

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/Aero123421/h1ctl/internal/audit"
	"github.com/Aero123421/h1ctl/internal/config"
	"github.com/Aero123421/h1ctl/internal/tools"
)

// fixedNow is the test clock; its zone decides how log times render.
var fixedNow = time.Date(2026, 12, 4, 19, 30, 0, 0, time.FixedZone("JST", 9*60*60))

type saveCall struct {
	cfg      config.Config
	revision uint64
}

// fakeBackend serves canned data. It fails the test when called outside a
// command, which proves Update and View never block on it.
type fakeBackend struct {
	t         *testing.T
	inCmd     bool
	loaded    config.Loaded
	account   Account
	acctErr   error
	loginErr  error
	logins    []config.Credentials
	saveErr   error
	saves     []saveCall
	recovers  []config.Config
	logouts   int
	logoutErr error
	connErr   error
	conns     int
	programs  []Program
	progErr   error
	progCall  int
	entries   []audit.Entry
	auditErr  error
	verify    audit.VerifyResult
	verifyErr error
}

func (f *fakeBackend) enter(name string) {
	f.t.Helper()
	if !f.inCmd {
		f.t.Errorf("Backend.%s called outside a tea.Cmd", name)
	}
}

func (f *fakeBackend) Load() config.Loaded { f.enter("Load"); return f.loaded }

func (f *fakeBackend) Save(cfg config.Config, rev uint64) (config.Config, error) {
	f.enter("Save")
	f.saves = append(f.saves, saveCall{cfg.Clone(), rev})
	if f.saveErr != nil {
		return config.Config{}, f.saveErr
	}
	out := cfg.Clone()
	out.Normalize()
	out.Revision = rev + 1
	return out, nil
}

func (f *fakeBackend) Recover(cfg config.Config) (config.Config, error) {
	f.enter("Recover")
	f.recovers = append(f.recovers, cfg.Clone())
	out := cfg.Clone()
	out.Revision = 9
	return out, nil
}

func (f *fakeBackend) Account() (Account, error) { f.enter("Account"); return f.account, f.acctErr }

func (f *fakeBackend) Login(_ context.Context, c config.Credentials) (Account, error) {
	f.enter("Login")
	f.logins = append(f.logins, c)
	if f.loginErr != nil {
		return Account{}, f.loginErr
	}
	f.account = Account{LoggedIn: true, Username: c.Username, Source: config.SourceKeychain}
	return f.account, nil
}

func (f *fakeBackend) Logout() error {
	f.enter("Logout")
	f.logouts++
	if f.logoutErr != nil {
		return f.logoutErr
	}
	f.account = Account{Source: config.SourceNone}
	return nil
}

func (f *fakeBackend) TestConnection(context.Context) error {
	f.enter("TestConnection")
	f.conns++
	return f.connErr
}

func (f *fakeBackend) Programs(context.Context) ([]Program, error) {
	f.enter("Programs")
	f.progCall++
	return f.programs, f.progErr
}

func (f *fakeBackend) AuditEntries(limit int) ([]audit.Entry, error) {
	f.enter("AuditEntries")
	return f.entries[:min(limit, len(f.entries))], f.auditErr
}

func (f *fakeBackend) VerifyAudit() (audit.VerifyResult, error) {
	f.enter("VerifyAudit")
	return f.verify, f.verifyErr
}

// savedConfig is the verified config most fixtures load.
func savedConfig() config.Config {
	c := config.Default()
	c.Revision = 3
	c.Programs.Allowlist = []string{"acme"}
	return c
}

func entry(seq uint64, ts, tool, program string, d audit.Decision, reason string, o audit.Outcome, exit int) audit.Entry {
	return audit.Entry{Seq: seq, Timestamp: ts, Tool: tool, Program: program, Decision: d, Reason: reason,
		Outcome: o, ExitCode: exit, DurationMS: int64(seq * 7)}
}

// newFakeBackend returns a logged-in, verified setup with a small audit log
// (newest first) and two program suggestions.
func newFakeBackend(t *testing.T) *fakeBackend {
	return &fakeBackend{
		t:       t,
		loaded:  config.Loaded{State: config.StateVerified, Config: savedConfig()},
		account: Account{LoggedIn: true, Username: "alice", Source: config.SourceKeychain},
		programs: []Program{
			{Handle: "acme", Name: "Acme Corp"},
			{Handle: "example", Name: "Example Inc"},
		},
		entries: []audit.Entry{
			entry(6, "2026-12-04T10:15:02Z", "intents.submit", "acme", audit.DecisionApprovalRequired, "ask_policy", audit.OutcomeBlocked, 3),
			entry(5, "2026-12-04T10:14:40Z", "reports.get", "acme", audit.DecisionApproved, "", audit.OutcomeOK, 0),
			entry(4, "2026-12-04T09:58:11Z", "intents.delete", "acme", audit.DecisionDeny, "denied_by_policy", audit.OutcomeBlocked, 3),
			entry(3, "2026-12-04T09:40:00Z", "scopes.list", "acme", audit.DecisionAllow, "", audit.OutcomeOK, 0),
			entry(2, "2026-12-03T22:01:30Z", "config.save", "", audit.DecisionNone, "", audit.OutcomeOK, 0),
			entry(1, "2026-12-03T22:00:00Z", "programs.list", "", audit.DecisionAllow, "", audit.OutcomeError, 5),
		},
		verify: audit.VerifyResult{OK: true, Entries: 6, Head: "abc"},
	}
}

// env is a fake environment.
type env map[string]string

func (e env) get(k string) string { return e[k] }

// unicodeEnv is a UTF-8 English terminal: borders "auto" pick Unicode.
func unicodeEnv() env { return env{"TERM": "xterm-256color", "LANG": "en_US.UTF-8"} }

// harness drives a Model like the Bubble Tea runtime does, but
// synchronously: commands queue up and run only in drain, timers never fire
// on their own, and terminal effects are recorded.
type harness struct {
	t       *testing.T
	b       *fakeBackend
	m       Model
	queue   []tea.Cmd
	timers  []tea.Msg
	effects []tea.Msg
	quit    bool
}

func newHarness(t *testing.T, b *fakeBackend, e env, w, h int) *harness {
	t.Helper()
	hs := &harness{t: t, b: b}
	m := New(Options{Backend: b, Getenv: e.get, Now: func() time.Time { return fixedNow }})
	m.after = func(_ time.Duration, msg tea.Msg) tea.Cmd {
		hs.timers = append(hs.timers, msg)
		return nil
	}
	hs.m = m
	hs.enqueue(m.Init())
	hs.send(tea.WindowSizeMsg{Width: w, Height: h})
	hs.drain()
	return hs
}

func (h *harness) enqueue(cmd tea.Cmd) {
	if cmd != nil {
		h.queue = append(h.queue, cmd)
	}
}

// send delivers msg without running the commands it returns.
func (h *harness) send(msg tea.Msg) {
	h.t.Helper()
	next, cmd := h.m.Update(msg)
	h.m = next.(Model)
	h.enqueue(cmd)
}

// drain runs queued commands, feeding their messages back, until idle.
func (h *harness) drain() {
	h.t.Helper()
	for len(h.queue) > 0 {
		cmd := h.queue[0]
		h.queue = h.queue[1:]
		h.b.inCmd = true
		msg := cmd()
		h.b.inCmd = false
		switch msg := msg.(type) {
		case nil:
		case tea.BatchMsg:
			h.queue = append(h.queue, msg...)
		case tea.QuitMsg:
			h.quit = true
		default:
			h.effects = append(h.effects, msg)
			h.send(msg)
		}
	}
}

// fire delivers every pending timer message (spinner frames, toast
// expiry), as if their time had come.
func (h *harness) fire() {
	h.t.Helper()
	timers := h.timers
	h.timers = nil
	for _, msg := range timers {
		h.send(msg)
	}
	h.drain()
}

var keyCodes = map[string]rune{
	"up": tea.KeyUp, "down": tea.KeyDown, "left": tea.KeyLeft, "right": tea.KeyRight,
	"enter": tea.KeyEnter, "esc": tea.KeyEscape, "tab": tea.KeyTab, "backspace": tea.KeyBackspace,
}

func keyMsg(k string) tea.KeyPressMsg {
	if k == "ctrl+c" {
		return tea.KeyPressMsg{Code: 'c', Mod: tea.ModCtrl}
	}
	if code, ok := keyCodes[k]; ok {
		return tea.KeyPressMsg{Code: code}
	}
	r := []rune(k)
	if len(r) != 1 {
		panic("keyMsg: unknown key " + k)
	}
	return tea.KeyPressMsg{Code: r[0], Text: k}
}

// press sends each key and runs the resulting commands.
func (h *harness) press(keys ...string) {
	h.t.Helper()
	for _, k := range keys {
		h.send(keyMsg(k))
		h.drain()
	}
}

// typeText types s one character at a time.
func (h *harness) typeText(s string) {
	h.t.Helper()
	for _, r := range s {
		h.send(tea.KeyPressMsg{Code: r, Text: string(r)})
		h.drain()
	}
}

func (h *harness) raw() string { return h.m.View().Content }

func (h *harness) screen() string { return ansi.Strip(h.raw()) }

func (h *harness) contains(want ...string) {
	h.t.Helper()
	s := h.screen()
	for _, w := range want {
		if !strings.Contains(s, w) {
			h.t.Errorf("screen lacks %q:\n%s", w, s)
		}
	}
}

func (h *harness) lacks(unwanted ...string) {
	h.t.Helper()
	s := h.screen()
	for _, w := range unwanted {
		if strings.Contains(s, w) {
			h.t.Errorf("screen unexpectedly shows %q:\n%s", w, s)
		}
	}
}

// line returns the first screen line containing s.
func (h *harness) line(s string) string {
	h.t.Helper()
	for _, l := range strings.Split(h.screen(), "\n") {
		if strings.Contains(l, s) {
			return l
		}
	}
	h.t.Fatalf("no line contains %q:\n%s", s, h.screen())
	return ""
}

// selectRow moves the Permissions cursor to the row with key (a tool ID,
// "mode" or "programs") using the move keys.
func (h *harness) selectRow(key string) {
	h.t.Helper()
	for range 2 * len(tools.All()) {
		if h.m.perms.cursor == key {
			return
		}
		h.press("down")
	}
	for range 2 * len(tools.All()) {
		if h.m.perms.cursor == key {
			return
		}
		h.press("up")
	}
	h.t.Fatalf("cannot reach row %q", key)
}

// selectSetting moves the Settings cursor to id using the move keys.
func (h *harness) selectSetting(id settingID) {
	h.t.Helper()
	for range 20 {
		if h.m.settings.cursor == id {
			return
		}
		if h.m.settings.cursor < id {
			h.press("down")
		} else {
			h.press("up")
		}
	}
	h.t.Fatalf("cannot reach setting %d", id)
}

var errBoom = errors.New("boom")

func pasteMsg(s string) tea.PasteMsg { return tea.PasteMsg{Content: s} }
