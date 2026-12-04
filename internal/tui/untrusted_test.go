package tui

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"unicode"

	"github.com/charmbracelet/x/ansi"

	"github.com/Aero123421/h1ctl/internal/audit"
	"github.com/Aero123421/h1ctl/internal/config"
)

// Text from outside the TUI (a tampered config file, the audit log, errors
// and names from the Backend) must never reprogram the terminal or forge
// what the human reads: each control, bidi, tag or invisible rune shows as
// a visible escape instead.

// payload is hostile text an untrusted source can hold.
type payload struct {
	name, raw string
	// shown is the visible escape of raw's first dangerous rune. Payloads
	// start with it, so it shows even where a narrow column clips the rest.
	shown string
}

// esc is the visible escape of the code point with the given hex digits.
func esc(hex string) string { return string('\\') + "u{" + hex + "}" }

// forgedRow tries to start a screen line of its own that reads like a
// setting.
const forgedRow = "x\n  mode   stopped"

var payloads = []payload{
	{"csi", "\x1b[31mred", esc("001B") + "[31mred"},
	{"osc", "\x1b]0;pwned\x07", esc("001B") + "]0;pwned"},
	{"forged row", forgedRow, "x" + esc("000A")},
	{"cr", "\rspoof", esc("000D") + "spoof"},
	{"bidi override", string(rune(0x202E)) + "fdp.exe", esc("202E") + "fdp.exe"},
	{"tag", string(rune(0xE0041)) + "tag", esc("E0041") + "tag"},
	{"invisible letter", string(rune(0x3164)) + "pad", esc("3164") + "pad"},
}

// hidden reports a rune that reprograms the terminal or hides text: a
// control, a format rune (bidi, zero width, tags) or an invisible letter.
func hidden(r rune) bool {
	return unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Other_Default_Ignorable_Code_Point)
}

// themeSGR removes the only escape sequences a NO_COLOR screen may hold:
// the theme's bold, faint and reverse. An injected CSI stays behind.
var themeSGR = strings.NewReplacer("\x1b[1;7m", "", "\x1b[1m", "", "\x1b[2m", "", "\x1b[m", "")

func noColorEnv() env {
	e := unicodeEnv()
	e["NO_COLOR"] = "1"
	return e
}

// checkEscaped asserts that a NO_COLOR screen shows p only escaped.
func checkEscaped(t *testing.T, raw string, p payload) {
	t.Helper()
	for _, r := range themeSGR.Replace(raw) {
		if r != '\n' && hidden(r) {
			t.Errorf("raw %U reached the terminal", r)
			break
		}
	}
	screen := ansi.Strip(raw)
	if !strings.Contains(screen, p.shown) {
		t.Errorf("screen lacks the escaped payload %q:\n%s", p.shown, screen)
	}
	for _, line := range strings.Split(screen, "\n") {
		if strings.Contains(line, "mode   stopped") && !strings.Contains(line, "x"+esc("000A")+"  mode   stopped") {
			t.Errorf("forged row on a line of its own: %q", line)
		}
	}
}

// hostileConfig loads a tampered config whose free-text fields hold p. The
// TUI shows that file during recovery even though it fails validation.
func hostileConfig(b *fakeBackend, p string) {
	c := config.Default()
	c.Programs.Allowlist = []string{p}
	c.Constraints.AllowedAttachDirs = []string{p}
	c.Network.ProxyURL = p
	b.loaded = config.Loaded{State: config.StateTampered, Config: config.Default(), Unverified: &c,
		Problem: "signature mismatch"}
	b.programs = []Program{{Handle: "acme", Name: p}}
}

// hostileLog puts p in every text field of the audit log.
func hostileLog(b *fakeBackend, p string) {
	b.entries = []audit.Entry{
		entry(2, "2026-12-04T10:15:02Z", p, p, audit.DecisionDeny, p, audit.Outcome(p), 3),
		entry(1, "2026-12-04T10:14:40Z", "reports.get", "acme", audit.Decision(p), "", audit.OutcomeOK, 0),
	}
	b.verify = audit.VerifyResult{Entries: 2, BrokenAt: 2, Problem: p}
}

var hostileScenarios = []struct {
	name  string
	setup func(b *fakeBackend, p string)
	drive func(h *harness)
}{
	{"tamper reason", func(b *fakeBackend, p string) {
		b.loaded = config.Loaded{State: config.StateTampered, Config: config.Default(), Problem: p}
	}, nil},
	{"tamper review", hostileConfig, func(h *harness) { h.press("s") }},
	{"review of removed values", func(b *fakeBackend, p string) {
		b.loaded.Config.Constraints.AllowedAttachDirs = []string{p}
		b.loaded.Config.Network.ProxyURL = p
	}, func(h *harness) {
		h.m.stage("", func(c *config.Config) {
			c.Constraints.AllowedAttachDirs = nil
			c.Network.ProxyURL = ""
		})
		h.press("s")
	}},
	{"permission panel", hostileConfig, func(h *harness) { h.selectRow(rowKeyPrograms) }},
	{"permission panel values", func(b *fakeBackend, p string) {
		c := config.Default()
		c.Mode = config.Mode(p)
		b.loaded = config.Loaded{State: config.StateUnverifiable, Config: config.Default(), Unverified: &c}
	}, nil}, // the cursor starts on the mode row: saved and staged are p
	{"settings values", hostileConfig, func(h *harness) { h.press("3") }},
	{"attach dirs editor", hostileConfig, func(h *harness) {
		h.press("3")
		h.selectSetting(setAttachDirs)
		h.press("enter")
	}},
	{"allowlist editor", hostileConfig, func(h *harness) {
		h.selectRow(rowKeyPrograms)
		h.press("enter")
	}},
	{"undo toast", hostileConfig, func(h *harness) {
		h.press("3")
		h.selectSetting(setAttachDirs)
		h.press("enter", "enter", "esc", "u") // remove the dir, close, undo
	}},
	{"audit log", hostileLog, func(h *harness) { h.press("2") }},
	{"audit jump toast", hostileLog, func(h *harness) { h.press("2", "enter") }},
	{"audit errors", func(b *fakeBackend, p string) {
		b.auditErr, b.verifyErr = errors.New(p), errors.New(p)
	}, func(h *harness) { h.press("2") }},
	{"username", func(b *fakeBackend, p string) { b.account.Username = p }, nil},
	{"username in settings", func(b *fakeBackend, p string) { b.account.Username = p }, func(h *harness) { h.press("3") }},
	{"logout", func(b *fakeBackend, p string) {
		b.account.Username, b.logoutErr = p, errors.New(p)
	}, func(h *harness) {
		h.press("3")
		h.selectSetting(setLogout)
		h.press("enter", "y")
	}},
	{"account error", func(b *fakeBackend, p string) { b.acctErr = errors.New(p) }, func(h *harness) { h.press("3") }},
	{"save error", func(b *fakeBackend, p string) { b.saveErr = errors.New(p) }, func(h *harness) { h.press("right", "s", "enter") }},
	{"connection error", func(b *fakeBackend, p string) { b.connErr = errors.New(p) }, func(h *harness) {
		h.press("3")
		h.selectSetting(setTest)
		h.press("enter")
	}},
	{"login error", func(b *fakeBackend, p string) { b.loginErr = errors.New(p) }, func(h *harness) {
		h.press("3", "enter")
		typeCredentials(h)
		h.press("enter")
	}},
	{"suggestion error", func(b *fakeBackend, p string) { b.progErr = errors.New(p) }, func(h *harness) {
		h.selectRow(rowKeyPrograms)
		h.press("enter")
	}},
	{"wizard account", func(b *fakeBackend, p string) {
		firstRun(b)
		b.account = Account{LoggedIn: true, Username: p, Source: config.SourceKeychain}
	}, nil},
	{"wizard save error", func(b *fakeBackend, p string) {
		firstRun(b)
		b.account = Account{LoggedIn: true, Username: "alice", Source: config.SourceKeychain}
		b.saveErr = errors.New(p)
	}, func(h *harness) { h.press("enter", "enter") }},
}

func TestUntrustedTextIsEscapedOnScreen(t *testing.T) {
	for _, s := range hostileScenarios {
		for _, p := range payloads {
			t.Run(s.name+"/"+p.name, func(t *testing.T) {
				b := newFakeBackend(t)
				s.setup(b, p.raw)
				h := newHarness(t, b, noColorEnv(), 120, 40)
				if s.drive != nil {
					s.drive(h)
				}
				checkEscaped(t, h.raw(), p)
			})
		}
	}
}

// Escaping is for display only: toggling and re-signing keep the file's
// exact text, while the summary printed after exit is as safe as the
// screen.
func TestUntrustedValuesSaveRawAndSummaryIsEscaped(t *testing.T) {
	for _, p := range payloads {
		t.Run(p.name, func(t *testing.T) {
			b := newFakeBackend(t)
			hostileConfig(b, p.raw)
			h := newHarness(t, b, noColorEnv(), 120, 40)
			h.press("3")
			h.selectSetting(setAttachDirs)
			h.press("enter", "enter", "enter", "esc") // remove the dir and add it back
			h.press("s", "y")
			if len(b.recovers) != 1 {
				t.Fatalf("re-signed %d times, want 1", len(b.recovers))
			}
			got := b.recovers[0]
			if !slices.Equal(got.Constraints.AllowedAttachDirs, []string{p.raw}) || got.Network.ProxyURL != p.raw {
				t.Errorf("re-signed dirs %q and proxy %q, want the raw %q", got.Constraints.AllowedAttachDirs, got.Network.ProxyURL, p.raw)
			}
			summary := h.m.summary()
			if i := strings.IndexFunc(summary, hidden); i >= 0 {
				t.Errorf("summary carries raw %U: %q", []rune(summary[i:])[0], summary)
			}
			if !strings.Contains(summary, p.shown) {
				t.Errorf("summary %q lacks the escaped payload %q", summary, p.shown)
			}
		})
	}
}

// The proxy editor starts from the URL in the file, so an invisible letter
// there must show in the field.
func TestProxyEditorShowsInvisibleLetters(t *testing.T) {
	b := newFakeBackend(t)
	b.loaded.Config.Network.ProxyURL = "http://proxy" + string(rune(0x3164)) + ".example:8080"
	h := newHarness(t, b, noColorEnv(), 120, 40)
	h.press("3")
	h.selectSetting(setProxy)
	h.press("enter")
	checkEscaped(t, h.raw(), payload{shown: "http://proxy" + esc("3164") + ".example:8080"})
}

// The text fields drop controls, but an invisible letter survives them, so
// each message that quotes a field's text must show it escaped.
func TestPastedInvisibleLettersShowEscaped(t *testing.T) {
	pasted := "evil" + string(rune(0x3164)) + "://x"
	for _, tc := range []struct {
		name  string
		drive func(h *harness)
	}{
		{"allowlist problem", func(h *harness) {
			h.selectRow(rowKeyPrograms)
			h.press("enter")
			h.send(pasteMsg(pasted))
		}},
		{"attachment dir to add", func(h *harness) {
			h.press("3")
			h.selectSetting(setAttachDirs)
			h.press("enter")
			h.send(pasteMsg(pasted))
		}},
		{"filter with no match", func(h *harness) {
			h.press("/")
			h.send(pasteMsg(pasted))
		}},
		{"proxy problem", func(h *harness) {
			h.press("3")
			h.selectSetting(setProxy)
			h.press("enter")
			h.send(pasteMsg(pasted))
			h.press("enter")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, newFakeBackend(t), noColorEnv(), 120, 40)
			tc.drive(h)
			checkEscaped(t, h.raw(), payload{shown: "evil" + esc("3164") + "://x"})
		})
	}
}
