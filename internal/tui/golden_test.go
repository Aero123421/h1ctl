package tui

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"
	"github.com/mattn/go-runewidth"

	"github.com/Aero123421/h1ctl/internal/config"
)

var update = flag.Bool("update", false, "rewrite the golden files in testdata/")

// variant is one terminal setup of the snapshot matrix.
type variant struct {
	name    string
	w, h    int
	env     env
	display func(*config.Display)
	// ascii variants must not emit a single ambiguous-width rune.
	ascii   bool
	noColor bool
}

var variants = []variant{
	{name: "80x24", w: 80, h: 24, env: unicodeEnv()},
	{name: "120x40", w: 120, h: 40, env: unicodeEnv()},
	// A Japanese UTF-8 terminal gets the Unicode glyphs like any other.
	{
		name: "80x24_ja", w: 80, h: 24,
		env:     env{"TERM": "xterm-256color", "LANG": "ja_JP.UTF-8"},
		display: func(d *config.Display) { d.Language = config.LangJA },
	},
	{
		name: "80x24_ascii", w: 80, h: 24, env: unicodeEnv(), ascii: true,
		display: func(d *config.Display) { d.Borders = config.BordersASCII },
	},
	{name: "80x24_nocolor", w: 80, h: 24, env: env{"TERM": "xterm-256color", "LANG": "en_US.UTF-8", "NO_COLOR": "1"}, noColor: true},
}

// scenario drives the TUI to one screen.
type scenario struct {
	name  string
	setup func(b *fakeBackend)
	drive func(h *harness)
	// golden lists the variants with a golden file.
	golden []string
}

var (
	allVariants = []string{"80x24", "120x40", "80x24_ja", "80x24_ascii", "80x24_nocolor"}
	baseGolden  = []string{"80x24", "80x24_ja"}
)

func firstRun(b *fakeBackend) {
	b.loaded = config.Loaded{State: config.StateFirstRun, Config: config.Default()}
	b.account = Account{Source: config.SourceNone}
}

func typeCredentials(h *harness) {
	h.typeText("alice_h1")
	h.press("tab")
	h.send(pasteMsg("0123456789abcdefWXYZ"))
}

var scenarios = []scenario{
	{name: "permissions", golden: allVariants},
	{name: "permissions_filter", drive: func(h *harness) { h.press("/"); h.typeText("intents") }, golden: append(baseGolden, "80x24_ascii")},
	{name: "permissions_changed", drive: func(h *harness) {
		h.selectRow("reports.get")
		h.press("left")
		h.selectRow("intents.create")
		h.press("right")
	}, golden: append(baseGolden, "120x40", "80x24_nocolor")},
	{name: "log", drive: func(h *harness) { h.press("2") }, golden: append(baseGolden, "120x40", "80x24_nocolor")},
	{name: "log_blocked", drive: func(h *harness) { h.press("2", "f") }, golden: baseGolden},
	{name: "settings", drive: func(h *harness) { h.press("3") }, golden: append(baseGolden, "120x40", "80x24_ascii")},
	{name: "help", drive: func(h *harness) { h.press("?") }, golden: append(baseGolden, "80x24_ascii", "80x24_nocolor")},
	{name: "presets", drive: func(h *harness) { h.press("p") }, golden: append(baseGolden, "80x24_ascii")},
	{name: "review_looser", drive: func(h *harness) {
		h.selectRow("reports.get")
		h.press("left")
		h.selectRow("payments.payouts")
		h.press("right", "s")
	}, golden: append(baseGolden, "120x40", "80x24_ascii")},
	{name: "review_stricter", drive: func(h *harness) {
		h.selectRow("programs.list")
		h.press("right", "s")
	}, golden: baseGolden},
	{name: "quit", drive: func(h *harness) {
		h.selectRow("programs.list")
		h.press("right", "q")
	}, golden: append(baseGolden, "80x24_nocolor")},
	{name: "allowlist", drive: func(h *harness) {
		h.selectRow(rowKeyPrograms)
		h.press("enter")
	}, golden: append(baseGolden, "120x40")},
	{name: "attach_dirs", drive: func(h *harness) {
		h.press("3")
		h.selectSetting(setAttachDirs)
		h.press("enter")
		h.typeText("./poc")
	}, golden: baseGolden},
	{name: "proxy", drive: func(h *harness) {
		h.press("3")
		h.selectSetting(setProxy)
		h.press("enter")
		h.typeText("ftp://proxy")
		h.press("enter")
	}, golden: baseGolden},
	{name: "login", drive: func(h *harness) {
		h.press("3", "enter")
		typeCredentials(h)
	}, golden: baseGolden},
	{name: "tamper", setup: func(b *fakeBackend) {
		bad := savedConfig()
		bad.Tools["intents.delete"] = "allow"
		bad.Mode = config.ModeNormal
		b.loaded = config.Loaded{
			State: config.StateTampered, Config: config.Default(), Unverified: &bad,
			Problem: "the config file's signature does not match; it was edited outside h1ctl config",
		}
	}, golden: append(baseGolden, "80x24_ascii", "120x40")},
	{name: "no_keychain", setup: func(b *fakeBackend) {
		b.loaded = config.Loaded{State: config.StateNoKeychain, Config: config.Default(),
			Problem: "the OS keychain is unavailable: no secret service"}
		b.account = Account{LoggedIn: true, Username: "ci-bot", Source: config.SourceEnv}
	}, golden: append(baseGolden, "80x24_nocolor")},
	{name: "wizard_login", setup: firstRun, drive: typeCredentials, golden: append(baseGolden, "80x24_ascii")},
	{name: "wizard_401", setup: func(b *fakeBackend) {
		firstRun(b)
		b.loginErr = fmt.Errorf("checking credentials: %w", ErrUnauthorized)
	}, drive: func(h *harness) {
		typeCredentials(h)
		h.press("enter")
	}, golden: append(baseGolden, "80x24_nocolor")},
	{name: "wizard_preset", setup: firstRun, drive: func(h *harness) {
		typeCredentials(h)
		h.press("enter")
	}, golden: baseGolden},
	{name: "wizard_done", setup: firstRun, drive: func(h *harness) {
		typeCredentials(h)
		h.press("enter", "enter")
	}, golden: append(baseGolden, "120x40")},
}

// render drives s in v and returns the raw view.
func render(t *testing.T, s scenario, v variant) *harness {
	t.Helper()
	b := newFakeBackend(t)
	if s.setup != nil {
		s.setup(b)
	}
	if v.display != nil {
		v.display(&b.loaded.Config.Display)
		if b.loaded.Unverified != nil {
			v.display(&b.loaded.Unverified.Display)
		}
	}
	// Input does nothing below the minimum size, so drive the scenario on a
	// usable terminal and shrink it afterwards.
	h := newHarness(t, b, v.env, max(v.w, minWidth), max(v.h, minHeight))
	if s.drive != nil {
		s.drive(h)
	}
	if v.w < minWidth || v.h < minHeight {
		h.send(tea.WindowSizeMsg{Width: v.w, Height: v.h})
	}
	return h
}

func TestGolden(t *testing.T) {
	for _, s := range scenarios {
		for _, v := range variants {
			if !slices.Contains(s.golden, v.name) {
				continue
			}
			t.Run(s.name+"_"+v.name, func(t *testing.T) {
				h := render(t, s, v)
				got := h.screen() + "\n"
				path := filepath.Join("testdata", s.name+"_"+v.name+".golden")
				if *update {
					if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
						t.Fatal(err)
					}
					return
				}
				want, err := os.ReadFile(path)
				if err != nil {
					t.Fatalf("%v (run go test ./internal/tui -run Golden -update)", err)
				}
				wantStr := strings.ReplaceAll(string(want), "\r\n", "\n")
				if got != wantStr {
					t.Errorf("%s differs from the golden file; run go test ./internal/tui -run Golden -update and review the diff\n--- got\n%s\n--- want\n%s", path, got, wantStr)
				}
			})
		}
	}
}

// Every screen in every variant, plus degenerate sizes, keeps the layout
// invariants.
func TestRenderInvariants(t *testing.T) {
	sizes := []variant{
		{name: "1x1", w: 1, h: 1, env: unicodeEnv()},
		{name: "20x5", w: 20, h: 5, env: unicodeEnv()},
		{name: "49x13", w: 49, h: 13, env: unicodeEnv()},
		{name: "50x14", w: 50, h: 14, env: unicodeEnv()},
		{name: "50x14_ja", w: 50, h: 14, env: env{"TERM": "xterm", "LANG": "ja_JP.UTF-8"},
			display: func(d *config.Display) { d.Language = config.LangJA }},
		// A terminal that draws ambiguous-width runes two cells wide says so
		// with RUNEWIDTH_EASTASIAN=1 and gets pure ASCII.
		{name: "80x24_ja_eastasian", w: 80, h: 24, ascii: true,
			env:     env{"TERM": "xterm-256color", "LANG": "ja_JP.UTF-8", "RUNEWIDTH_EASTASIAN": "1"},
			display: func(d *config.Display) { d.Language = config.LangJA }},
		{name: "120x40_ja_nocolor", w: 120, h: 40, noColor: true,
			env:     env{"TERM": "xterm-256color", "LANG": "ja_JP.UTF-8", "NO_COLOR": "1"},
			display: func(d *config.Display) { d.Language = config.LangJA }},
		{name: "64x18", w: 64, h: 18, env: unicodeEnv()},
		{name: "100x30", w: 100, h: 30, env: unicodeEnv()},
		{name: "200x60", w: 200, h: 60, env: unicodeEnv()},
	}
	for _, s := range scenarios {
		for _, v := range append(slices.Clone(variants), sizes...) {
			t.Run(s.name+"_"+v.name, func(t *testing.T) {
				h := render(t, s, v)
				checkInvariants(t, h.raw(), v)
				h.fire()
				checkInvariants(t, h.raw(), v)
			})
		}
	}
}

func checkInvariants(t *testing.T, raw string, v variant) {
	t.Helper()
	plain := ansi.Strip(raw)
	lines := strings.Split(plain, "\n")
	if len(lines) > v.h && v.h > 0 {
		t.Errorf("%d lines on a %d-line terminal", len(lines), v.h)
	}
	for i, l := range lines {
		if w := lipgloss.Width(l); w > v.w && v.w > 0 {
			t.Errorf("line %d is %d cells wide on a %d-cell terminal: %q", i+1, w, v.w, l)
		}
	}
	if v.ascii {
		for _, r := range plain {
			if runewidth.IsAmbiguousWidth(r) {
				t.Errorf("ambiguous-width rune %U %q in an ASCII-border screen", r, r)
				break
			}
		}
	}
	if colored := hasColorSGR(raw); v.noColor && colored {
		t.Errorf("NO_COLOR output contains color escape sequences: %q", raw)
	} else if !v.noColor && !colored && v.w >= minWidth && v.h >= minHeight {
		t.Error("color output contains no color at all")
	}
}

// hasColorSGR reports whether s sets a foreground or background color in
// any SGR sequence (30-39, 40-49, 90-97, 100-107, including 38/48
// extended colors).
func hasColorSGR(s string) bool {
	return sgrMatches(s, func(n int) bool { return (n >= 30 && n <= 49) || (n >= 90 && n <= 97) || (n >= 100 && n <= 107) })
}

// sgrMatches reports whether any parameter of any SGR sequence in s
// satisfies match.
func sgrMatches(s string, match func(int) bool) bool {
	for {
		i := strings.Index(s, "\x1b[")
		if i < 0 {
			return false
		}
		s = s[i+2:]
		end := strings.IndexFunc(s, func(r rune) bool { return r >= 0x40 && r <= 0x7e })
		if end < 0 {
			return false
		}
		params, final := s[:end], s[end]
		s = s[end+1:]
		if final != 'm' {
			continue
		}
		for _, p := range strings.FieldsFunc(params, func(r rune) bool { return r == ';' || r == ':' }) {
			n, err := strconv.Atoi(p)
			if err != nil {
				continue
			}
			if match(n) {
				return true
			}
		}
	}
}

func TestHasColorSGR(t *testing.T) {
	for in, want := range map[string]bool{
		"\x1b[1mbold\x1b[m":             false,
		"\x1b[4munderline\x1b[0m":       false,
		"\x1b[2;7mfaint reverse\x1b[0m": false,
		"\x1b[31mred":                   true,
		"\x1b[1;38;2;1;2;3mtrue":        true,
		"\x1b[48;5;12mbg":               true,
		"\x1b[95mbright":                true,
		"plain":                         false,
	} {
		if got := hasColorSGR(in); got != want {
			t.Errorf("hasColorSGR(%q) = %v, want %v", in, got, want)
		}
	}
}
