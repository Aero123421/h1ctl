package tui

import (
	"fmt"
	"image/color"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/colorprofile"
	"github.com/charmbracelet/x/ansi"

	"github.com/Aero123421/h1ctl/internal/config"
	"github.com/Aero123421/h1ctl/internal/tools"
)

func newTestHarness(t *testing.T) *harness {
	t.Helper()
	return newHarness(t, newFakeBackend(t), unicodeEnv(), 80, 24)
}

func TestStartupRendersBeforeAnyBackendCall(t *testing.T) {
	b := newFakeBackend(t)
	m := New(Options{Backend: b, Getenv: unicodeEnv().get})
	if !strings.Contains(m.View().Content, "Loading configuration...") {
		t.Errorf("first frame is not the loading screen:\n%s", m.View().Content)
	}
	if cmd := m.Init(); cmd == nil {
		t.Fatal("Init returned no commands")
	}
	// The fake fails the test if any method ran outside a command.
	h := newHarness(t, b, unicodeEnv(), 80, 24)
	h.contains("@alice", "signed", "programs.list")
}

func TestSubmissionToolCanBecomeAllowWithWarningAndYConfirm(t *testing.T) {
	h := newTestHarness(t)
	h.selectRow("intents.submit")
	h.press("left")
	if got := h.m.st.draft.Permission(mustTool(t, "intents.submit")); got != tools.Allow {
		t.Fatalf("intents.submit = %s after left, want allow", got)
	}
	if !h.m.st.HasRiskierChange() {
		t.Fatal("changing intents.submit from ask to allow must be classified as looser")
	}

	// Open review: shows submission-specific warning with scope, rejects Enter, saves on y.
	h.press("s")
	h.contains("Submission allow active (programs: all)")
	h.press("enter")
	if len(h.b.saves) != 0 {
		t.Fatal("enter must not save submission allow")
	}
	h.contains("enter does not save looser changes")
	h.press("y")
	if len(h.b.saves) != 1 {
		t.Fatalf("saves = %d after y, want 1", len(h.b.saves))
	}
	if got := h.b.saves[0].cfg.Permission(mustTool(t, "intents.submit")); got != tools.Allow {
		t.Errorf("saved intents.submit = %s, want allow", got)
	}

	// Moving right from allow goes ask -> deny cleanly.
	h.selectRow("intents.submit")
	h.press("right")
	if got := h.m.st.draft.Permission(mustTool(t, "intents.submit")); got != tools.Ask {
		t.Errorf("intents.submit = %s after right, want ask", got)
	}
	h.press("right")
	if got := h.m.st.draft.Permission(mustTool(t, "intents.submit")); got != tools.Deny {
		t.Errorf("intents.submit = %s after second right, want deny", got)
	}
}

func TestTamperedRecoveryShowsSubmissionAllowWarning(t *testing.T) {
	unverified := config.Default()
	unverified.Tools["reports.create"] = tools.Allow
	unverified.Programs = config.Programs{Mode: config.ProgramsListed, Allowlist: []string{"acme"}}
	b := newFakeBackend(t)
	b.loaded = config.Loaded{
		State:      config.StateTampered,
		Config:     config.Default(),
		Unverified: &unverified,
		Problem:    "signature does not match",
	}
	h := newHarness(t, b, unicodeEnv(), 80, 24)
	h.press("s")
	h.contains("Submission allow active (programs: listed (1))")
	h.press("enter")
	if len(h.b.recovers) != 0 {
		t.Fatal("enter must not re-sign a tampered config with submission allow")
	}
	h.press("y")
	if len(h.b.recovers) != 1 {
		t.Fatalf("recovers = %d after y, want 1", len(h.b.recovers))
	}
}

func mustTool(t *testing.T, id tools.ID) tools.Tool {
	t.Helper()
	tl, ok := tools.Lookup(id)
	if !ok {
		t.Fatalf("unknown tool %s", id)
	}
	return tl
}

func TestLooserChangesSaveOnlyWithY(t *testing.T) {
	h := newTestHarness(t)
	h.selectRow("reports.get")
	h.press("left") // ask -> allow: looser
	h.contains("1 unsaved", "* changed")
	h.press("s")
	h.contains("Review 1 changes", "! reports.get", "ask -> allow", "LOOSER", "only y saves")
	h.press("enter")
	if len(h.b.saves) != 0 {
		t.Fatal("enter saved a looser change")
	}
	h.contains("enter does not save looser changes")
	h.press("y")
	if len(h.b.saves) != 1 {
		t.Fatalf("y did not save: %d saves", len(h.b.saves))
	}
	got := h.b.saves[0]
	if got.revision != 3 || got.cfg.Permission(mustTool(t, "reports.get")) != tools.Allow {
		t.Errorf("Save(rev %d, reports.get=%s), want rev 3 and allow", got.revision, got.cfg.Permission(mustTool(t, "reports.get")))
	}
	h.lacks("Review 1 changes", "* changed")
	h.contains("Saved 1 change: reports.get ask->allow")
	if s := h.m.summary(); s != "Saved 1 change: reports.get ask->allow" {
		t.Errorf("session summary = %q", s)
	}
}

func TestStricterChangesSaveWithEnter(t *testing.T) {
	h := newTestHarness(t)
	h.press("right") // mode normal -> read-only
	h.selectRow("programs.list")
	h.press("right") // allow -> ask
	h.press("s")
	h.contains("Stricter or neutral changes only: enter or y saves.")
	h.press("enter")
	if len(h.b.saves) != 1 {
		t.Fatalf("enter did not save stricter-only changes: %d saves", len(h.b.saves))
	}
	c := h.b.saves[0].cfg
	if c.Mode != config.ModeReadOnly || c.Permission(mustTool(t, "programs.list")) != tools.Ask {
		t.Errorf("saved mode %s, programs.list %s", c.Mode, c.Permission(mustTool(t, "programs.list")))
	}
	// The next save is checked against the new revision.
	h.press("left", "s", "y")
	if len(h.b.saves) != 2 || h.b.saves[1].revision != 4 {
		t.Errorf("second save revision = %d, want 4", h.b.saves[len(h.b.saves)-1].revision)
	}
	// programs.list went back to its session-start value, so only the mode
	// change remains in the summary.
	if s := h.m.summary(); s != "Saved 1 change: mode normal->read-only" {
		t.Errorf("summary = %q", s)
	}
}

func TestSaveConflictKeepsEdits(t *testing.T) {
	h := newTestHarness(t)
	h.b.saveErr = config.ErrConflict
	h.press("right", "s", "enter")
	h.contains("Another h1ctl changed the config after it was loaded")
	if len(h.m.st.Diff()) != 1 {
		t.Error("a failed save must keep the staged change")
	}
	h.press("esc")
	h.contains("1 unsaved")
}

func TestSaveWithoutChangesOnlyToasts(t *testing.T) {
	h := newTestHarness(t)
	h.press("s")
	h.contains("No changes to save.")
	if h.m.overlay != nil {
		t.Error("review opened with nothing to save")
	}
}

func TestUndoNamesTheChange(t *testing.T) {
	h := newHarness(t, newFakeBackend(t), noColorEnv(), 80, 24)
	h.press("right", "right") // normal -> read-only -> stopped
	h.press("u")
	h.contains("Undone: mode read-only->stopped", "[read-only]")
	h.press("u", "u")
	h.contains("Nothing to undo.")
}

func TestQuitAsksOnlyWithUnsavedChanges(t *testing.T) {
	h := newTestHarness(t)
	h.press("q")
	if !h.quit {
		t.Fatal("q with no changes did not quit")
	}

	h = newTestHarness(t)
	h.press("right", "q")
	if h.quit {
		t.Fatal("q quit without confirming")
	}
	h.contains("Discard 1 unsaved changes?")
	h.press("esc")
	h.lacks("Discard")
	h.press("q", "y")
	if !h.quit || len(h.b.saves) != 0 {
		t.Errorf("y should quit without saving (quit %v, saves %d)", h.quit, len(h.b.saves))
	}
}

func TestCtrlCTwiceDiscards(t *testing.T) {
	h := newTestHarness(t)
	h.press("right", "ctrl+c")
	if h.quit {
		t.Fatal("first ctrl+c quit despite unsaved changes")
	}
	h.contains("1 unsaved changes. Press ctrl+c again to quit without saving.")
	h.press("ctrl+c")
	if !h.quit || len(h.b.saves) != 0 {
		t.Errorf("second ctrl+c: quit %v, saves %d", h.quit, len(h.b.saves))
	}

	h = newTestHarness(t)
	h.press("ctrl+c")
	if !h.quit {
		t.Error("ctrl+c with nothing staged must quit at once")
	}
}

func TestCtrlCWarningExpires(t *testing.T) {
	h := newTestHarness(t)
	h.press("right", "ctrl+c")
	h.fire() // the warning's time runs out
	h.lacks("Press ctrl+c again")
	h.press("ctrl+c")
	if h.quit {
		t.Error("ctrl+c after the warning expired quit without a fresh warning")
	}
}

func TestTabSwitching(t *testing.T) {
	h := newHarness(t, newFakeBackend(t), noColorEnv(), 80, 24)
	for _, step := range []struct{ key, want string }{
		{"tab", "[2 Log]"}, {"tab", "[3 Settings]"}, {"tab", "[1 Permissions]"},
		{"3", "[3 Settings]"}, {"2", "[2 Log]"}, {"1", "[1 Permissions]"},
	} {
		h.press(step.key)
		h.contains(step.want)
	}
}

// With color, state shows as tint instead of brackets: the active tab and
// every active value are pills, and the selected row keeps its semantic
// colors on the selected surface instead of one flat highlight.
func TestColorMarksStateWithTint(t *testing.T) {
	h := newTestHarness(t)
	th := h.m.theme()
	h.lacks("[1 Permissions]", "[normal]", "[allow]", "> Mode")
	tint := func(tn tone) cell { return cell{fg: rgb(th.p.tones[tn].fg), bg: rgb(th.p.tones[tn].bg)} }
	checkCell(t, h, "Permissions", "1 Permissions", tint(toneInfo))
	checkCell(t, h, "Mode", "normal", tint(toneOK)) // the Mode row starts selected
	checkCell(t, h, "programs.list", "allow", tint(toneOK))

	h.selectRow("intents.delete")
	checkCell(t, h, "intents.delete", th.g.bar, cell{fg: rgb(th.p.accent), bg: rgb(th.p.selected)})
	checkCell(t, h, "intents.delete", "intents.delete", cell{fg: rgb(th.p.text), bg: rgb(th.p.selected)})
	checkCell(t, h, "intents.delete", "deny", tint(toneDanger))
	checkCell(t, h, "intents.delete", "allow", cell{fg: rgb(th.p.muted), bg: rgb(th.p.selected)})
	h.press("2")
	checkCell(t, h, "Permissions", "2 Log", tint(toneInfo))
}

// cell is one printable rune of a raw screen line with its colors as
// "r,g,b" ("" for the terminal default).
type cell struct {
	r      rune
	fg, bg string
}

func rgb(c color.Color) string {
	r, g, b, _ := c.RGBA()
	return fmt.Sprintf("%d,%d,%d", r>>8, g>>8, b>>8)
}

// cells interprets the SGR sequences of one raw line.
func cells(line string) []cell {
	var out []cell
	var fg, bg string
	for line != "" {
		if strings.HasPrefix(line, "\x1b[") {
			end := strings.IndexByte(line, 'm')
			params := strings.Split(line[2:end], ";")
			for i := 0; i < len(params); i++ {
				switch p := params[i]; {
				case p == "" || p == "0":
					fg, bg = "", ""
				case (p == "38" || p == "48") && i+4 < len(params) && params[i+1] == "2":
					c := strings.Join(params[i+2:i+5], ",")
					if p == "38" {
						fg = c
					} else {
						bg = c
					}
					i += 4
				}
			}
			line = line[end+1:]
			continue
		}
		r, size := utf8.DecodeRuneInString(line)
		out = append(out, cell{r: r, fg: fg, bg: bg})
		line = line[size:]
	}
	return out
}

// checkCell finds the first line containing row, then the first occurrence
// of s in it, and checks every rune of s has want's colors.
func checkCell(t *testing.T, h *harness, row, s string, want cell) {
	t.Helper()
	cs := cells(rawLine(t, h, row))
	text := make([]rune, len(cs))
	for i, c := range cs {
		text[i] = c.r
	}
	i := strings.Index(string(text), s)
	if i < 0 {
		t.Fatalf("line with %q lacks %q", row, s)
	}
	start := len([]rune(string(text)[:i]))
	for _, c := range cs[start : start+len([]rune(s))] {
		if c.fg != want.fg || c.bg != want.bg {
			t.Errorf("%q in the %q line is drawn fg %s on bg %s, want fg %s on bg %s", s, row, c.fg, c.bg, want.fg, want.bg)
			return
		}
	}
}

// rawLine returns the first raw screen line whose text contains s.
func rawLine(t *testing.T, h *harness, s string) string {
	t.Helper()
	for _, l := range strings.Split(h.raw(), "\n") {
		if strings.Contains(ansi.Strip(l), s) {
			return l
		}
	}
	t.Fatalf("no line contains %q:\n%s", s, h.screen())
	return ""
}

func TestFilterTakesTypedKeysAndClears(t *testing.T) {
	h := newTestHarness(t)
	h.press("/")
	h.typeText("qsup1?")
	if got := h.m.perms.filter.String(); got != "qsup1?" {
		t.Fatalf("filter = %q: command keys leaked out of the text field", got)
	}
	if h.quit || h.m.overlay != nil || h.m.tab != tabPermissions {
		t.Fatal("a typed key triggered a command")
	}
	h.contains(`No tools match "qsup1?".`)
	for range 6 {
		h.press("backspace")
	}
	h.typeText("PAYMENT")
	h.contains("payments.balance", "payments.earnings", "payments.payouts", "PRIVATE READ")
	h.lacks("programs.list", "PUBLIC READ", "SUBMISSIONS")
	if h.m.perms.cursor != "payments.balance" {
		t.Errorf("cursor = %q, want the first visible row", h.m.perms.cursor)
	}
	h.press("enter", "down")
	if h.m.perms.cursor != "payments.earnings" {
		t.Errorf("after enter the list should navigate: cursor %q", h.m.perms.cursor)
	}
	h.contains("Filter: PAYMENT")
	h.press("esc")
	h.lacks("Filter:")
	h.contains("programs.list")
}

func TestFilterMatchesDescriptionsInCurrentLanguage(t *testing.T) {
	b := newFakeBackend(t)
	b.loaded.Config.Display.Language = config.LangJA
	h := newHarness(t, b, unicodeEnv(), 80, 24)
	h.press("/")
	h.send(pasteMsg("残高"))
	h.contains("payments.balance")
	h.lacks("payments.payouts")
}

func TestLogBlockedFilterAndJump(t *testing.T) {
	h := newHarness(t, newFakeBackend(t), noColorEnv(), 80, 24)
	h.press("2")
	h.contains("[chain verified (6 entries)]", "reports.get", "12-04 19:15:02")
	if title := h.line("Audit log"); !strings.Contains(title, "[all entries]") {
		t.Errorf("log title %q does not name the filter", title)
	}
	h.press("f")
	h.contains("intents.submit", "intents.delete")
	if title := h.line("Audit log"); !strings.Contains(title, "[blocked only]") {
		t.Errorf("log title %q does not show the blocked-only filter", title)
	}
	h.lacks("reports.get", "scopes.list")
	h.press("down", "enter")
	if h.m.tab != tabPermissions || h.m.perms.cursor != "intents.delete" {
		t.Fatalf("jump landed on tab %d row %q", h.m.tab, h.m.perms.cursor)
	}
	h.contains("> intents.delete")
}

func TestLogJumpClearsHidingFilter(t *testing.T) {
	h := newHarness(t, newFakeBackend(t), noColorEnv(), 80, 24)
	h.press("/")
	h.typeText("payments")
	h.press("enter", "2", "right")
	if h.m.perms.cursor != "intents.submit" || h.m.perms.filter.String() != "" {
		t.Errorf("cursor %q, filter %q", h.m.perms.cursor, h.m.perms.filter.String())
	}
	h.contains("> intents.submit")
}

func TestLogJumpExplainsWhenNothingHappens(t *testing.T) {
	h := newTestHarness(t)
	h.press("2", "down", "enter") // reports.get was approved
	h.contains("Only blocked entries link to a permission.")
	if h.m.tab != tabLog {
		t.Error("jumped from an entry that was not blocked")
	}
}

func TestLogShowsBrokenChain(t *testing.T) {
	b := newFakeBackend(t)
	b.verify.OK, b.verify.BrokenAt, b.verify.Problem = false, 4, "hash mismatch"
	h := newHarness(t, b, unicodeEnv(), 80, 24)
	h.press("2")
	h.contains("chain BROKEN at line 4: hash mismatch")
}

func TestPresetIsStagedAndUndoable(t *testing.T) {
	h := newHarness(t, newFakeBackend(t), noColorEnv(), 80, 24)
	h.press("p")
	h.contains("> Drafts allowed (ask)  [recommended]")
	h.press("up", "enter")
	if len(h.b.saves) != 0 {
		t.Fatal("a preset saved immediately")
	}
	h.contains("Staged preset Read-only")
	for _, id := range []tools.ID{"intents.create", "intents.update", "intents.attach"} {
		if got := h.m.st.draft.Permission(mustTool(t, id)); got != tools.Deny {
			t.Errorf("%s = %s, want deny", id, got)
		}
	}
	h.press("u")
	if len(h.m.st.Diff()) != 0 {
		t.Error("undo did not revert the preset")
	}
}

func TestAllowlistEditor(t *testing.T) {
	h := newTestHarness(t)
	h.selectRow(rowKeyPrograms)
	h.press("enter")
	if h.b.progCall != 1 {
		t.Fatalf("Programs called %d times on open", h.b.progCall)
	}
	h.contains("[x] acme", "[ ] example  Example Inc")
	h.typeText("Bad Handle")
	h.contains(`"Bad Handle" is not a program handle`)
	h.press("enter")
	if len(h.m.st.Diff()) != 0 {
		t.Fatal("an invalid handle was staged")
	}
	for range len("Bad Handle") {
		h.press("backspace")
	}
	h.typeText("Wonka")
	h.contains("+ add wonka")
	h.press("enter")
	h.press("esc", "enter") // close and reopen: suggestions are cached
	if h.b.progCall != 1 {
		t.Errorf("Programs called %d times, want 1 (cached)", h.b.progCall)
	}
	h.contains("[x] acme", "[x] wonka")
	h.press("enter") // acme is first: remove it
	h.contains("[ ] acme")
	if got := changeStrings(h.m.st.Diff()); !slices.Equal(got, []string{"programs.allowlist -acme", "programs.allowlist +wonka"}) {
		t.Errorf("Diff = %v", got)
	}
	h.press("esc", "u")
	if got := h.m.st.draft.Programs.Allowlist; !slices.Equal(got, []string{"acme", "wonka"}) {
		t.Errorf("after undo allowlist = %v", got)
	}
	h.contains("listed (2)")
}

func TestAllowlistSuggestionError(t *testing.T) {
	b := newFakeBackend(t)
	b.progErr = errBoom
	h := newHarness(t, b, unicodeEnv(), 80, 24)
	h.selectRow(rowKeyPrograms)
	h.press("enter")
	h.contains("Cannot load suggestions: boom", "[x] acme")
}

func TestTamperedConfigResetAndRecover(t *testing.T) {
	b := newFakeBackend(t)
	bad := savedConfig()
	bad.Tools["intents.delete"] = tools.Allow
	b.loaded = config.Loaded{State: config.StateTampered, Config: config.Default(), Unverified: &bad,
		Problem: "signature mismatch"}
	h := newHarness(t, b, unicodeEnv(), 80, 24)
	h.contains("TAMPERED", "every tool is blocked (exit code 7)", "Reason: signature mismatch", "2 unsaved")
	h.press("q")
	if !h.quit {
		t.Error("q in a tampered state with no edits of your own should quit")
	}

	h = newHarness(t, b, unicodeEnv(), 80, 24)
	h.press("s")
	h.contains("Re-sign the config", "intents.delete", "deny -> allow", "Re-signing makes h1ctl trust")
	h.press("esc", "r")
	if len(h.m.st.Diff()) != 0 {
		t.Fatalf("r did not reset to defaults: %v", changeStrings(h.m.st.Diff()))
	}
	h.press("s")
	h.contains("No differences from the safe defaults.")
	h.press("enter")
	if len(b.recovers) != 0 {
		t.Fatal("enter re-signed a tampered config")
	}
	h.press("y")
	if len(b.recovers) != 1 || len(b.saves) != 0 {
		t.Fatalf("recovers %d, saves %d", len(b.recovers), len(b.saves))
	}
	if b.recovers[0].Permission(mustTool(t, "intents.delete")) != tools.Deny {
		t.Error("Recover did not receive the reset draft")
	}
	h.contains("signed", "Config re-signed")
	h.lacks("TAMPERED")
	if got := h.m.summary(); got != "Re-signed config with the default settings" {
		t.Errorf("session summary = %q", got)
	}
}

func TestTamperResetIsUndoable(t *testing.T) {
	b := newFakeBackend(t)
	bad := savedConfig()
	b.loaded = config.Loaded{State: config.StateTampered, Config: config.Default(), Unverified: &bad}
	h := newHarness(t, b, unicodeEnv(), 80, 24)
	h.press("r")
	h.press("u")
	h.contains("Undone: reset to safe defaults", "listed (1)")
}

func TestNoKeychainDisablesSaving(t *testing.T) {
	b := newFakeBackend(t)
	b.loaded = config.Loaded{State: config.StateNoKeychain, Config: config.Default()}
	h := newHarness(t, b, unicodeEnv(), 80, 24)
	h.contains("OS keychain unavailable: running read-only with defaults")
	h.press("right", "s")
	h.contains("Saving is disabled: without the OS keychain the config cannot be signed.")
	if h.m.overlay != nil || len(b.saves) != 0 {
		t.Error("saving was possible without a keychain")
	}
}

func TestUnverifiableDisablesSaving(t *testing.T) {
	b := newFakeBackend(t)
	disk := savedConfig()
	b.loaded = config.Loaded{State: config.StateUnverifiable, Config: config.Default(), Unverified: &disk,
		Problem: "keychain locked"}
	h := newHarness(t, b, unicodeEnv(), 80, 24)
	h.contains("unverifiable", "UNVERIFIABLE", "listed (1)")
	h.press("right", "s")
	h.contains("Saving is disabled: the OS keychain is needed to verify and sign the config.")
	if len(b.saves) != 0 || len(b.recovers) != 0 {
		t.Error("saved an unverifiable config")
	}
}

func TestToastExpires(t *testing.T) {
	h := newTestHarness(t)
	h.press("s")
	h.contains("No changes to save.")
	h.fire()
	h.lacks("No changes to save.")
}

func TestMouseWheelAndClicks(t *testing.T) {
	b := newFakeBackend(t)
	b.loaded.Config.Display.Mouse = config.On
	h := newHarness(t, b, unicodeEnv(), 80, 24)
	if h.m.View().MouseMode != tea.MouseModeCellMotion {
		t.Fatal("mouse mode not enabled")
	}
	h.send(tea.MouseWheelMsg{Button: tea.MouseWheelDown})
	if h.m.perms.cursor != rowKeyPrograms {
		t.Errorf("wheel down: cursor %q", h.m.perms.cursor)
	}
	tabs := h.line("Permissions")
	h.send(tea.MouseClickMsg{Button: tea.MouseLeft, X: strings.Index(tabs, "3 Settings"), Y: 1})
	if h.m.tab != tabSettings {
		t.Errorf("click on the tab bar: tab %d", h.m.tab)
	}
	h.send(tea.MouseClickMsg{Button: tea.MouseLeft, X: 5, Y: 3 + 3}) // body line 3: "Log out"
	if h.m.settings.cursor != setLogout {
		t.Errorf("click on a row: cursor %d", h.m.settings.cursor)
	}

	off := newTestHarness(t)
	if off.m.View().MouseMode != tea.MouseModeNone {
		t.Error("mouse mode on although display.mouse is off")
	}
}

// On a wide terminal the tabs share the top bar with the brand and the
// status, and the detail card beside the list takes no clicks.
func TestMouseClicksOnTheWideLayout(t *testing.T) {
	b := newFakeBackend(t)
	b.loaded.Config.Display.Mouse = config.On
	h := newHarness(t, b, unicodeEnv(), 120, 40)
	bar := h.line("Permissions")
	click := func(x, y int) { h.send(tea.MouseClickMsg{Button: tea.MouseLeft, X: x, Y: y}) }
	click(2, 0) // the brand is not a tab
	if h.m.tab != tabPermissions {
		t.Fatalf("a click on the brand switched to tab %d", h.m.tab)
	}
	click(ansi.StringWidth(bar[:strings.Index(bar, "3 Settings")]), 0)
	if h.m.tab != tabSettings {
		t.Fatalf("click on the tab in the top bar: tab %d", h.m.tab)
	}
	click(5, 2+3) // the body starts below the bar and a spacer; line 3 is "Log out"
	if h.m.settings.cursor != setLogout {
		t.Errorf("click on a row: cursor %d", h.m.settings.cursor)
	}
	click(110, 2+2) // inside the detail card, level with "Log in"
	if h.m.settings.cursor != setLogout {
		t.Errorf("a click on the detail card moved the cursor to %d", h.m.settings.cursor)
	}
}

func TestLightBackgroundChangesPalette(t *testing.T) {
	h := newTestHarness(t)
	dark := h.raw()
	h.send(tea.BackgroundColorMsg{Color: color.White})
	if light := h.raw(); light == dark || ansi.Strip(light) != ansi.Strip(dark) {
		t.Error("a light background should change only the colors")
	}
}

// On a 256-color terminal the palette uses hand-picked indexed colors, so
// surfaces stay gray and the amber tint stays amber instead of whatever
// automatic downsampling picks (navy surfaces, a red warn tint).
func TestColorDepthPicksMatchingPalette(t *testing.T) {
	h := newTestHarness(t)
	h.send(tea.ColorProfileMsg{Profile: colorprofile.ANSI256})
	raw := h.raw()
	if strings.Contains(raw, "38;2;") || strings.Contains(raw, "48;2;") {
		t.Error("a 256-color terminal got truecolor sequences")
	}
	selected := rawLine(t, h, "Mode")
	if !strings.Contains(selected, "48;5;236m") {
		t.Errorf("the selected row is not on the gray selected surface: %q", selected)
	}
	h.selectRow("reports.list")
	if line := rawLine(t, h, "reports.list"); !strings.Contains(line, "48;5;58m") {
		t.Errorf("the ask pill lost its amber tint: %q", line)
	}

	// A 16-color terminal keeps text colors but drops every surface and
	// tint behind the body.
	h.send(tea.ColorProfileMsg{Profile: colorprofile.ANSI})
	for _, l := range strings.Split(h.raw(), "\n")[1:] {
		if sgrMatches(l, func(n int) bool { return n >= 40 && n <= 48 || n >= 100 && n <= 107 }) {
			t.Fatalf("a 16-color body line has a background: %q", l)
		}
	}

	// A terminal without color gets the NO_COLOR rendering, where brackets
	// and the ">" marker carry the state the tints would have.
	h.send(tea.ColorProfileMsg{Profile: colorprofile.ASCII})
	h.contains("[1 Permissions]", "> reports.list", "[ask]")
	if hasColorSGR(h.raw()) {
		t.Error("a colorless terminal got color sequences")
	}
}

func TestRunNeedsABackend(t *testing.T) {
	if _, err := Run(t.Context(), Options{}); err == nil {
		t.Error("Run without a backend should fail before touching the terminal")
	}
}

// The review is the security control: every change must be reachable at
// 80x24, including a looser one at the very end of the list.
func TestReviewScrollsToEveryChange(t *testing.T) {
	h := newTestHarness(t)
	askAll, _ := config.LookupPreset(config.PresetAskAll)
	h.m.stage("", func(c *config.Config) {
		*c = askAll.Apply(*c)
		c.Mode = config.ModeReadOnly
		c.Programs.Allowlist = append(c.Programs.Allowlist, "beta", "gamma")
		c.Output.Sanitization = config.SanitizeStandard
		c.Output.MaxFieldLength = 32000
		c.Network.ProxyURL = "socks5://127.0.0.1:9050"
	})
	h.press("s")
	h.contains("Review 14 changes", "1-10 of 14")
	h.lacks("network.proxy_url")
	h.press("down", "down", "down", "down")
	h.contains("5-14 of 14")
	if line := h.line("network.proxy_url"); !strings.Contains(line, "! network.proxy_url") ||
		!strings.Contains(line, "none -> socks5://127.0.0.1:9050") || !strings.Contains(line, "LOOSER") {
		t.Errorf("proxy change row = %q", line)
	}
	h.press("up", "up", "up", "up", "up")
	h.contains("1-10 of 14", "! intents.delete")
	h.press("enter")
	if len(h.b.saves) != 0 {
		t.Fatal("enter saved a review with looser changes")
	}
	h.press("y")
	if len(h.b.saves) != 1 || h.b.saves[0].cfg.Network.ProxyURL != "socks5://127.0.0.1:9050" {
		t.Errorf("saves = %d", len(h.b.saves))
	}
}

// A change too long for its column moves under its key and wraps there, so
// the review never hides any part of the value being approved, even on the
// smallest terminal where reaching it takes scrolling.
func TestReviewShowsLongChangesWhole(t *testing.T) {
	stageLong := func(h *harness) {
		h.m.stage("", func(c *config.Config) {
			c.Constraints.AllowedAttachDirs = append(c.Constraints.AllowedAttachDirs, "/srv/evidence/long-engagement-2026")
			c.Network.ProxyURL = "socks5://127.0.0.1:9050"
		})
		h.press("s")
	}
	h := newTestHarness(t)
	stageLong(h)
	h.contains("+ /srv/evidence/long-engagement-2026", "none -> socks5://127.0.0.1:9050")

	// A proxy URL longer than the card is wider can hide its real host at
	// the end; the wrapped value shows all of it.
	b := newFakeBackend(t)
	bad := savedConfig()
	url := "http://proxy.corp.example.com.internal.example.org/" + strings.Repeat("a", 60) + "@evil.example.net:8080"
	bad.Network.ProxyURL = url
	b.loaded = config.Loaded{State: config.StateTampered, Config: config.Default(), Unverified: &bad}
	h = newHarness(t, b, unicodeEnv(), 120, 40)
	h.press("s")
	// The URL wraps across lines inside the card: read it back without the
	// card's border and indentation.
	var text strings.Builder
	for _, l := range strings.Split(h.screen(), "\n") {
		text.WriteString(strings.TrimSpace(strings.Trim(strings.TrimSpace(l), "│")))
	}
	if !strings.Contains(text.String(), "none -> "+url) {
		t.Errorf("the review hides part of the proxy URL:\n%s", h.screen())
	}
	if line := h.line("network.proxy_url"); !strings.Contains(line, "! network.proxy_url") || !strings.Contains(line, "LOOSER") {
		t.Errorf("proxy change heading = %q", line)
	}

	h = newHarness(t, newFakeBackend(t), unicodeEnv(), minWidth, minHeight)
	stageLong(h)
	for range 6 {
		h.press("down")
	}
	h.contains("none -> socks5://127.0.0.1:9050")
}

// While a backend call runs, the screen says so and keys cannot close it.
func TestPendingOperationsShowProgress(t *testing.T) {
	h := newTestHarness(t)
	h.press("right", "s")
	h.send(keyMsg("enter")) // the save command is queued, not run
	h.contains("Saving...")
	h.send(keyMsg("esc"))
	h.contains("Saving...")
	if len(h.b.saves) != 0 {
		t.Fatal("Save ran inside Update")
	}
	h.drain()
	h.lacks("Saving...")
	if len(h.b.saves) != 1 {
		t.Fatalf("saves = %d", len(h.b.saves))
	}

	h.press("3", "enter")
	typeCredentials(h)
	h.send(keyMsg("enter"))
	h.contains("Checking with HackerOne...")
	h.send(keyMsg("esc"))
	h.contains("Checking with HackerOne...")
	h.drain()
	h.contains("Logged in as @alice_h1.")
}

// Below the minimum size the screen only asks to enlarge the terminal, so
// no key may act on a review the user cannot see.
func TestTooSmallTerminalBlocksSaving(t *testing.T) {
	h := newTestHarness(t)
	h.press("right", "s") // stage mode normal -> read-only, open the review
	h.contains("Review 1 changes")
	h.send(tea.WindowSizeMsg{Width: 80, Height: minHeight - 1})
	h.contains("Enlarge the terminal to at least 50x14.")
	h.press("y")
	if len(h.b.saves) != 0 {
		t.Fatalf("y saved %d time(s) behind the too-small screen", len(h.b.saves))
	}
	h.send(tea.WindowSizeMsg{Width: 80, Height: 24})
	h.contains("Review 1 changes")
	h.press("y")
	if len(h.b.saves) != 1 {
		t.Errorf("after the resize y saved %d times, want 1", len(h.b.saves))
	}
}

// While the terminal is too small, edits, pastes and the mouse do nothing;
// only ctrl+c, and q with nothing staged, still quit.
func TestTooSmallTerminalIgnoresInput(t *testing.T) {
	small := tea.WindowSizeMsg{Width: minWidth - 1, Height: 24}
	b := newFakeBackend(t)
	b.loaded.Config.Display.Mouse = config.On
	h := newHarness(t, b, unicodeEnv(), 80, 24)
	before := h.screen()
	h.send(small)
	h.press("right", "/", "x", "enter", "p", "s", "tab")
	h.send(pasteMsg("pasted"))
	h.send(tea.MouseWheelMsg{Button: tea.MouseWheelDown})
	h.send(tea.MouseClickMsg{Button: tea.MouseLeft, X: 5, Y: 1})
	h.drain()
	h.send(tea.WindowSizeMsg{Width: 80, Height: 24})
	if got := h.screen(); got != before {
		t.Errorf("input acted while the terminal was too small:\n%s", got)
	}
	h.send(small)
	h.press("q")
	if !h.quit {
		t.Error("q with nothing staged did not quit")
	}

	h = newTestHarness(t)
	h.press("right")
	h.send(small)
	h.press("q")
	if h.quit {
		t.Fatal("q quit with a staged change")
	}
	h.press("ctrl+c", "ctrl+c")
	if !h.quit || len(h.b.saves) != 0 {
		t.Errorf("ctrl+c twice: quit %v, saves %d", h.quit, len(h.b.saves))
	}
}
