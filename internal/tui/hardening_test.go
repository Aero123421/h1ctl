package tui

import (
	"testing"

	tea "charm.land/bubbletea/v2"

	"github.com/Aero123421/h1ctl/internal/config"
	"github.com/Aero123421/h1ctl/internal/tools"
)

func TestWizardCanSkipLoginForProxyUsers(t *testing.T) {
	b := newFakeBackend(t)
	firstRun(b)
	h := newHarness(t, b, noColorEnv(), 80, 24)
	h.contains("Skip login for now")
	h.press("tab", "tab", "enter")
	if len(b.logins) != 0 {
		t.Fatalf("skipping login called Login %d times", len(b.logins))
	}
	h.contains("[2 Choose preset]")
}

func TestReviewSubmissionAllowWithoutLooserDiffDoesNotClaimEnterSaves(t *testing.T) {
	b := newFakeBackend(t)
	b.loaded.Config.Tools["intents.submit"] = tools.Allow
	h := newHarness(t, b, unicodeEnv(), 80, 24)
	// Make a stricter-only change while intents.submit is already allow.
	h.selectRow("programs.list")
	h.press("right", "s")
	h.contains("Submission allow active", "Only y saves while a submission tool is set to allow.")
	h.lacks("enter or y saves")
	h.press("enter")
	if len(b.saves) != 0 {
		t.Fatal("enter saved while a submission tool was allowed")
	}
	h.press("y")
	if len(b.saves) != 1 {
		t.Fatalf("saves = %d after y, want 1", len(b.saves))
	}
}

func TestTamperedResetQuitDoesNotSayZeroChanges(t *testing.T) {
	b := newFakeBackend(t)
	bad := savedConfig()
	bad.Tools["intents.delete"] = tools.Allow
	b.loaded = config.Loaded{State: config.StateTampered, Config: config.Default(), Unverified: &bad}
	h := newHarness(t, b, unicodeEnv(), 80, 24)
	h.press("r", "q")
	h.contains("Discard unsaved reset?")
	h.lacks("Discard 0 unsaved")
	h.press("esc", "ctrl+c")
	h.contains("Unsaved reset. Press ctrl+c again")
	h.lacks("0 unsaved changes")
}

func TestSettingsFieldLenSideCardWrapsAllChoices(t *testing.T) {
	h := newHarness(t, newFakeBackend(t), unicodeEnv(), 120, 40)
	h.press("3")
	h.selectSetting(setFieldLen)
	h.press("right", "right") // 32k -> 64k -> 100k
	if got := h.m.st.draft.Output.MaxFieldLength; got != 100000 {
		t.Fatalf("MaxFieldLength = %d, want 100000", got)
	}
	h.contains("100k", "* changed")
}

func TestOpenLoginFailsFastWithoutKeychain(t *testing.T) {
	b := newFakeBackend(t)
	b.loaded = config.Loaded{State: config.StateNoKeychain, Config: config.Default()}
	h := newHarness(t, b, unicodeEnv(), 80, 24)
	h.press("3", "enter")
	h.contains("Login is unavailable: the OS keychain is needed to store credentials.")
	if h.m.overlay != nil {
		t.Error("login overlay opened despite missing keychain")
	}
}

func TestLoginAndLogoutClearCachedProgramsAndConnTest(t *testing.T) {
	h := newTestHarness(t)
	// Load program suggestions once.
	h.selectRow(rowKeyPrograms)
	h.press("enter", "esc")
	if h.b.progCall != 1 {
		t.Fatalf("progCall = %d, want 1", h.b.progCall)
	}
	// Run connection test once.
	h.press("3")
	h.selectSetting(setTest)
	h.press("enter")
	h.contains("ok at 19:30:00")

	// Logout clears both cached connection test and cached programs.
	h.selectSetting(setLogout)
	h.press("enter", "y")
	h.lacks("ok at 19:30:00")
	if h.m.programs.fetched {
		t.Error("logout did not clear cached program suggestions")
	}
}

func TestAltGrTextInputAcceptedOnWindows(t *testing.T) {
	var f field
	if !f.key(tea.KeyPressMsg{Text: "@", Mod: tea.ModCtrl | tea.ModAlt}) {
		t.Fatal("AltGr printable character '@' was rejected")
	}
	if f.String() != "@" {
		t.Errorf("field = %q, want @", f.String())
	}
	if f.key(tea.KeyPressMsg{Text: "x", Mod: tea.ModCtrl}) {
		t.Error("Ctrl+x should still be rejected")
	}
}

func TestAutoBordersUnicodeOnWindowsTerminal(t *testing.T) {
	for _, e := range []env{
		{"WT_SESSION": "1234-5678"},
		{"TERM_PROGRAM": "vscode"},
	} {
		if asciiGlyphs(config.BordersAuto, e.get) {
			t.Errorf("asciiGlyphs(%v) = true, want false (Unicode)", e)
		}
	}
}

func TestHelpOverlayKeepsKeycapsVisibleOnNarrowTerminal(t *testing.T) {
	h := newHarness(t, newFakeBackend(t), noColorEnv(), minWidth, minHeight)
	h.press("?")
	h.contains("↑↓ j/k", "tab 1 2 3")
}
