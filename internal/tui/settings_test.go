package tui

import (
	"fmt"
	"slices"
	"testing"

	"github.com/Aero123421/h1ctl/internal/config"
)

func TestAttachDirsEditor(t *testing.T) {
	h := newTestHarness(t)
	h.press("3")
	h.selectSetting(setAttachDirs)
	h.press("enter")
	h.contains("Attachment directories (1)", "[x] ./evidence", "Relative paths resolve against the directory h1ctl runs in")
	h.typeText("  ")
	h.contains("+ Enter a directory path without control or invisible characters.")
	h.press("enter")
	if len(h.m.st.Diff()) != 0 {
		t.Fatal("whitespace input changed the list")
	}
	if got := parseAttachDirProblem("./a\x1b[31m"); got == "" {
		t.Error("a path with control characters was accepted")
	}

	h = newTestHarness(t)
	h.press("3")
	h.selectSetting(setAttachDirs)
	h.press("enter")
	h.typeText("/srv/poc")
	h.press("enter")
	if got := h.m.st.draft.Constraints.AllowedAttachDirs; !slices.Equal(got, []string{"./evidence", "/srv/poc"}) {
		t.Fatalf("after add dirs = %v, want user order kept", got)
	}
	h.press("enter") // cursor on ./evidence: remove it
	if got := h.m.st.draft.Constraints.AllowedAttachDirs; !slices.Equal(got, []string{"/srv/poc"}) {
		t.Fatalf("after remove dirs = %v", got)
	}
	h.contains("[ ] ./evidence", "[x] /srv/poc")
	if got := changeStrings(h.m.st.Diff()); !slices.Equal(got, []string{
		"constraints.allowed_attach_dirs -./evidence", "constraints.allowed_attach_dirs +/srv/poc",
	}) {
		t.Errorf("Diff = %v", got)
	}
	h.press("down", "enter") // remove /srv/poc too: the list may be empty
	h.contains("The list is empty: no file can be uploaded as an attachment.")
	h.press("esc", "u", "u")
	if got := h.m.st.draft.Constraints.AllowedAttachDirs; !slices.Equal(got, []string{"./evidence", "/srv/poc"}) {
		t.Errorf("after two undos dirs = %v", got)
	}
	h.contains("./evidence +1", "* changed")
}

func TestProxyEditor(t *testing.T) {
	h := newTestHarness(t)
	h.press("3")
	h.selectSetting(setProxy)
	h.press("enter")
	h.contains("HTTP_PROXY and HTTPS_PROXY are always ignored")
	h.typeText("ftp://proxy:21")
	h.press("enter")
	h.contains(`unsupported proxy scheme "ftp"`)
	if h.m.st.draft.Network.ProxyURL != "" {
		t.Fatal("an invalid proxy was staged")
	}
	for range len("ftp://proxy:21") {
		h.press("backspace")
	}
	h.typeText("socks5://127.0.0.1:9050")
	h.press("enter")
	if got := h.m.st.draft.Network.ProxyURL; got != "socks5://127.0.0.1:9050" {
		t.Fatalf("proxy = %q", got)
	}
	h.contains("socks5://127.0.0.1:9050", "* changed")
	if !h.m.st.HasRiskierChange() {
		t.Error("setting a proxy must be a looser change")
	}
	h.press("enter")
	for range len("socks5://127.0.0.1:9050") {
		h.press("backspace")
	}
	h.press("enter")
	if got := h.m.st.draft.Network.ProxyURL; got != "" {
		t.Errorf("clearing the field should mean a direct connection, got %q", got)
	}
	h.lacks("* changed")
}

func TestSettingsChoicesAreStagedAndPreviewed(t *testing.T) {
	h := newHarness(t, newFakeBackend(t), noColorEnv(), 80, 24)
	h.press("3")
	h.selectSetting(setLanguage)
	h.press("right")
	h.contains("[3 設定]", "表示")
	h.selectSetting(setFieldLen)
	h.press("right")
	if got := h.m.st.draft.Output.MaxFieldLength; got != 64000 {
		t.Errorf("max field length = %d, want 64000", got)
	}
	h.press("s")
	h.contains("output.max_field_length", "32000 -> 64000", "display.language", "en -> ja")
}

func TestSettingsLoginLogoutAndConnection(t *testing.T) {
	h := newTestHarness(t)
	h.b.loginErr = ErrUnauthorized
	h.press("3", "enter")
	h.press("enter")
	h.contains("Enter both the username and the API token.")
	typeCredentials(h)
	h.press("enter")
	h.contains("(401)", "Organization (Customer API) tokens do not work")
	h.b.loginErr = nil
	h.press("enter")
	h.contains("Logged in as @alice_h1.", "@alice_h1 (keychain)")

	h.selectSetting(setTest)
	h.b.connErr = fmt.Errorf("x: %w", ErrUnauthorized)
	h.press("enter")
	h.contains("failed: HackerOne rejected the stored credentials (401).")
	h.b.connErr = nil
	h.press("enter")
	h.contains("ok at 19:30:00")

	h.selectSetting(setLogout)
	h.press("enter")
	h.contains("Log out @alice_h1?")
	h.press("y")
	if h.b.logouts != 1 {
		t.Fatalf("logouts = %d", h.b.logouts)
	}
	h.contains("Logged out", "Account            not logged in")
}

// An overlay too long for its padded card takes the padding rows rather
// than lose its last lines.
func TestLoginOverlayKeepsGuidanceOnShortTerminals(t *testing.T) {
	h := newHarness(t, newFakeBackend(t), unicodeEnv(), 99, 22)
	h.b.loginErr = ErrUnauthorized
	h.press("3", "enter")
	typeCredentials(h)
	h.press("enter")
	h.contains("HackerOne rejected these credentials (401).", "Organization (Customer API) tokens do not work")
}

// A paste resets the selection to the row it may add, so that row must be
// on screen even when the list was scrolled.
func TestPasteShowsTheRowItSelects(t *testing.T) {
	b := newFakeBackend(t)
	for i := range 30 {
		b.loaded.Config.Constraints.AllowedAttachDirs = append(b.loaded.Config.Constraints.AllowedAttachDirs, fmt.Sprintf("./dir%02d", i))
	}
	h := newHarness(t, b, unicodeEnv(), 80, 24)
	h.press("3")
	h.selectSetting(setAttachDirs)
	h.press("enter")
	for range 30 {
		h.press("down")
	}
	h.send(pasteMsg("/srv/new"))
	h.contains("+ add /srv/new")
}

func parseAttachDirProblem(raw string) string {
	_, problem := parseAttachDir(config.LangEN, raw)
	return problem
}

func TestAttachDirToggleBackIsUnchanged(t *testing.T) {
	h := newTestHarness(t)
	h.press("3")
	h.selectSetting(setAttachDirs)
	h.press("enter")
	h.typeText("/srv/poc")
	h.press("enter", "esc")
	h.press("s", "y")                  // saved: [./evidence /srv/poc]
	h.press("enter", "enter", "enter") // remove ./evidence, then add it back
	h.press("esc")
	if len(h.m.st.Diff()) != 0 {
		t.Fatalf("Diff = %v", changeStrings(h.m.st.Diff()))
	}
	h.lacks("* changed")
}

// The attach-dir editor refuses at entry exactly what config.Validate
// refuses at save time: control, invisible, bidi and tag characters.
func TestAttachDirEditorRejectsWhatValidateRejects(t *testing.T) {
	for _, bad := range []string{"ev" + string(rune(0x202E)) + "x", "ev" + string(rune(0x200B)), "ev" + string(rune(0xE0041)), "ev\x1b[2J"} {
		if parseAttachDirProblem(bad) == "" {
			t.Errorf("the attach-dir editor accepted %q, which Validate rejects", bad)
		}
	}
	for _, good := range []string{"./evidence", `C:\evidence`, "証拠"} {
		if p := parseAttachDirProblem(good); p != "" {
			t.Errorf("the attach-dir editor rejected %q: %s", good, p)
		}
	}
}
