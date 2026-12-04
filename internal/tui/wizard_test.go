package tui

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"github.com/Aero123421/h1ctl/internal/config"
	"github.com/Aero123421/h1ctl/internal/guide"
)

func TestWizardHappyPath(t *testing.T) {
	b := newFakeBackend(t)
	firstRun(b)
	h := newHarness(t, b, noColorEnv(), 80, 24)
	h.contains("[1 Login]", "Username (API token identifier)")
	h.typeText("alice_h1")
	h.press("tab")
	h.send(pasteMsg("tok-0123456789abcdef9f3a\n"))
	h.contains(strings.Repeat("*", 20) + "9f3a_")
	h.lacks("0123456789")
	h.press("enter")
	if len(b.logins) != 1 || b.logins[0] != (config.Credentials{Username: "alice_h1", Token: "tok-0123456789abcdef9f3a"}) {
		t.Fatalf("logins = %+v", b.logins)
	}
	h.contains("[2 Choose preset]", "> Drafts allowed (ask)  [recommended]")
	h.press("up", "enter")
	if len(b.saves) != 1 || b.saves[0].revision != 0 {
		t.Fatalf("saves = %+v", b.saves)
	}
	ro, _ := config.LookupPreset(config.PresetReadOnly)
	if got := changeStrings(config.Diff(ro.Apply(config.Default()), b.saves[0].cfg)); len(got) != 0 {
		t.Errorf("wizard saved %v instead of the read-only preset", got)
	}
	h.contains("[3 Done]", "Setup complete", "## HackerOne access (h1ctl)", "h1ctl guide prints it again")
	h.press("c")
	if !slices.Contains(h.effects, tea.SetClipboard(guide.Snippet("en"))()) {
		t.Error("c did not copy the guide snippet")
	}
	h.contains("Copied to the clipboard.")
	h.press("enter")
	h.contains("[1 Permissions]", "signed")
	// The first save creates the config, so the summary reports how the
	// chosen read-only preset differs from the defaults: the three draft
	// tools and the two submission tools go from ask to deny.
	want := "Created config: 5 changes from the defaults: intents.create ask->deny, intents.update ask->deny, " +
		"intents.attach ask->deny, intents.submit ask->deny, and 1 more"
	if got := h.m.summary(); got != want {
		t.Errorf("session summary = %q, want %q", got, want)
	}
}

func TestWizard401Guidance(t *testing.T) {
	b := newFakeBackend(t)
	firstRun(b)
	b.loginErr = fmt.Errorf("verify: %w", ErrUnauthorized)
	h := newHarness(t, b, noColorEnv(), 80, 24)
	typeCredentials(h)
	h.press("enter")
	h.contains("[1 Login]",
		"HackerOne rejected these credentials (401).",
		"not your email address",
		"hackerone.com/settings/api_token/edit",
		"Organization (Customer API) tokens do not work")
	h.press("backspace")
	h.lacks("(401)")
}

func TestWizardBackNavigation(t *testing.T) {
	b := newFakeBackend(t)
	firstRun(b)
	b.account = Account{LoggedIn: true, Username: "alice", Source: config.SourceKeychain}
	h := newHarness(t, b, noColorEnv(), 80, 24)
	h.contains("Logged in as @alice (keychain). Press enter to continue")
	h.press("enter")
	if len(b.logins) != 0 {
		t.Error("an existing login was re-checked without new credentials")
	}
	h.contains("[2 Choose preset]")
	h.press("esc")
	h.contains("[1 Login]")
	h.press("enter", "enter")
	h.contains("[3 Done]")
	h.press("esc")
	h.contains("[2 Choose preset]")
	h.press("esc", "esc")
	if !h.quit {
		t.Error("esc on step 1 should quit")
	}
}

// The wide-terminal card around a step never costs the step its content:
// when the card would cut lines, the step goes full width instead, and on
// the last step the blank lines give way before the snippet does.
func TestWizardStepsFitShortTerminals(t *testing.T) {
	for _, tc := range []struct {
		name  string
		w, h  int
		setup func(b *fakeBackend)
		drive func(h *harness)
		want  []string
	}{
		{"401 guidance", 120, 24, func(b *fakeBackend) { b.loginErr = ErrUnauthorized },
			func(h *harness) { typeCredentials(h); h.press("enter") },
			[]string{"Organization (Customer API) tokens do not work"}},
		{"token field", 100, 16, nil, typeCredentials, []string{"****************WXYZ_"}},
		{"selected preset", 120, 18, nil,
			func(h *harness) { typeCredentials(h); h.press("enter", "down", "down") },
			[]string{"▎ Ask everything"}},
		{"snippet and hint", 100, 14, nil,
			func(h *harness) { typeCredentials(h); h.press("enter", "enter") },
			[]string{"## HackerOne access (h1ctl)", "c copies it."}},
		{"hint at the smallest size", minWidth, minHeight, nil,
			func(h *harness) { typeCredentials(h); h.press("enter", "enter") },
			[]string{"c copies it."}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newFakeBackend(t)
			firstRun(b)
			if tc.setup != nil {
				tc.setup(b)
			}
			h := newHarness(t, b, unicodeEnv(), tc.w, tc.h)
			tc.drive(h)
			h.contains(tc.want...)
		})
	}
}

func TestWizardJapaneseFromLocale(t *testing.T) {
	b := newFakeBackend(t)
	firstRun(b)
	h := newHarness(t, b, env{"TERM": "xterm", "LANG": "ja_JP.UTF-8"}, 80, 24)
	h.contains("1 ログイン")
	typeCredentials(h)
	h.press("enter", "enter", "c")
	if !slices.Contains(h.effects, tea.SetClipboard(guide.Snippet("ja"))()) {
		t.Error("c did not copy the Japanese snippet")
	}
	if got := b.saves[0].cfg.Display.Language; got != config.LangJA {
		t.Errorf("saved language %s, want ja", got)
	}
}
