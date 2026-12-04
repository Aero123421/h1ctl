package tui

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"unicode"

	"github.com/mattn/go-runewidth"

	"github.com/Aero123421/h1ctl/internal/config"
	"github.com/Aero123421/h1ctl/internal/guide"
)

var verb = regexp.MustCompile(`%[-+# 0]*[0-9]*[a-zA-Z]`)

// Every message exists in both languages with the same format verbs, and
// none can break alignment or the terminal.
func TestMessagesAreBilingualAndSafe(t *testing.T) {
	if len(messages) != int(msgCount) {
		t.Errorf("%d messages for %d IDs", len(messages), msgCount)
	}
	for id := range msgCount {
		m, ok := messages[id]
		if !ok || m.EN == "" || m.JA == "" {
			t.Errorf("message %d lacks a translation: %+v", id, m)
			continue
		}
		if en, ja := verb.FindAllString(m.EN, -1), verb.FindAllString(m.JA, -1); strings.Join(en, " ") != strings.Join(ja, " ") {
			t.Errorf("message %d: EN verbs %v, JA verbs %v", id, en, ja)
		}
		checkSafeText(t, m.EN)
		checkSafeText(t, m.JA)
		// Toasts and log lines escape whole lines that embed raw values,
		// so the catalog text itself must pass disp unchanged.
		for _, s := range []string{m.EN, m.JA} {
			if got := disp(s); got != s {
				t.Errorf("message %d changes when escaped: %q -> %q", id, s, got)
			}
		}
	}
}

func checkSafeText(t *testing.T, s string) {
	t.Helper()
	for _, r := range s {
		if runewidth.IsAmbiguousWidth(r) || unicode.IsControl(r) {
			t.Errorf("%q contains rune %U (ambiguous width or control)", s, r)
		}
	}
}

// The agent snippet is shown on the last wizard step, including in ASCII
// mode.
func TestGuideSnippetIsWidthSafe(t *testing.T) {
	for _, lang := range config.Languages() {
		for _, line := range strings.Split(guide.Snippet(string(lang)), "\n") {
			checkSafeText(t, line)
		}
	}
}

// Every message ID is used somewhere, so the catalog holds no dead strings.
func TestEveryMessageIsUsed(t *testing.T) {
	src, err := os.ReadFile("i18n.go")
	if err != nil {
		t.Fatal(err)
	}
	decl := regexp.MustCompile(`(?m)^\t([mv][A-Z0-9][A-Za-z0-9]*)$`)
	files, _ := filepath.Glob("*.go")
	var code strings.Builder
	for _, f := range files {
		if f == "i18n.go" || strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		code.Write(b)
	}
	for _, m := range decl.FindAllStringSubmatch(string(src), -1) {
		if !regexp.MustCompile(`\b` + m[1] + `\b`).MatchString(code.String()) {
			t.Errorf("message %s is never used", m[1])
		}
	}
}

// Toasts share one status line, so each must fit 80 columns with
// realistic arguments in both languages.
func TestToastsFitEightyColumns(t *testing.T) {
	toasts := []struct {
		id   msgID
		args []any
	}{
		{mHumanOnlyToastFmt, []any{"reports.create"}},
		{mUseChangeKeysFmt, []any{"left/right h/l"}},
		{mNothingToUndo, nil},
		{mUndoneFmt, []any{"programs.allowlist +acme-corp, programs.allowlist +wonka, +3"}},
		{mNoChanges, nil},
		{mSaveDisabledNoKeychain, nil},
		{mSaveDisabledUnverifiable, nil},
		{mCtrlCWarnFmt, []any{20}},
		{mFilterOnPermissions, nil},
		{mSavedCountFmt, []any{20}},
		{mRecovered, nil},
		{mResetOnlyTampered, nil},
		{mLoggedInFmt, []any{"a-rather-long-username"}},
		{mLoggedOut, nil},
		{mCopied, nil},
		{mLogNotBlocked, nil},
		{mLogNotToolFmt, []any{"config.recover"}},
		{mJumpedFmt, []any{"payments.earnings", "left/right h/l"}},
		{mPresetStagedFmt, []any{"Drafts allowed (ask)"}},
		{mPresetStagedFmt, []any{"下書きを許可 (確認あり)"}},
		{mConnOKFmt, []any{"19:30:00"}},
		{mConn401, nil},
		{mConnNoCreds, nil},
		{mLogoutEnv, nil},
	}
	for _, tc := range toasts {
		for _, lang := range config.Languages() {
			if s := trf(lang, tc.id, tc.args...); runewidth.StringWidth(s) > 80 {
				t.Errorf("%s toast is %d cells: %q", lang, runewidth.StringWidth(s), s)
			}
		}
	}
}
