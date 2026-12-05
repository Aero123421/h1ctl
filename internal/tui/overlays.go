package tui

import (
	"errors"
	"slices"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/Aero123421/h1ctl/internal/config"
	"github.com/Aero123421/h1ctl/internal/tools"
)

// scrolled windows lines at off for h lines and appends a range indicator
// when they do not all fit and h >= 2. It always returns at most h lines so
// footer guidance below the list is never pushed off small dialogs.
func scrolled(th theme, lang config.Language, lines []string, off, h int) ([]string, int) {
	if h <= 0 {
		return nil, 0
	}
	if len(lines) <= h {
		return lines, 0
	}
	if h == 1 {
		off = max(0, min(off, len(lines)-1))
		return append([]string{}, window(lines, off, 1)...), off
	}
	h--
	off = max(0, min(off, len(lines)-h))
	out := append([]string{}, window(lines, off, h)...)
	return append(out, th.muted.Render(trf(lang, mRangeFmt, off+1, off+len(out), len(lines)))), off
}

// scrollMax is the largest offset scrolled can show for n lines in h.
func scrollMax(n, h int) int {
	if h <= 0 || n <= h {
		return 0
	}
	if h == 1 {
		return n - 1
	}
	return n - (h - 1)
}

// helpOverlay is the full keybinding table from keys.go.
type helpOverlay struct{ scroll int }

func (o *helpOverlay) context(Model) keyCtx { return ctxHelp }
func (o *helpOverlay) busy() bool           { return false }
func (o *helpOverlay) tone(Model) tone      { return toneInfo }

func (o *helpOverlay) key(m *Model, msg tea.KeyPressMsg) tea.Cmd {
	switch {
	case is(msg, keyEsc), is(msg, keyHelp):
		m.overlay = nil
	case is(msg, keyMove):
		_, h := m.overlaySize()
		o.scroll = max(0, min(o.scroll+direction(msg), scrollMax(len(bindings), h)))
	}
	return nil
}

func (o *helpOverlay) view(m Model, th theme, w, h int) (string, []string) {
	lines, _ := scrolled(th, m.lang(), helpLines(th, m.lang(), w), o.scroll, h)
	return tr(m.lang(), mHelpTitle), lines
}

// presetsOverlay stages one of config.Presets().
type presetsOverlay struct{ cursor int }

func recommendedPreset() int {
	return max(0, slices.IndexFunc(config.Presets(), func(p config.Preset) bool { return p.Recommended }))
}

func newPresetsOverlay() *presetsOverlay { return &presetsOverlay{cursor: recommendedPreset()} }

func (o *presetsOverlay) context(Model) keyCtx { return ctxPresets }
func (o *presetsOverlay) busy() bool           { return false }
func (o *presetsOverlay) tone(Model) tone      { return toneInfo }

func (o *presetsOverlay) key(m *Model, msg tea.KeyPressMsg) tea.Cmd {
	presets := config.Presets()
	switch {
	case is(msg, keyEsc):
		m.overlay = nil
	case is(msg, keyMove):
		o.cursor = max(0, min(len(presets)-1, o.cursor+direction(msg)))
	case is(msg, keyEnter):
		p := presets[o.cursor]
		name := p.Name.In(string(m.lang()))
		m.stage(name, func(c *config.Config) { *c = p.Apply(*c) })
		m.overlay = nil
		return m.notify(toastInfo, trf(m.lang(), mPresetStagedFmt, name))
	}
	return nil
}

func (o *presetsOverlay) view(m Model, th theme, w, _ int) (string, []string) {
	lines := presetLines(th, m.lang(), o.cursor, w)
	lines = append(lines, "")
	lines = append(lines, mutedLines(th, wrap(tr(m.lang(), mPresetsNote), w))...)
	return tr(m.lang(), mPresetsTitle), lines
}

// presetLines lists the presets as selectable cards: a name line and up to
// two summary lines each. The wizard shares it.
func presetLines(th theme, lang config.Language, cursor, w int) []string {
	var out []string
	for i, p := range config.Presets() {
		selected := i == cursor
		name := th.plain
		if selected {
			name = th.title
		}
		parts := []string{th.marker(selected), name.Render(p.Name.In(string(lang)))}
		if p.Recommended {
			parts = append(parts, "  "+th.pill(toneOK, tr(lang, mRecommended)))
		}
		out = append(out, rowLine(th, parts, selected, w))
		for _, l := range wrapMax(p.Summary.In(string(lang)), w-4, 2) {
			line := "    " + th.secondary.Render(l)
			if selected && !th.noColor {
				// The whole card of the selected preset sits on the
				// selected surface; with Unicode its bar runs down the card.
				bar := "  "
				if !th.g.ascii {
					bar = th.marker(true)
				}
				line = th.fill(bar+"  "+th.secondary.Render(l), th.p.selected, w)
			}
			out = append(out, line)
		}
	}
	return out
}

func mutedLines(th theme, lines []string) []string {
	out := make([]string, len(lines))
	for i, l := range lines {
		out[i] = th.muted.Render(l)
	}
	return out
}

// reviewOverlay lists every staged change before saving. Stricter and
// neutral changes save with enter or y; anything looser saves only with y.
// When re-signing a tampered config, only y saves, even with no changes.
type reviewOverlay struct {
	resign   bool
	scroll   int
	rejected bool
	saving   bool
	err      error
}

func (o *reviewOverlay) busy() bool { return o.saving }

func hasAllowedSubmission(c config.Config) bool {
	for _, t := range tools.All() {
		if t.Submission() && c.Permission(t) == tools.Allow {
			return true
		}
	}
	return false
}

func submissionScopeLabel(lang config.Language, p config.Programs) string {
	if p.Mode == config.ProgramsListed {
		return trf(lang, mListedFmt, len(p.Allowlist))
	}
	return string(config.ProgramsAll)
}

// tone warns in the border when saving needs y: looser changes, an allowed
// submission tool, or re-signing a config that was tampered with.
func (o *reviewOverlay) tone(m Model) tone {
	if o.resign || m.st.HasRiskierChange() || hasAllowedSubmission(m.st.draft) {
		return toneDanger
	}
	return toneInfo
}

func (o *reviewOverlay) context(m Model) keyCtx {
	switch {
	case o.saving:
		return ctxBusy
	case o.resign || m.st.HasRiskierChange() || hasAllowedSubmission(m.st.draft):
		return ctxReviewLooser
	}
	return ctxReview
}

func (o *reviewOverlay) key(m *Model, msg tea.KeyPressMsg) tea.Cmd {
	if o.saving {
		return nil
	}
	switch {
	case is(msg, keyEsc):
		m.overlay = nil
	case is(msg, keyMove):
		w, h := m.overlaySize()
		th := m.theme()
		_, listH := o.layout(*m, th, w, h)
		rows := changeLines(th, m.lang(), m.st.Diff(), w)
		o.scroll = max(0, min(o.scroll+direction(msg), scrollMax(len(rows), listH)))
	case is(msg, keyYes):
		return o.save(m)
	case is(msg, keyEnter):
		if o.resign || m.st.HasRiskierChange() || hasAllowedSubmission(m.st.draft) {
			o.rejected = true
			return nil
		}
		return o.save(m)
	}
	return nil
}

func (o *reviewOverlay) save(m *Model) tea.Cmd {
	o.saving, o.err, o.rejected = true, nil, false
	return m.saveCmd(m.st.draft)
}

// layout returns the lines under the change list and how many change rows
// fit above them.
func (o *reviewOverlay) layout(m Model, th theme, w, h int) ([]string, int) {
	lang := m.lang()
	note := func(t tone, s string, n int) []string {
		return th.callout(t, wrapStyled(th.text(t), s, w-2, n), w)
	}
	var foot []string
	if !o.saving && o.err == nil && hasAllowedSubmission(m.st.draft) {
		scope := submissionScopeLabel(lang, m.st.draft.Programs)
		foot = append(foot, note(toneDanger, trf(lang, mReviewSubmissionAllowFmt, scope), 2)...)
	}
	errMax := max(1, h-2)
	if h <= 3 {
		errMax = max(1, h)
	} else if errMax < 3 {
		errMax = 3
	}
	switch {
	case o.saving:
		foot = []string{th.accent.Render(th.spinnerFrame(m.frame)) + " " + th.secondary.Render(tr(lang, mSaving))}
	case o.err != nil && errors.Is(o.err, config.ErrConflict):
		foot = note(toneDanger, tr(lang, mSaveConflict), errMax)
	case o.err != nil:
		foot = note(toneDanger, trf(lang, mSaveFailedFmt, disp(o.err.Error())), errMax)
	case o.rejected:
		foot = append(foot, note(toneWarn, tr(lang, mReviewEnterRejected), 2)...)
	case o.resign:
		foot = append(foot, note(toneWarn, tr(lang, mResignNote), 2)...)
	case m.st.HasRiskierChange():
		foot = append(foot, note(toneDanger, tr(lang, mReviewLooserNote), 2)...)
	case hasAllowedSubmission(m.st.draft):
		foot = append(foot, note(toneDanger, tr(lang, mReviewSubmissionOnlyY), 2)...)
	default:
		foot = append(foot, note(toneOK, tr(lang, mReviewStricterNote), 2)...)
	}
	listH := h - len(foot) - 1
	if listH <= 0 {
		return foot, 0
	}
	return append([]string{""}, foot...), listH
}

// wrapStyled wraps s to at most n lines of w cells, each rendered in style.
func wrapStyled(style lipgloss.Style, s string, w, n int) []string {
	lines := wrapMax(s, w, n)
	for i, l := range lines {
		lines[i] = style.Render(l)
	}
	return lines
}

func (o *reviewOverlay) view(m Model, th theme, w, h int) (string, []string) {
	lang := m.lang()
	changes := m.st.Diff()
	title := trf(lang, mReviewTitleFmt, len(changes))
	if o.resign {
		title = tr(lang, mResignTitle)
	}
	foot, listH := o.layout(m, th, w, h)
	rows := changeLines(th, lang, changes, w)
	if len(rows) == 0 {
		rows = []string{th.muted.Render(tr(lang, mResignEmpty))}
	}
	lines, _ := scrolled(th, lang, rows, o.scroll, listH)
	return title, append(lines, foot...)
}

// changeLines renders each change as key, from -> to, and a risk pill,
// with a "!" marker in front of looser changes. A change too long for its
// column moves under the key and wraps there in full: the review never
// hides any part of a value it asks the user to approve (a tampered proxy
// URL can put its real host at the very end). When re-signing a tampered
// config the values come from the unverified file.
func changeLines(th theme, lang config.Language, changes []config.Change, w int) []string {
	keys := make([]string, len(changes))
	whats := make([]string, len(changes))
	plain := make([]string, len(changes))
	keyW, whatW := 0, 0
	for i, c := range changes {
		keys[i] = disp(c.Key)
		to := th.text(riskTone(c.Risk))
		if c.Risk == config.Neutral {
			to = th.plain
		}
		switch c.Kind {
		case config.ChangeAdd:
			plain[i] = "+ " + disp(c.To)
			whats[i] = to.Render(plain[i])
		case config.ChangeRemove:
			plain[i] = "- " + disp(c.From)
			whats[i] = to.Render(plain[i])
		default:
			plain[i] = disp(c.From) + " -> " + disp(c.To)
			whats[i] = th.secondary.Render(disp(c.From)+" -> ") + to.Render(disp(c.To))
		}
		keyW = max(keyW, width(keys[i]))
		whatW = max(whatW, width(whats[i]))
	}
	keyW = min(keyW, w/2)
	labelW := max(width(tr(lang, mRiskLooser)), width(tr(lang, mRiskStricter)), width(tr(lang, mRiskNeutral))) + 2
	whatW = min(whatW, max(1, w-keyW-labelW-6))
	out := make([]string, 0, len(changes))
	for i, c := range changes {
		mark, label := "  ", tr(lang, mRiskNeutral)
		switch c.Risk {
		case config.Looser:
			mark, label = th.danger.Render("!")+" ", tr(lang, mRiskLooser)
		case config.Stricter:
			label = tr(lang, mRiskStricter)
		}
		pill := th.pill(riskTone(c.Risk), label)
		if width(whats[i]) <= whatW {
			out = append(out, mark+th.plain.Render(padRight(clip(keys[i], keyW), keyW))+"  "+padRight(whats[i], whatW)+"  "+pill)
			continue
		}
		keyCol := keyW + 2 + whatW
		out = append(out, mark+th.plain.Render(padRight(clip(keys[i], keyCol), keyCol))+"  "+pill)
		for _, l := range wrap(plain[i], max(1, w-4)) {
			out = append(out, "    "+th.plain.Render(l))
		}
	}
	return out
}

// quitOverlay confirms discarding staged changes.
type quitOverlay struct{}

func (o *quitOverlay) context(Model) keyCtx { return ctxQuit }
func (o *quitOverlay) busy() bool           { return false }
func (o *quitOverlay) tone(Model) tone      { return toneWarn }

func (o *quitOverlay) key(m *Model, msg tea.KeyPressMsg) tea.Cmd {
	switch {
	case is(msg, keyYes):
		return tea.Quit
	case is(msg, keyEsc):
		m.overlay = nil
	}
	return nil
}

func (o *quitOverlay) view(m Model, th theme, w, _ int) (string, []string) {
	lang := m.lang()
	msg := tr(lang, mQuitDiscardReset)
	if n := len(m.st.Diff()); n > 0 {
		msg = trf(lang, mQuitDiscardFmt, n)
	}
	return tr(lang, mQuitTitle), th.callout(toneWarn, wrapStyled(th.warn, msg, w-2, 2), w)
}

// logoutOverlay confirms deleting the stored credentials.
type logoutOverlay struct {
	pending bool
	err     error
}

func (o *logoutOverlay) busy() bool { return o.pending }

func (o *logoutOverlay) tone(Model) tone { return toneWarn }

func (o *logoutOverlay) context(Model) keyCtx {
	if o.pending {
		return ctxBusy
	}
	return ctxLogout
}

func (o *logoutOverlay) key(m *Model, msg tea.KeyPressMsg) tea.Cmd {
	if o.pending {
		return nil
	}
	switch {
	case is(msg, keyYes):
		o.pending, o.err = true, nil
		b := m.backend
		return func() tea.Msg { return logoutMsg{b.Logout()} }
	case is(msg, keyEsc):
		m.overlay = nil
	}
	return nil
}

func (o *logoutOverlay) view(m Model, th theme, w, _ int) (string, []string) {
	lang := m.lang()
	lines := wrapStyled(th.plain, trf(lang, mLogoutConfirmFmt, disp(m.acct.acct.Username)), w, 4)
	switch {
	case o.pending:
		lines = append(lines, "", th.accent.Render(th.spinnerFrame(m.frame))+" "+th.secondary.Render(tr(lang, mLoggingOut)))
	case o.err != nil:
		lines = append(lines, "")
		lines = append(lines, th.callout(toneDanger, wrapStyled(th.danger, trf(lang, mLogoutErrFmt, disp(o.err.Error())), w-2, 2), w)...)
	}
	return tr(lang, mLogoutTitle), lines
}
