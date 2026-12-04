package tui

import (
	"errors"
	"slices"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/Aero123421/h1ctl/internal/config"
)

// scrolled windows lines at off for h lines and appends a range indicator
// when they do not all fit. It returns the clamped offset.
func scrolled(th theme, lang config.Language, lines []string, off, h int) ([]string, int) {
	if len(lines) <= h {
		return lines, 0
	}
	h = max(1, h-1)
	off = max(0, min(off, len(lines)-h))
	out := append([]string{}, window(lines, off, h)...)
	return append(out, th.muted.Render(trf(lang, mRangeFmt, off+1, off+len(out), len(lines)))), off
}

// scrollMax is the largest offset scrolled can show for n lines in h.
func scrollMax(n, h int) int {
	if n <= h {
		return 0
	}
	return n - max(1, h-1)
}

// helpOverlay is the full keybinding table from keys.go.
type helpOverlay struct{ scroll int }

func (o *helpOverlay) context(Model) keyCtx { return ctxHelp }
func (o *helpOverlay) busy() bool           { return false }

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

func (o *helpOverlay) view(m Model, th theme, _, h int) (string, []string) {
	lines, _ := scrolled(th, m.lang(), helpLines(th, m.lang()), o.scroll, h)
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

// presetLines lists the presets with their summaries; the wizard shares it.
func presetLines(th theme, lang config.Language, cursor, w int) []string {
	var out []string
	for i, p := range config.Presets() {
		name := p.Name.In(string(lang))
		if p.Recommended {
			name += " " + tr(lang, mRecommended)
		}
		if i == cursor {
			out = append(out, th.selected.Render(padRight(clip("> "+name, w), w)))
		} else {
			out = append(out, "  "+th.accent.Render(clip(name, w-2)))
		}
		for _, l := range wrapMax(p.Summary.In(string(lang)), w-4, 2) {
			out = append(out, "    "+th.muted.Render(l))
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

func (o *reviewOverlay) context(m Model) keyCtx {
	switch {
	case o.saving:
		return ctxBusy
	case o.resign || m.st.HasRiskierChange():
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
		_, listH := o.layout(*m, m.theme(), w, h)
		o.scroll = max(0, min(o.scroll+direction(msg), scrollMax(len(m.st.Diff()), listH)))
	case is(msg, keyYes):
		return o.save(m)
	case is(msg, keyEnter):
		if o.resign || m.st.HasRiskierChange() {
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
	var foot []string
	switch {
	case o.saving:
		foot = []string{th.accent.Render(th.spinnerFrame(m.frame) + " " + tr(lang, mSaving))}
	case o.err != nil && errors.Is(o.err, config.ErrConflict):
		foot = wrapStyled(th.danger, tr(lang, mSaveConflict), w, 3)
	case o.err != nil:
		foot = wrapStyled(th.danger, trf(lang, mSaveFailedFmt, disp(o.err.Error())), w, 3)
	case o.rejected:
		foot = wrapStyled(th.warn, tr(lang, mReviewEnterRejected), w, 2)
	case o.resign:
		foot = wrapStyled(th.warn, tr(lang, mResignNote), w, 2)
	case m.st.HasRiskierChange():
		foot = wrapStyled(th.danger, tr(lang, mReviewLooserNote), w, 2)
	default:
		foot = wrapStyled(th.ok, tr(lang, mReviewStricterNote), w, 2)
	}
	return append([]string{""}, foot...), max(1, h-len(foot)-1)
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

// changeLines renders each change as key, from -> to, and a risk label
// with a "!" marker for looser changes. When re-signing a tampered config
// the values come from the unverified file.
func changeLines(th theme, lang config.Language, changes []config.Change, w int) []string {
	keys := make([]string, len(changes))
	whats := make([]string, len(changes))
	keyW, whatW := 0, 0
	for i, c := range changes {
		keys[i] = disp(c.Key)
		switch c.Kind {
		case config.ChangeAdd:
			whats[i] = "+ " + disp(c.To)
		case config.ChangeRemove:
			whats[i] = "- " + disp(c.From)
		default:
			whats[i] = disp(c.From) + " -> " + disp(c.To)
		}
		keyW = max(keyW, width(keys[i]))
		whatW = max(whatW, width(whats[i]))
	}
	keyW = min(keyW, w/2)
	labelW := max(width(tr(lang, mRiskLooser)), width(tr(lang, mRiskStricter)), width(tr(lang, mRiskNeutral)))
	whatW = min(whatW, max(1, w-keyW-labelW-6))
	out := make([]string, 0, len(changes))
	for i, c := range changes {
		mark, label := "  ", tr(lang, mRiskNeutral)
		switch c.Risk {
		case config.Looser:
			mark, label = "! ", tr(lang, mRiskLooser)
		case config.Stricter:
			label = tr(lang, mRiskStricter)
		}
		style := th.risk(c.Risk)
		line := style.Render(mark) + padRight(clip(keys[i], keyW), keyW) + "  " + padRight(clip(whats[i], whatW), whatW) + "  " + style.Render(label)
		out = append(out, line)
	}
	return out
}

// quitOverlay confirms discarding staged changes.
type quitOverlay struct{}

func (o *quitOverlay) context(Model) keyCtx { return ctxQuit }
func (o *quitOverlay) busy() bool           { return false }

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
	return tr(m.lang(), mQuitTitle), wrapStyled(th.warn, trf(m.lang(), mQuitDiscardFmt, len(m.st.Diff())), w, 2)
}

// logoutOverlay confirms deleting the stored credentials.
type logoutOverlay struct {
	pending bool
	err     error
}

func (o *logoutOverlay) busy() bool { return o.pending }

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
	lines := wrap(trf(lang, mLogoutConfirmFmt, disp(m.acct.acct.Username)), w)
	switch {
	case o.pending:
		lines = append(lines, "", th.accent.Render(th.spinnerFrame(m.frame)+" "+tr(lang, mLoggingOut)))
	case o.err != nil:
		lines = append(lines, "")
		lines = append(lines, wrapStyled(th.danger, trf(lang, mLogoutErrFmt, disp(o.err.Error())), w, 2)...)
	}
	return tr(lang, mLogoutTitle), lines
}
