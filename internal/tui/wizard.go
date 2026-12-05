package tui

import (
	"errors"
	"strings"

	tea "charm.land/bubbletea/v2"

	"github.com/Aero123421/h1ctl/internal/config"
	"github.com/Aero123421/h1ctl/internal/guide"
)

type wizardStep int

const (
	wizLogin wizardStep = iota
	wizPreset
	wizDone
)

var wizardTitles = []msgID{mWizStep1, mWizStep2, mWizStep3}

// wizard is the first-run setup: log in, choose a preset (saved and
// signed), then show the agent instructions. It replaces the tabs until
// the user finishes it.
type wizard struct {
	step   wizardStep
	form   loginForm
	preset int
	saving bool
	err    error
	scroll int
}

func newWizard() *wizard { return &wizard{form: newLoginForm(), preset: recommendedPreset()} }

func (w *wizard) busy() bool { return w.form.busy || w.saving }

func (w *wizard) context(Model) keyCtx {
	switch {
	case w.busy():
		return ctxBusy
	case w.step == wizPreset:
		return ctxWizardPreset
	case w.step == wizDone:
		return ctxWizardDone
	}
	return ctxWizardLogin
}

func (w *wizard) key(m *Model, msg tea.KeyPressMsg) tea.Cmd {
	if w.busy() {
		return nil
	}
	switch w.step {
	case wizLogin:
		w.form.allowSkip = !m.acct.acct.LoggedIn
		if !w.form.allowSkip && w.form.focus == 2 {
			w.form.focus = 0
		}
		switch {
		case is(msg, keyEsc):
			return tea.Quit
		case w.form.key(msg):
			if w.form.skipping() || (w.form.empty() && m.acct.acct.LoggedIn) {
				w.step = wizPreset
				return nil
			}
			return w.form.submit(m)
		}
	case wizPreset:
		switch {
		case is(msg, keyEsc):
			w.step, w.err = wizLogin, nil
		case is(msg, keyMove):
			w.preset = max(0, min(len(config.Presets())-1, w.preset+direction(msg)))
		case is(msg, keyEnter):
			cfg := config.Presets()[w.preset].Apply(config.Default())
			cfg.Display = m.st.draft.Display
			w.saving, w.err = true, nil
			return m.saveCmd(cfg)
		}
	case wizDone:
		switch {
		case is(msg, keyEsc):
			w.step = wizPreset
		case is(msg, keyCopy):
			return tea.Batch(tea.SetClipboard(guide.Snippet(string(m.lang()))), m.notify(toastInfo, tr(m.lang(), mCopied)))
		case is(msg, keyMove):
			lines, h := w.snippet(*m, m.theme())
			w.scroll = max(0, min(w.scroll+direction(msg), scrollMax(len(lines), h)))
		case is(msg, keyEnter):
			m.wizard = nil
		}
	}
	return nil
}

func (w *wizard) paste(_ *Model, s string) {
	if w.step == wizLogin && !w.busy() {
		w.form.paste(s)
	}
}

func (w *wizard) loggedIn(m *Model, msg loginMsg) tea.Cmd {
	w.form.busy = false
	if msg.err != nil {
		w.form.err = msg.err
		return nil
	}
	w.form = newLoginForm()
	w.step = wizPreset
	return m.notify(toastInfo, trf(m.lang(), mLoggedInFmt, msg.acct.Username))
}

func (w *wizard) saved(m *Model, msg saveMsg) tea.Cmd {
	w.saving = false
	if msg.err != nil {
		w.err = msg.err
		return nil
	}
	m.commit(msg.cfg)
	w.step, w.scroll = wizDone, 0
	return nil
}

// Wizard geometry: the header (bar, stepper and hairline) and the footer
// around the step body. On wide terminals a step sits in a centered card,
// which costs a blank line above it, its border and its padding.
const (
	wizardChrome   = 3 + footerLines
	wizardCardW    = 84
	wizardCardRows = 1 + 2 + 2
	// minSnippetRows is the smallest snippet window worth a card or blank
	// lines around the code block.
	minSnippetRows = 8
)

// wizardCard is the centered card a step sits in on wide terminals.
func wizardCard(cols int) box { return box{w: min(cols-2*margin, wizardCardW), padX: 2, padY: 1} }

// frame places the current step: in a centered card on wide terminals when
// the card leaves the step every line it needs (for the scrolling snippet,
// a useful window), across the whole body otherwise.
func (w *wizard) frame(m Model, th theme) (bw, bh int, card bool) {
	cols, rows := m.size()
	if cols >= wideWidth {
		cw, ch := wizardCard(cols).textW(), rows-wizardChrome-wizardCardRows
		var fits bool
		if w.step == wizDone {
			fits, _ = doneLayout(th, m.lang(), cw, ch)
		} else {
			fits = len(w.body(m, th, cw, ch)) <= ch
		}
		if fits {
			return cw, ch, true
		}
	}
	return cols - 2*margin, max(1, rows-wizardChrome), false
}

// body renders the current step for a text area of bw x bh cells.
func (w *wizard) body(m Model, th theme, bw, bh int) []string {
	switch w.step {
	case wizPreset:
		return w.presetBody(m, th, bw)
	case wizDone:
		return w.doneBody(m, th, bw, bh)
	}
	return w.loginBody(m, th, bw)
}

func (w *wizard) view(m Model, th theme, cols, rows int) []string {
	lang := m.lang()
	bw, bh, card := w.frame(m, th)
	out := []string{
		th.fill(" "+th.badge(tr(lang, mAppName))+" "+th.secondary.Render(tr(lang, mWizTitle)), th.p.elevated, cols),
		indent(w.stepper(th, lang)),
		indent(th.rule(cols - 2*margin)),
	}
	body := w.body(m, th, bw, bh)
	body = body[:min(len(body), bh)]
	if card {
		frame := wizardCard(cols)
		frame.edge = th.p.border
		boxed := th.card(body, frame)
		left := strings.Repeat(" ", max(0, (cols-frame.w)/2))
		body = []string{""}
		for _, l := range boxed {
			body = append(body, left+l)
		}
	} else {
		for i := range body {
			body[i] = indent(body[i])
		}
	}
	out = append(out, padLines(body, rows-wizardChrome)...)
	return append(out, m.statusLine(th, cols), indent(footerLine(th, lang, w.context(m), cols-2*margin)))
}

// stepper shows the three steps: done ones tinted, the current one as a
// pill (bracketed without color), the rest muted.
func (w *wizard) stepper(th theme, lang config.Language) string {
	parts := make([]string, len(wizardTitles))
	for i, id := range wizardTitles {
		label := tr(lang, id)
		switch step := wizardStep(i); {
		case step == w.step:
			parts[i] = th.pill(toneInfo, label)
		case step < w.step:
			parts[i] = th.chip(toneOK, label)
		default:
			parts[i] = th.muted.Render(" " + label + " ")
		}
	}
	return strings.Join(parts, th.edge().Render(" "+strings.Repeat(th.g.rule, 2)+" "))
}

func (w *wizard) loginBody(m Model, th theme, bw int) []string {
	lang := m.lang()
	w.form.allowSkip = !m.acct.acct.LoggedIn
	if !w.form.allowSkip && w.form.focus == 2 {
		w.form.focus = 0
	}
	body := append(wrapStyled(th.plain, tr(lang, mWizWelcome), bw, 3), "")
	if a := m.acct.acct; a.LoggedIn {
		src := tr(lang, mSourceKeychain)
		if a.Source == config.SourceEnv {
			src = tr(lang, mSourceEnv)
		}
		body = append(body, th.callout(toneOK, wrapStyled(th.ok, trf(lang, mWizLoggedInFmt, disp(a.Username), src), bw-2, 2), bw)...)
		body = append(body, "")
	}
	return append(body, w.form.lines(m, th, bw)...)
}

func (w *wizard) presetBody(m Model, th theme, bw int) []string {
	lang := m.lang()
	body := append(wrapStyled(th.plain, tr(lang, mWizPresetIntro), bw, 3), "")
	body = append(body, presetLines(th, lang, w.preset, bw)...)
	note := func(s string) []string {
		return append([]string{""}, th.callout(toneDanger, wrapStyled(th.danger, s, bw-2, 3), bw)...)
	}
	switch {
	case w.saving:
		body = append(body, "", th.accent.Render(th.spinnerFrame(m.frame))+" "+th.secondary.Render(tr(lang, mSaving)))
	case errors.Is(w.err, config.ErrConflict):
		body = append(body, note(tr(lang, mSaveConflict))...)
	case w.err != nil:
		body = append(body, note(trf(lang, mSaveFailedFmt, disp(w.err.Error())))...)
	}
	return body
}

// doneHead is the text above the snippet on the last step; roomy adds
// blank lines around the introduction.
func doneHead(th theme, lang config.Language, bw int, roomy bool) []string {
	head := th.callout(toneOK, []string{th.ok.Bold(true).Render(clip(tr(lang, mWizDone), bw-2))}, bw)
	intro := wrapStyled(th.plain, tr(lang, mWizSnippetIntro), bw, 2)
	if !roomy {
		return append(head, intro...)
	}
	return append(append(append(head, ""), intro...), "")
}

// doneLayout fits the last step into bh lines: with blank lines and a
// padded code block while the snippet keeps a useful window, packed tight
// otherwise. h is the snippet's scroll window, range indicator included.
func doneLayout(th theme, lang config.Language, bw, bh int) (roomy bool, h int) {
	// Roomy: the block's two padding lines, then a blank line and the hint.
	if h := bh - len(doneHead(th, lang, bw, true)) - 4; h >= minSnippetRows {
		return true, h
	}
	// Tight: the hint right under the block.
	return false, max(2, bh-len(doneHead(th, lang, bw, false))-1)
}

// snippetLines is the agent instructions wrapped for the code block.
func snippetLines(lang config.Language, bw int) []string {
	var lines []string
	for _, l := range strings.Split(strings.TrimRight(guide.Snippet(string(lang)), "\n"), "\n") {
		if l == "" {
			lines = append(lines, "")
			continue
		}
		lines = append(lines, wrap(l, bw-4)...)
	}
	return lines
}

// snippet returns the wrapped agent instructions and their scroll window
// on the last step, as View lays it out.
func (w *wizard) snippet(m Model, th theme) ([]string, int) {
	bw, bh, _ := w.frame(m, th)
	_, h := doneLayout(th, m.lang(), bw, bh)
	return snippetLines(m.lang(), bw), h
}

// doneBody shows the agent instructions in a code block on a quiet surface
// behind a stripe, scrolled to the user's position.
func (w *wizard) doneBody(m Model, th theme, bw, bh int) []string {
	lang := m.lang()
	roomy, h := doneLayout(th, lang, bw, bh)
	lines := snippetLines(lang, bw)
	shown, _ := scrolled(th, lang, lines, w.scroll, h)
	var more []string
	if len(lines) > h {
		shown, more = shown[:len(shown)-1], shown[len(shown)-1:]
	}
	var block []string
	for _, l := range shown {
		block = append(block, " "+th.plain.Render(l))
	}
	if roomy {
		block = append(append([]string{""}, block...), "")
	}
	body := append(doneHead(th, lang, bw, roomy), th.aside(toneNeutral, block, bw)...)
	body = append(body, more...)
	if roomy {
		body = append(body, "")
	}
	return append(body, th.muted.Render(clip(tr(lang, mWizCopyHint), bw)))
}
