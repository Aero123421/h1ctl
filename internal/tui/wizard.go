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
		switch {
		case is(msg, keyEsc):
			return tea.Quit
		case w.form.key(msg):
			if w.form.empty() && m.acct.acct.LoggedIn {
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

// wizardChrome is the step header (2 lines) and footer (3 lines).
const wizardChrome = 5

func (w *wizard) view(m Model, th theme, cols, rows int) []string {
	lang := m.lang()
	steps := make([]string, len(wizardTitles))
	for i, id := range wizardTitles {
		if wizardStep(i) == w.step {
			steps[i] = th.tabOn.Render("[" + tr(lang, id) + "]")
		} else {
			steps[i] = th.tabOff.Render(" " + tr(lang, id) + " ")
		}
	}
	out := []string{clip(th.accent.Render(tr(lang, mWizTitle))+"   "+strings.Join(steps, tabGap), cols), th.rule(cols)}
	var body []string
	switch w.step {
	case wizLogin:
		body = w.loginBody(m, th, cols)
	case wizPreset:
		body = w.presetBody(m, th, cols)
	case wizDone:
		body = w.doneBody(m, th)
	}
	out = append(out, padLines(body, rows-wizardChrome)...)
	return append(out, th.rule(cols), footerLine(th, lang, w.context(m), cols), m.statusLine(th, cols))
}

func (w *wizard) loginBody(m Model, th theme, cols int) []string {
	lang := m.lang()
	body := append(wrap(tr(lang, mWizWelcome), cols), "")
	if a := m.acct.acct; a.LoggedIn {
		src := tr(lang, mSourceKeychain)
		if a.Source == config.SourceEnv {
			src = tr(lang, mSourceEnv)
		}
		body = append(body, wrapStyled(th.ok, trf(lang, mWizLoggedInFmt, disp(a.Username), src), cols, 2)...)
		body = append(body, "")
	}
	return append(body, w.form.lines(m, th, cols)...)
}

func (w *wizard) presetBody(m Model, th theme, cols int) []string {
	lang := m.lang()
	body := append(wrap(tr(lang, mWizPresetIntro), cols), "")
	body = append(body, presetLines(th, lang, w.preset, cols)...)
	switch {
	case w.saving:
		body = append(body, "", th.accent.Render(th.spinnerFrame(m.frame)+" "+tr(lang, mSaving)))
	case errors.Is(w.err, config.ErrConflict):
		body = append(body, "")
		body = append(body, wrapStyled(th.danger, tr(lang, mSaveConflict), cols, 3)...)
	case w.err != nil:
		body = append(body, "")
		body = append(body, wrapStyled(th.danger, trf(lang, mSaveFailedFmt, disp(w.err.Error())), cols, 3)...)
	}
	return body
}

// doneHead is the text above the snippet on the last step.
func doneHead(th theme, lang config.Language, cols int) []string {
	head := []string{th.ok.Render(clip(tr(lang, mWizDone), cols)), ""}
	return append(head, wrap(tr(lang, mWizSnippetIntro), cols)...)
}

// snippet returns the wrapped agent instructions and how many of their
// lines fit on the last step.
func (w *wizard) snippet(m Model, th theme) ([]string, int) {
	cols, rows := m.size()
	lang := m.lang()
	var lines []string
	for _, l := range strings.Split(strings.TrimRight(guide.Snippet(string(lang)), "\n"), "\n") {
		if l == "" {
			lines = append(lines, "")
			continue
		}
		lines = append(lines, wrap(l, cols-4)...)
	}
	h := rows - wizardChrome - len(doneHead(th, lang, cols)) - 2
	return lines, max(1, h)
}

func (w *wizard) doneBody(m Model, th theme) []string {
	cols, _ := m.size()
	lang := m.lang()
	body := doneHead(th, lang, cols)
	lines, h := w.snippet(m, th)
	bar := th.muted.Render(th.g.border.Left) + " "
	for _, l := range lines {
		body = append(body, "  "+bar+l)
	}
	shown, _ := scrolled(th, lang, body[len(body)-len(lines):], w.scroll, h)
	body = append(body[:len(body)-len(lines)], shown...)
	return append(body, "", th.muted.Render(clip(tr(lang, mWizCopyHint), cols)))
}
