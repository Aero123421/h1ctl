package tui

import (
	"context"
	"errors"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/Aero123421/h1ctl/internal/config"
)

// loginForm collects a username and an API token; the Settings overlay and
// the first wizard step share it. The token is never shown in full: all
// but its last four characters render as '*'.
type loginForm struct {
	user, token field
	focus       int
	allowSkip   bool
	busy        bool
	err         error
}

func newLoginForm() loginForm {
	return loginForm{user: field{limit: 256}, token: field{limit: 512, secret: true}}
}

func (f *loginForm) focused() *field {
	switch f.focus {
	case 0:
		return &f.user
	case 1:
		return &f.token
	default:
		return nil
	}
}

func (f loginForm) skipping() bool { return f.allowSkip && f.focus == 2 }

func (f loginForm) empty() bool { return f.user.String() == "" && f.token.String() == "" }

// key edits the form and reports whether enter asked to submit it.
func (f *loginForm) key(msg tea.KeyPressMsg) bool {
	stops := 2
	if f.allowSkip {
		stops = 3
	}
	switch {
	case msg.String() == "tab":
		f.focus = (f.focus + 1) % stops
	case arrow(msg) != 0:
		f.focus = (f.focus + arrow(msg) + stops) % stops
	case is(msg, keyEnter):
		return true
	default:
		if fl := f.focused(); fl != nil && fl.key(msg) {
			f.err = nil
		}
	}
	return false
}

func (f *loginForm) paste(s string) {
	if fl := f.focused(); fl != nil {
		fl.insert(s)
		f.err = nil
	}
}

// submit validates the input locally, then starts Backend.Login.
func (f *loginForm) submit(m *Model) tea.Cmd {
	creds := config.TrimCredentials(f.user.String(), f.token.String())
	if creds.Username == "" || creds.Token == "" {
		f.err = errEmptyCreds
		return nil
	}
	if err := creds.Validate(); err != nil {
		f.err = err
		return nil
	}
	f.busy, f.err = true, nil
	return m.loginCmd(creds)
}

// errEmptyCreds is a local validation failure shown in the UI language.
var errEmptyCreds = errors.New("empty credentials")

func (f loginForm) lines(m Model, th theme, w int) []string {
	lang := m.lang()
	render := func(i int, label msgID, fl field) []string {
		focused := f.focus == i && !f.busy
		return []string{th.secondary.Render(tr(lang, label)), inputBar(th, focused, fl.render(th, focused, w-3), w)}
	}
	out := render(0, mUsernameLabel, f.user)
	out = append(out, "")
	out = append(out, render(1, mTokenLabel, f.token)...)
	out = append(out, "", th.muted.Render(clip(tr(lang, mLoginHint), w)))
	if f.allowSkip {
		selected := f.focus == 2 && !f.busy
		label := tr(lang, mWizSkipLogin)
		style := th.secondary
		if selected {
			style = th.title
		}
		out = append(out, rowLine(th, []string{th.marker(selected), style.Render(label)}, selected, w))
	}
	switch {
	case f.busy:
		out = append(out, "", th.accent.Render(th.spinnerFrame(m.frame))+" "+th.secondary.Render(tr(lang, mCheckingLogin)))
	case f.err != nil:
		out = append(out, "")
		out = append(out, loginErrLines(th, lang, f.err, w)...)
	}
	return out
}

// loginErrLines explains a failed login in a danger callout. A 401 gets the
// guidance users need most: the username is the token identifier, where to
// create a Hacker API token, and that organization tokens do not work.
func loginErrLines(th theme, lang config.Language, err error, w int) []string {
	var lines []string
	switch {
	case errors.Is(err, ErrUnauthorized):
		lines = wrapStyled(th.danger, tr(lang, m401Title), w-2, 2)
		for _, id := range []msgID{m401User, m401Create, m401Org} {
			for i, l := range wrapMax(tr(lang, id), w-4, 2) {
				prefix := "  "
				if i == 0 {
					prefix = th.text(toneDanger).UnsetBold().Render("-") + " "
				}
				lines = append(lines, prefix+th.secondary.Render(l))
			}
		}
	case errors.Is(err, errEmptyCreds):
		lines = wrapStyled(th.danger, tr(lang, mLoginEmpty), w-2, 2)
	default:
		lines = wrapStyled(th.danger, trf(lang, mLoginErrFmt, disp(err.Error())), w-2, 3)
	}
	return th.callout(toneDanger, lines, w)
}

// loginOverlay is the Settings "Log in" form.
type loginOverlay struct{ form loginForm }

func (o *loginOverlay) busy() bool { return o.form.busy }

func (o *loginOverlay) tone(Model) tone { return toneInfo }

func (o *loginOverlay) context(Model) keyCtx {
	if o.form.busy {
		return ctxBusy
	}
	return ctxLogin
}

func (o *loginOverlay) key(m *Model, msg tea.KeyPressMsg) tea.Cmd {
	if o.form.busy {
		return nil
	}
	if is(msg, keyEsc) {
		m.overlay = nil
		return nil
	}
	if o.form.key(msg) {
		return o.form.submit(m)
	}
	return nil
}

func (o *loginOverlay) paste(_ *Model, s string) { o.form.paste(s) }

func (o *loginOverlay) view(m Model, th theme, w, _ int) (string, []string) {
	return tr(m.lang(), mLoginTitle), o.form.lines(m, th, w)
}

func (o *loginOverlay) done(m *Model, msg loginMsg) tea.Cmd {
	o.form.busy = false
	if msg.err != nil {
		o.form.err = msg.err
		return nil
	}
	m.overlay = nil
	return m.notify(toastInfo, trf(m.lang(), mLoggedInFmt, msg.acct.Username))
}

func (m Model) loginCmd(creds config.Credentials) tea.Cmd {
	b := m.backend
	return m.netCmd(func(ctx context.Context) tea.Msg {
		a, err := b.Login(ctx, creds)
		return loginMsg{a, err}
	})
}

func (m *Model) loginDone(msg loginMsg) tea.Cmd {
	if msg.err == nil {
		m.acctGen++
		m.acct = accountState{acct: msg.acct}
		m.programs = programsState{}
		m.settings.testing = false
		m.settings.connAt, m.settings.connErr = time.Time{}, nil
	}
	if m.wizard != nil {
		return m.wizard.loggedIn(m, msg)
	}
	if o, ok := m.overlay.(*loginOverlay); ok {
		return o.done(m, msg)
	}
	return nil
}

func (m *Model) logoutDone(msg logoutMsg) tea.Cmd {
	if o, ok := m.overlay.(*logoutOverlay); ok {
		o.pending = false
		if msg.err != nil {
			o.err = msg.err
			return nil
		}
		m.overlay = nil
	}
	if msg.err != nil {
		return nil
	}
	m.acctGen++
	m.programs = programsState{}
	m.settings.testing = false
	m.settings.connAt, m.settings.connErr = time.Time{}, nil
	m.acct = accountState{loading: true}
	return tea.Batch(m.notify(toastInfo, tr(m.lang(), mLoggedOut)), m.accountCmd())
}
