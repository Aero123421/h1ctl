package tui

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/Aero123421/h1ctl/internal/config"
)

// settingID names a selectable Settings row; the cursor holds one, so it
// survives layout changes such as switching the language.
type settingID int

const (
	setLogin settingID = iota
	setLogout
	setTest
	setSanitization
	setFieldLen
	setAttachDirs
	setProxy
	setLanguage
	setBorders
	setMouse
)

const settingLabelW = 18

type settingsView struct {
	cursor  settingID
	scroll  int
	testing bool
	connErr error
	connAt  time.Time
}

// setting describes one row. Choice rows set choices and choose; action rows
// set open (and value when they show one).
type setting struct {
	id    settingID
	label msgID
	help  msgID
	// choices returns the values and the active index in the draft.
	choices func(m Model) ([]string, int)
	choose  func(c *config.Config, value string)
	open    func(m *Model) tea.Cmd
	hint    msgID
	value   func(m Model, th theme) string
	changed func(o, d config.Config) bool
}

type settingSection struct {
	title msgID
	rows  []setting
}

func choicesOf[T ~string](vals []T, cur T) ([]string, int) {
	return toStrings(vals), slices.Index(vals, cur)
}

// fieldLengths are the offered limits plus any saved or staged value that is
// not one of them, ascending.
func fieldLengths(m Model) []int {
	vals := append(config.FieldLengthChoices(), m.st.original.Output.MaxFieldLength, m.st.draft.Output.MaxFieldLength)
	slices.Sort(vals)
	return slices.Compact(vals)
}

var settingSections = []settingSection{
	{mSecAccount, []setting{
		{id: setLogin, label: mSetLogin, help: mHelpLogin, hint: mEnterOpen, open: (*Model).openLogin},
		{id: setLogout, label: mSetLogout, help: mHelpLogout, hint: mEnterOpen, open: (*Model).openLogout},
		{id: setTest, label: mSetTest, help: mHelpTest, hint: mEnterRun, open: (*Model).testConnection, value: Model.connValue},
	}},
	{mSecOutput, []setting{
		{
			id: setSanitization, label: mSetSanitization, help: mHelpSanitization,
			choices: func(m Model) ([]string, int) {
				return choicesOf(config.SanitizationLevels(), m.st.draft.Output.Sanitization)
			},
			choose:  func(c *config.Config, v string) { c.Output.Sanitization = config.Sanitization(v) },
			changed: func(o, d config.Config) bool { return o.Output.Sanitization != d.Output.Sanitization },
		},
		{
			id: setFieldLen, label: mSetFieldLen, help: mHelpFieldLen,
			choices: func(m Model) ([]string, int) {
				vals := fieldLengths(m)
				out := make([]string, len(vals))
				for i, v := range vals {
					out[i] = strconv.Itoa(v)
				}
				return out, slices.Index(vals, m.st.draft.Output.MaxFieldLength)
			},
			choose: func(c *config.Config, v string) {
				if n, err := strconv.Atoi(v); err == nil {
					c.Output.MaxFieldLength = n
				}
			},
			changed: func(o, d config.Config) bool { return o.Output.MaxFieldLength != d.Output.MaxFieldLength },
		},
	}},
	{mSecSafety, []setting{
		{
			id: setAttachDirs, label: mSetAttachDirs, help: mHelpAttachDirs, hint: mEnterEdit,
			open: (*Model).openAttachDirs, value: Model.attachDirsValue,
			changed: func(o, d config.Config) bool {
				// Order does not affect policy, so only membership counts.
				return slices.ContainsFunc(config.Diff(o, d), func(c config.Change) bool {
					return c.Key == "constraints.allowed_attach_dirs"
				})
			},
		},
		{
			id: setProxy, label: mSetProxy, help: mHelpProxy, hint: mEnterEdit,
			open: (*Model).openProxy, value: Model.proxyValue,
			changed: func(o, d config.Config) bool { return o.Network.ProxyURL != d.Network.ProxyURL },
		},
	}},
	{mSecDisplay, []setting{
		{
			id: setLanguage, label: mSetLanguage, help: mHelpLanguage,
			choices: func(m Model) ([]string, int) { return choicesOf(config.Languages(), m.st.draft.Display.Language) },
			choose:  func(c *config.Config, v string) { c.Display.Language = config.Language(v) },
			changed: func(o, d config.Config) bool { return o.Display.Language != d.Display.Language },
		},
		{
			id: setBorders, label: mSetBorders, help: mHelpBorders,
			choices: func(m Model) ([]string, int) { return choicesOf(config.BorderStyles(), m.st.draft.Display.Borders) },
			choose:  func(c *config.Config, v string) { c.Display.Borders = config.Borders(v) },
			changed: func(o, d config.Config) bool { return o.Display.Borders != d.Display.Borders },
		},
		{
			id: setMouse, label: mSetMouse, help: mHelpMouse,
			choices: func(m Model) ([]string, int) { return choicesOf(config.Toggles(), m.st.draft.Display.Mouse) },
			choose:  func(c *config.Config, v string) { c.Display.Mouse = config.Toggle(v) },
			changed: func(o, d config.Config) bool { return o.Display.Mouse != d.Display.Mouse },
		},
	}},
}

// settingLine is one rendered line of the Settings list; row is nil for
// headers, the account line and spacers.
type settingLine struct {
	row  *setting
	text func(m Model, th theme, w int) string
}

func settingLines() []settingLine {
	var out []settingLine
	for i, sec := range settingSections {
		if i > 0 {
			out = append(out, settingLine{text: func(Model, theme, int) string { return "" }})
		}
		title := sec.title
		out = append(out, settingLine{text: func(m Model, th theme, w int) string {
			return "  " + th.title.Render(clip(tr(m.lang(), title), w-2))
		}})
		if title == mSecAccount {
			out = append(out, settingLine{text: Model.accountLine})
		}
		for j := range sec.rows {
			row := &sec.rows[j]
			out = append(out, settingLine{row: row, text: func(m Model, th theme, w int) string {
				return m.settingRowLine(th, row, w)
			}})
		}
	}
	return out
}

func settingByID(id settingID) *setting {
	for _, sec := range settingSections {
		for i := range sec.rows {
			if sec.rows[i].id == id {
				return &sec.rows[i]
			}
		}
	}
	return nil
}

func settingsListHeight(bodyH int) int { return max(1, bodyH-detailBarH) }

func (m Model) settingsStatus() string {
	n := len(settingLines())
	w, h := m.size()
	listH := settingsListHeight(m.bodyHeight(m.theme(), w, h))
	if n <= listH {
		return ""
	}
	return trf(m.lang(), mRowsFmt, m.settings.scroll+1, min(n, m.settings.scroll+listH), n)
}

func (m *Model) clampSettings(bodyH int) {
	lines := settingLines()
	idx := slices.IndexFunc(lines, func(l settingLine) bool { return l.row != nil && l.row.id == m.settings.cursor })
	top := idx
	for top > 0 && lines[top-1].row == nil {
		top--
	}
	h := settingsListHeight(bodyH)
	m.settings.scroll = follow(follow(m.settings.scroll, top, h, len(lines)), idx, h, len(lines))
}

func (m *Model) moveSettings(dir int) {
	lines := settingLines()
	i := slices.IndexFunc(lines, func(l settingLine) bool { return l.row != nil && l.row.id == m.settings.cursor })
	for j := i + dir; j >= 0 && j < len(lines); j += dir {
		if lines[j].row != nil {
			m.settings.cursor = lines[j].row.id
			return
		}
	}
}

func (m *Model) settingsKey(msg tea.KeyPressMsg) (tea.Cmd, bool) {
	row := settingByID(m.settings.cursor)
	if row == nil {
		return nil, false
	}
	switch {
	case is(msg, keyMove):
		m.moveSettings(direction(msg))
	case is(msg, keyChange):
		if row.choices == nil {
			return nil, true
		}
		vals, cur := row.choices(*m)
		next := step(vals, vals[cur], direction(msg))
		m.stage("", func(c *config.Config) { row.choose(c, next) })
	case is(msg, keyEnter):
		if row.open == nil {
			return m.notify(toastInfo, trf(m.lang(), mUseChangeKeysFmt, bindings[keyChange].short.in(m.theme().g))), true
		}
		return row.open(m), true
	default:
		return nil, false
	}
	return nil, true
}

func (m Model) viewSettings(th theme, w, bodyH int) []string {
	lines := settingLines()
	h := settingsListHeight(bodyH)
	var out []string
	for _, l := range window(lines, m.settings.scroll, h) {
		out = append(out, l.text(m, th, w))
	}
	out = append(padLines(out, h), th.rule(w))
	if row := settingByID(m.settings.cursor); row != nil {
		out = append(out, wrapMax(tr(m.lang(), row.help), w, 2)...)
	}
	return out
}

func (m Model) settingRowLine(th theme, row *setting, w int) string {
	selected := row.id == m.settings.cursor
	segs := []seg{{marker(selected) + padRight(tr(m.lang(), row.label), settingLabelW), th.plain.Render}}
	if row.choices != nil {
		vals, cur := row.choices(m)
		segs = append(segs, choiceSegs(th, vals, cur, func(int) func(...string) string { return th.accent.Render })...)
	}
	if row.value != nil {
		if v := row.value(m, th); v != "" {
			segs = append(segs, seg{v + "  ", th.plain.Render})
		}
	}
	if row.hint != 0 {
		segs = append(segs, seg{tr(m.lang(), row.hint), th.muted.Render})
	}
	if row.changed != nil && row.changed(m.st.original, m.st.draft) {
		segs = append(segs, m.changedSeg(th, true)...)
	}
	return rowLine(th, segs, selected, w)
}

func (m Model) accountLine(th theme, w int) string {
	lang := m.lang()
	a := m.acct
	var v string
	switch {
	case a.loading:
		v = th.muted.Render(th.spinnerFrame(m.frame) + " " + tr(lang, mChecking))
	case a.err != nil && !errors.Is(a.err, ErrNoCredentials):
		v = th.danger.Render(trf(lang, mAccountErrFmt, disp(a.err.Error())))
	case a.acct.LoggedIn:
		src := tr(lang, mSourceKeychain)
		if a.acct.Source == config.SourceEnv {
			src = tr(lang, mSourceEnv)
		}
		v = trf(lang, mAccountFmt, disp(a.acct.Username), src)
	default:
		v = th.muted.Render(tr(lang, mNotLoggedIn))
	}
	return clip("  "+padRight(tr(lang, mAccountLabel), settingLabelW)+v, w)
}

func (m Model) attachDirsValue(th theme) string {
	dirs := m.st.draft.Constraints.AllowedAttachDirs
	if len(dirs) == 0 {
		return th.muted.Render(tr(m.lang(), mNoneValue))
	}
	v := disp(dirs[0])
	if len(dirs) > 1 {
		v += " +" + strconv.Itoa(len(dirs)-1)
	}
	return v
}

func (m Model) proxyValue(th theme) string {
	if p := m.st.draft.Network.ProxyURL; p != "" {
		return disp(p)
	}
	return th.muted.Render(tr(m.lang(), mNoneValue))
}

func (m Model) connValue(th theme) string {
	lang := m.lang()
	s := m.settings
	switch {
	case s.testing:
		return th.muted.Render(th.spinnerFrame(m.frame) + " " + tr(lang, mTesting))
	case s.connAt.IsZero():
		return ""
	case s.connErr == nil:
		return th.ok.Render(trf(lang, mConnOKFmt, s.connAt.In(m.now().Location()).Format("15:04:05")))
	}
	return th.danger.Render(disp(m.connError(s.connErr)))
}

// connError explains a failed connection test; the text carries the raw
// error, so render it through disp.
func (m Model) connError(err error) string {
	lang := m.lang()
	switch {
	case errors.Is(err, ErrUnauthorized):
		return tr(lang, mConn401)
	case errors.Is(err, ErrNoCredentials):
		return tr(lang, mConnNoCreds)
	}
	return trf(lang, mConnFailFmt, err.Error())
}

func (m *Model) testConnection() tea.Cmd {
	if m.settings.testing {
		return nil
	}
	m.settings.testing = true
	b := m.backend
	return m.netCmd(func(ctx context.Context) tea.Msg { return connMsg{b.TestConnection(ctx)} })
}

func (m *Model) connDone(msg connMsg) tea.Cmd {
	m.settings.testing, m.settings.connErr, m.settings.connAt = false, msg.err, m.now()
	if msg.err != nil {
		return m.notify(toastError, m.connError(msg.err))
	}
	return m.notify(toastInfo, trf(m.lang(), mConnOKFmt, m.now().In(m.now().Location()).Format("15:04:05")))
}

func (m *Model) openLogin() tea.Cmd {
	m.overlay = &loginOverlay{form: newLoginForm()}
	return nil
}

func (m *Model) openLogout() tea.Cmd {
	a := m.acct.acct
	switch {
	case a.Source == config.SourceEnv:
		return m.notify(toastInfo, tr(m.lang(), mLogoutEnv))
	case !a.LoggedIn:
		return m.notify(toastInfo, tr(m.lang(), mConnNoCreds))
	}
	m.overlay = &logoutOverlay{}
	return nil
}
