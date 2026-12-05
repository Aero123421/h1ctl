package tui

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"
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

// Settings list widths beside the detail card on wide terminals.
const (
	settingsListMinW = 66
	settingsListMaxW = 76
	settingsCardMinW = 30
)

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
	// toneOf colors a choice; nil means every value is informational.
	toneOf func(v string) tone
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

func formatFieldLength(n int) string {
	if n >= 1000 && n%1000 == 0 {
		return strconv.Itoa(n/1000) + "k"
	}
	return strconv.Itoa(n)
}

func parseFieldLength(s string) (int, bool) {
	if base, ok := strings.CutSuffix(s, "k"); ok {
		if n, err := strconv.Atoi(base); err == nil && n > 0 {
			return n * 1000, true
		}
		return 0, false
	}
	n, err := strconv.Atoi(s)
	return n, err == nil && n > 0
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
			toneOf: func(v string) tone {
				if config.Sanitization(v) == config.SanitizeStrict {
					return toneOK
				}
				return toneWarn
			},
		},
		{
			id: setFieldLen, label: mSetFieldLen, help: mHelpFieldLen,
			choices: func(m Model) ([]string, int) {
				vals := fieldLengths(m)
				out := make([]string, len(vals))
				for i, v := range vals {
					out[i] = formatFieldLength(v)
				}
				return out, slices.Index(vals, m.st.draft.Output.MaxFieldLength)
			},
			choose: func(c *config.Config, v string) {
				if n, ok := parseFieldLength(v); ok {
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

// settingLines lays out the Settings list for listH lines: the sections
// under their headers, with a blank line between sections when everything
// still fits and packed tight otherwise (the header hairlines keep them
// apart), so 80x24 shows every setting at once.
func settingLines(listH int) []settingLine {
	if lines := buildSettingLines(true); len(lines) <= listH {
		return lines
	}
	return buildSettingLines(false)
}

func buildSettingLines(spaced bool) []settingLine {
	var out []settingLine
	for i, sec := range settingSections {
		if i > 0 && spaced {
			out = append(out, settingLine{text: func(Model, theme, int) string { return "" }})
		}
		title := sec.title
		out = append(out, settingLine{text: func(m Model, th theme, w int) string {
			return "  " + th.header(tr(m.lang(), title), w-2)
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

// settingsLayout is the list height and, on wide terminals, the list width
// beside the detail card (0 when the detail bar sits under the list).
func settingsLayout(w, bodyH int) (listH, listW int) {
	if w >= panelMinW {
		return max(1, bodyH), max(settingsListMinW, min(settingsListMaxW, w-panelGap-settingsCardMinW))
	}
	return max(1, bodyH-detailLines-detailGap(bodyH)), 0
}

func settingsListHeight(w, bodyH int) int {
	h, _ := settingsLayout(w, bodyH)
	return h
}

func (m Model) settingsStatus() string {
	l := m.layout(m.theme())
	listH := settingsListHeight(l.bodyW, l.bodyH)
	n := len(settingLines(listH))
	if n <= listH {
		return ""
	}
	return trf(m.lang(), mRowsFmt, m.settings.scroll+1, min(n, m.settings.scroll+listH), n)
}

func (m *Model) clampSettings(w, bodyH int) {
	h := settingsListHeight(w, bodyH)
	lines := settingLines(h)
	idx := slices.IndexFunc(lines, func(l settingLine) bool { return l.row != nil && l.row.id == m.settings.cursor })
	top := idx
	for top > 0 && lines[top-1].row == nil {
		top--
	}
	m.settings.scroll = follow(follow(m.settings.scroll, top, h, len(lines)), idx, h, len(lines))
}

func (m *Model) moveSettings(dir int) {
	var ids []settingID
	for _, sec := range settingSections {
		for _, row := range sec.rows {
			ids = append(ids, row.id)
		}
	}
	m.settings.cursor = step(ids, m.settings.cursor, dir)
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
		if len(vals) == 0 {
			return nil, true
		}
		if cur < 0 || cur >= len(vals) {
			cur = 0
		}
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
	h, listW := settingsLayout(w, bodyH)
	lines := settingLines(h)
	if listW == 0 {
		listW = w
	}
	var list []string
	for _, l := range window(lines, m.settings.scroll, h) {
		list = append(list, l.text(m, th, listW))
	}
	list = padLines(list, h)
	row := settingByID(m.settings.cursor)
	if listW < w {
		side := m.settingPanel(th, row, w-listW-panelGap, h)
		for i := range list {
			list[i] = padRight(list[i], listW+panelGap) + side[i]
		}
		return list
	}
	if row == nil {
		return list
	}
	help := padLines(wrapStyled(th.secondary, tr(m.lang(), row.help), w-2, detailLines), detailLines)
	return append(append(list, make([]string, detailGap(bodyH))...), th.aside(toneInfo, help, w)...)
}

// settingValue is the row's staged value: its choices as a segmented
// control, its value, or nothing for plain actions.
func (m Model) settingValue(th theme, row *setting) string {
	var b strings.Builder
	if row.choices != nil {
		vals, cur := row.choices(m)
		b.WriteString(choices(th, vals, cur, func(i int) tone {
			if row.toneOf == nil {
				return toneInfo
			}
			return row.toneOf(vals[i])
		}))
	}
	if row.value != nil {
		if v := row.value(m, th); v != "" {
			b.WriteString(" " + v + " ")
		}
	}
	return b.String()
}

func (m Model) settingRowLine(th theme, row *setting, w int) string {
	selected := row.id == m.settings.cursor
	parts := []string{rowLabel(th, tr(m.lang(), row.label), selected, settingLabelW), m.settingValue(th, row)}
	if row.hint != 0 {
		// Values and hints start where the text of a choice does.
		parts = append(parts, " "+th.muted.Render(tr(m.lang(), row.hint)))
	}
	if row.changed != nil {
		parts = append(parts, m.changedTag(th, row.changed(m.st.original, m.st.draft)))
	}
	return rowLine(th, parts, selected, w)
}

// settingPanel is the detail card beside the Settings list on wide
// terminals: what the selected setting does and its staged value.
func (m Model) settingPanel(th theme, row *setting, w, h int) []string {
	var lines []string
	frame := th.sideCard(w, h)
	if row != nil {
		lang := m.lang()
		iw := max(1, frame.textW())
		lines = append(lines, th.title.Render(clip(tr(lang, row.label), iw)), "")
		lines = append(lines, wrapStyled(th.secondary, tr(lang, row.help), iw, h)...)
		if v := strings.TrimSpace(m.settingValue(th, row)); v != "" || row.hint != 0 {
			lines = append(lines, "", th.rule(iw), "")
			if row.choices != nil && width(v) > iw {
				vals, cur := row.choices(m)
				lines = append(lines, wrapChoices(th, vals, cur, func(i int) tone {
					if row.toneOf == nil {
						return toneInfo
					}
					return row.toneOf(vals[i])
				}, iw)...)
			} else if v != "" {
				lines = append(lines, clip(v, iw))
			}
			if row.hint != 0 {
				lines = append(lines, th.muted.Render(tr(lang, row.hint)))
			}
		}
		if row.changed != nil && row.changed(m.st.original, m.st.draft) {
			lines = append(lines, "", th.changed.Render(tr(lang, mChanged)))
		}
	}
	return th.card(fitCard(lines, frame), frame)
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
		v = th.title.Render(trf(lang, mAccountFmt, disp(a.acct.Username), src))
	default:
		v = th.muted.Render(tr(lang, mNotLoggedIn))
	}
	return clip("  "+th.plain.Render(padRight(tr(lang, mAccountLabel), settingLabelW))+" "+v, w)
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
	return th.plain.Render(v)
}

func (m Model) proxyValue(th theme) string {
	if p := m.st.draft.Network.ProxyURL; p != "" {
		return th.plain.Render(disp(p))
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
	b, gen := m.backend, m.acctGen
	return m.netCmd(func(ctx context.Context) tea.Msg { return connMsg{gen: gen, err: b.TestConnection(ctx)} })
}

func (m *Model) connDone(msg connMsg) tea.Cmd {
	if msg.gen != m.acctGen {
		return nil
	}
	m.settings.testing, m.settings.connErr, m.settings.connAt = false, msg.err, m.now()
	if msg.err != nil {
		return m.notify(toastError, m.connError(msg.err))
	}
	return m.notify(toastInfo, trf(m.lang(), mConnOKFmt, m.now().In(m.now().Location()).Format("15:04:05")))
}

func (m *Model) openLogin() tea.Cmd {
	if m.trust == config.StateNoKeychain || config.IsUnavailable(m.acct.err) {
		return m.notify(toastError, tr(m.lang(), mLoginDisabledNoKeychain))
	}
	m.overlay = &loginOverlay{form: newLoginForm()}
	return nil
}

// wrapChoices lays out choice cells across lines of at most w cells so wide
// choice sets (like Max field length) never clip off the side card.
func wrapChoices(th theme, vals []string, active int, toneOf func(i int) tone, w int) []string {
	var (
		lines []string
		cur   strings.Builder
		cw    int
	)
	for i, v := range vals {
		cell := th.muted.Render(" " + v + " ")
		if i == active {
			cell = th.pill(toneOf(i), v)
		}
		seg := cell + " "
		sw := width(seg)
		if cw > 0 && cw+sw > w {
			lines = append(lines, strings.TrimRight(cur.String(), " "))
			cur.Reset()
			cw = 0
		}
		cur.WriteString(seg)
		cw += sw
	}
	if cur.Len() > 0 {
		lines = append(lines, strings.TrimRight(cur.String(), " "))
	}
	return lines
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
