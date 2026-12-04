package tui

import (
	"slices"
	"strings"

	tea "charm.land/bubbletea/v2"

	"github.com/Aero123421/h1ctl/internal/config"
	"github.com/Aero123421/h1ctl/internal/tools"
)

// Row keys of the two global rows; tool rows use the tool ID.
const (
	rowKeyMode     = "mode"
	rowKeyPrograms = "programs"
)

// Permissions layout.
const (
	permLabelW = 19 // longest tool ID (17) + gap
	permCellW  = 8  // "[allow]" + gap
	permListW  = 66 // marker + label + 3 cells + human-only + changed
	panelMinW  = 100
	detailBarH = 3 // rule + two lines
)

// permsView is the Permissions tab state. The cursor is a row key, not an
// index, so it survives filtering and jumps from the Log tab.
type permsView struct {
	cursor string
	scroll int
	filter field
	typing bool
}

type rowKind int

const (
	rowBlank rowKind = iota
	rowHeader
	rowMode
	rowPrograms
	rowTool
)

type permRow struct {
	kind rowKind
	cat  tools.Category
	tool tools.Tool
}

func (r permRow) key() string {
	switch r.kind {
	case rowMode:
		return rowKeyMode
	case rowPrograms:
		return rowKeyPrograms
	case rowTool:
		return string(r.tool.ID)
	}
	return ""
}

func (r permRow) selectable() bool { return r.key() != "" }

func (m Model) filterQuery() string {
	return strings.ToLower(strings.TrimSpace(m.perms.filter.String()))
}

// permRows lists the visible rows: the global rows, then each non-empty
// category group. The filter matches tool IDs and descriptions in the
// current language, case-insensitively.
func (m Model) permRows() []permRow {
	q, lang := m.filterQuery(), string(m.lang())
	match := func(texts ...string) bool {
		return q == "" || slices.ContainsFunc(texts, func(s string) bool { return strings.Contains(strings.ToLower(s), q) })
	}
	var rows []permRow
	if match(tr(m.lang(), mRowMode), rowKeyMode) {
		rows = append(rows, permRow{kind: rowMode})
	}
	if match(tr(m.lang(), mRowPrograms), rowKeyPrograms) {
		rows = append(rows, permRow{kind: rowPrograms})
	}
	for _, cat := range tools.Categories() {
		var group []permRow
		for _, t := range tools.All() {
			if t.Category == cat && match(string(t.ID), t.Description.In(lang)) {
				group = append(group, permRow{kind: rowTool, tool: t})
			}
		}
		if len(group) > 0 {
			rows = append(rows, permRow{kind: rowBlank}, permRow{kind: rowHeader, cat: cat})
			rows = append(rows, group...)
		}
	}
	if len(rows) > 0 && rows[0].kind == rowBlank {
		rows = rows[1:]
	}
	return rows
}

func rowIndex(rows []permRow, key string) int {
	return slices.IndexFunc(rows, func(r permRow) bool { return r.key() == key && key != "" })
}

// permsLayout splits the body into filter line, list and detail area.
func (m Model) permsLayout(w, bodyH int) (filterH, listH int, panel bool) {
	if m.perms.typing || m.filterQuery() != "" {
		filterH = 1
	}
	panel = w >= panelMinW
	listH = bodyH - filterH
	if !panel {
		listH -= detailBarH
	}
	return filterH, max(1, listH), panel
}

func (m *Model) clampPerms(w, bodyH int) {
	rows := m.permRows()
	if rowIndex(rows, m.perms.cursor) < 0 {
		m.perms.cursor = ""
		if i := slices.IndexFunc(rows, permRow.selectable); i >= 0 {
			m.perms.cursor = rows[i].key()
		}
	}
	_, listH, _ := m.permsLayout(w, bodyH)
	idx := max(0, rowIndex(rows, m.perms.cursor))
	top := idx
	for top > 0 && !rows[top-1].selectable() {
		top--
	}
	m.perms.scroll = follow(follow(m.perms.scroll, top, listH, len(rows)), idx, listH, len(rows))
}

func (m *Model) movePerms(dir int) {
	rows := m.permRows()
	i := rowIndex(rows, m.perms.cursor)
	for j := i + dir; j >= 0 && j < len(rows); j += dir {
		if rows[j].selectable() {
			m.perms.cursor = rows[j].key()
			return
		}
	}
}

// step moves cur by dir within vals, stopping at either end.
func step[T comparable](vals []T, cur T, dir int) T {
	i := slices.Index(vals, cur) + dir
	return vals[max(0, min(len(vals)-1, i))]
}

func (m *Model) permsKey(msg tea.KeyPressMsg) (tea.Cmd, bool) {
	switch {
	case is(msg, keyMove):
		m.movePerms(direction(msg))
	case is(msg, keyChange):
		return m.changePerm(direction(msg)), true
	case is(msg, keyFilter):
		m.perms.typing = true
	case is(msg, keyEnter):
		if m.perms.cursor == rowKeyPrograms {
			return m.openAllowlist(), true
		}
		return m.notify(toastInfo, trf(m.lang(), mUseChangeKeysFmt, bindings[keyChange].short.in(m.theme().g))), true
	case is(msg, keyEsc) && m.filterQuery() != "":
		m.perms.filter.clear()
	default:
		return nil, false
	}
	return nil, true
}

func (m *Model) filterKey(msg tea.KeyPressMsg) tea.Cmd {
	switch {
	case is(msg, keyEsc):
		m.perms.filter.clear()
		m.perms.typing = false
	case is(msg, keyEnter):
		m.perms.typing = false
	case arrow(msg) != 0:
		m.movePerms(arrow(msg))
	default:
		m.perms.filter.key(msg)
	}
	return nil
}

// changePerm moves the selected row's value one step (loose <- -> strict).
func (m *Model) changePerm(dir int) tea.Cmd {
	switch m.perms.cursor {
	case rowKeyMode:
		next := step(config.Modes(), m.st.draft.Mode, dir)
		m.stage("", func(c *config.Config) { c.Mode = next })
	case rowKeyPrograms:
		next := step(config.ProgramsModes(), m.st.draft.Programs.Mode, dir)
		m.stage("", func(c *config.Config) { c.Programs.Mode = next })
	default:
		t, ok := tools.Lookup(tools.ID(m.perms.cursor))
		if !ok {
			return nil
		}
		next := step(tools.Permissions(), m.st.draft.Permission(t), dir)
		if t.HumanOnly() && next == tools.Allow {
			return m.notify(toastWarn, trf(m.lang(), mHumanOnlyToastFmt, t.ID))
		}
		m.stage("", func(c *config.Config) { c.SetPermission(t, next) })
	}
	return nil
}

// jumpToTool shows a tool's row on the Permissions tab, clearing a filter
// that would hide it.
func (m *Model) jumpToTool(id tools.ID) {
	m.tab = tabPermissions
	m.perms.typing = false
	if rowIndex(m.permRows(), string(id)) < 0 {
		m.perms.filter.clear()
	}
	m.perms.cursor = string(id)
}

func (m Model) permsStatus() string {
	rows := m.permRows()
	w, h := m.size()
	_, listH, _ := m.permsLayout(w, m.bodyHeight(m.theme(), w, h))
	if len(rows) <= listH {
		return ""
	}
	return trf(m.lang(), mRowsFmt, m.perms.scroll+1, min(len(rows), m.perms.scroll+listH), len(rows))
}

func (m Model) viewPermissions(th theme, w, bodyH int) []string {
	lang := m.lang()
	filterH, listH, panel := m.permsLayout(w, bodyH)
	var out []string
	if filterH > 0 {
		out = append(out, th.key.Render("/")+" "+tr(lang, mFilterLabel)+" "+m.perms.filter.render(th, m.perms.typing, w-width(tr(lang, mFilterLabel))-3))
	}
	rows := m.permRows()
	listW := w
	if panel {
		listW = permListW
	}
	var list []string
	if len(rows) == 0 {
		list = []string{"  " + th.muted.Render(clip(trf(lang, mFilterNoMatchFmt, m.perms.filter.String()), listW-2))}
	}
	for _, r := range window(rows, m.perms.scroll, listH) {
		list = append(list, m.permLine(th, r, r.key() == m.perms.cursor, listW))
	}
	list = padLines(list, listH)
	if panel {
		side := m.permPanel(th, w-listW-1, listH)
		for i := range list {
			out = append(out, padRight(clip(list[i], listW), listW)+" "+side[i])
		}
		return out
	}
	out = append(out, list...)
	out = append(out, th.rule(w))
	return append(out, m.permDetail(th, w)...)
}

// seg is a piece of a row with its style.
type seg struct {
	text  string
	style func(...string) string
}

// rowLine joins segments. The selected row is drawn in one style so inner
// colors never fight the highlight.
func rowLine(th theme, segs []seg, selected bool, w int) string {
	if selected {
		var b strings.Builder
		for _, s := range segs {
			b.WriteString(s.text)
		}
		return th.selected.Render(padRight(clip(b.String(), w), w))
	}
	var b strings.Builder
	used := 0
	for _, s := range segs {
		text := clip(s.text, w-used)
		used += width(text)
		b.WriteString(s.style(text))
	}
	return b.String()
}

func marker(selected bool) string {
	if selected {
		return "> "
	}
	return "  "
}

// choiceSegs renders a value list with the active value bracketed; the
// other values keep the same position, padded with spaces.
func choiceSegs(th theme, vals []string, active int, styleOf func(i int) func(...string) string) []seg {
	segs := make([]seg, 0, len(vals))
	for i, v := range vals {
		text, style := " "+v+"  ", th.muted.Render
		if i == active {
			text, style = "["+v+"] ", styleOf(i)
		}
		segs = append(segs, seg{text, style})
	}
	return segs
}

func (m Model) permLine(th theme, r permRow, selected bool, w int) string {
	lang := m.lang()
	label := func(s string) seg { return seg{marker(selected) + padRight(s, permLabelW), th.plain.Render} }
	switch r.kind {
	case rowBlank:
		return ""
	case rowHeader:
		title := r.cat.Title().In(string(lang))
		if lang == config.LangEN {
			title = strings.ToUpper(title)
		}
		return "  " + th.title.Render(clip(title, w-2))
	case rowMode:
		vals := toStrings(config.Modes())
		segs := append([]seg{label(tr(lang, mRowMode))},
			choiceSegs(th, vals, slices.Index(config.Modes(), m.st.draft.Mode), func(i int) func(...string) string {
				return []func(...string) string{th.ok.Render, th.warn.Render, th.danger.Render}[i]
			})...)
		return rowLine(th, append(segs, m.changedSeg(th, m.st.draft.Mode != m.st.original.Mode)...), selected, w)
	case rowPrograms:
		p := m.st.draft.Programs
		vals := []string{string(config.ProgramsAll), trf(lang, mListedFmt, len(p.Allowlist))}
		segs := append([]seg{label(tr(lang, mRowPrograms))},
			choiceSegs(th, vals, slices.Index(config.ProgramsModes(), p.Mode), func(int) func(...string) string { return th.accent.Render })...)
		segs = append(segs, seg{"  " + tr(lang, mEnterEdit), th.muted.Render})
		changed := p.Mode != m.st.original.Programs.Mode || !slices.Equal(p.Allowlist, m.st.original.Programs.Allowlist)
		return rowLine(th, append(segs, m.changedSeg(th, changed)...), selected, w)
	}
	t := r.tool
	cur := m.st.draft.Permission(t)
	segs := []seg{label(string(t.ID))}
	for _, p := range tools.Permissions() {
		switch {
		case p == cur:
			segs = append(segs, seg{padRight("["+string(p)+"]", permCellW), th.perm(p).Render})
		case p == tools.Allow && t.HumanOnly():
			segs = append(segs, seg{padRight(" -", permCellW), th.muted.Render})
		default:
			segs = append(segs, seg{padRight(" "+string(p), permCellW), th.muted.Render})
		}
	}
	if t.HumanOnly() {
		segs = append(segs, seg{tr(lang, mHumanOnly), th.muted.Render})
	}
	return rowLine(th, append(segs, m.changedSeg(th, cur != m.st.original.Permission(t))...), selected, w)
}

func (m Model) changedSeg(th theme, changed bool) []seg {
	if !changed {
		return nil
	}
	return []seg{{"  " + tr(m.lang(), mChanged), th.changed.Render}}
}

func toStrings[T ~string](vals []T) []string {
	out := make([]string, len(vals))
	for i, v := range vals {
		out[i] = string(v)
	}
	return out
}

// permDetail is the two-line detail bar for narrow terminals.
func (m Model) permDetail(th theme, w int) []string {
	lang := m.lang()
	switch m.perms.cursor {
	case "":
		return nil
	case rowKeyMode:
		return wrapMax(tr(lang, mDetailMode), w, 2)
	case rowKeyPrograms:
		return wrapMax(tr(lang, mDetailPrograms), w, 2)
	}
	t, _ := tools.Lookup(tools.ID(m.perms.cursor))
	return []string{
		clip(t.Description.In(string(lang)), w),
		th.muted.Render(clip(tr(lang, mDetRisk)+": "+t.Risk.In(string(lang)), w)),
	}
}

// permPanel is the right-side detail panel for wide terminals.
func (m Model) permPanel(th theme, w, h int) []string {
	lang := m.lang()
	iw := max(1, w-2)
	var lines []string
	add := func(ls ...string) { lines = append(lines, ls...) }
	para := func(s string) { add(wrap(s, iw)...) }
	labels := []msgID{mDetCategory, mDetDefault, mDetHourly, mDetSaved, mDetStaged}
	labelW := 0
	for _, id := range labels {
		labelW = max(labelW, width(tr(lang, id)))
	}
	kv := func(id msgID, v string) { add(clip(th.muted.Render(padRight(tr(lang, id), labelW))+"  "+v, iw)) }
	// A tampered config stages the unverified file, so its values are raw.
	savedStaged := func(saved, staged string) {
		kv(mDetSaved, disp(saved))
		shown := disp(staged)
		if staged != saved {
			shown += "  " + th.changed.Render(tr(lang, mChanged))
		}
		kv(mDetStaged, shown)
	}
	switch m.perms.cursor {
	case "":
	case rowKeyMode:
		add(th.title.Render(tr(lang, mRowMode)), "")
		para(tr(lang, mDetailMode))
		add("")
		para(tr(lang, mDetailModeRisk))
		add("")
		savedStaged(string(m.st.original.Mode), string(m.st.draft.Mode))
	case rowKeyPrograms:
		add(th.title.Render(tr(lang, mRowPrograms)), "")
		para(tr(lang, mDetailPrograms))
		add("")
		list := tr(lang, mAllowlistEmpty)
		if a := m.st.draft.Programs.Allowlist; len(a) > 0 {
			list = disp(strings.Join(a, ", "))
		}
		para(trf(lang, mDetailAllowlistFmt, list))
		add("")
		savedStaged(string(m.st.original.Programs.Mode), string(m.st.draft.Programs.Mode))
	default:
		t, _ := tools.Lookup(tools.ID(m.perms.cursor))
		add(th.title.Render(string(t.ID)), "")
		kv(mDetCategory, t.Category.Title().In(string(lang)))
		add(th.muted.Render(tr(lang, mDetRequest)))
		add(wrap(t.Method+" "+t.Path, iw)...)
		kv(mDetDefault, string(t.Default))
		kv(mDetHourly, trf(lang, mCallsPerHourFmt, t.HourlyCap()))
		savedStaged(string(m.st.original.Permission(t)), string(m.st.draft.Permission(t)))
		add("")
		para(t.Description.In(string(lang)))
		add("")
		para(tr(lang, mDetRisk) + ": " + t.Risk.In(string(lang)))
	}
	out := make([]string, h)
	bar := th.muted.Render(th.g.border.Left)
	for i := range out {
		line := ""
		if i < len(lines) {
			line = lines[i]
		}
		out[i] = bar + " " + clip(line, iw)
	}
	return out
}
