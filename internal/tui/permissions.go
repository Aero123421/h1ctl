package tui

import (
	"slices"
	"strings"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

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
	permCellW  = 8  // " allow " or "[allow]" + gap
	permListW  = 66 // marker + label + 3 cells + human-only + changed
	// panelMinW is the body width from which a detail card sits beside the
	// list: the body of a wideWidth terminal.
	panelMinW = wideWidth - 2*margin
	// detailLines is the height of the detail bar under a list on narrow
	// terminals.
	detailLines = 3
	// panelGap separates the list from the detail card.
	panelGap = 2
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
		listH -= detailLines + detailGap(bodyH)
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
	l := m.layout(m.theme())
	_, listH, _ := m.permsLayout(l.bodyW, l.bodyH)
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
		out = append(out, m.filterBar(th, w))
	}
	rows := m.permRows()
	listW := w
	if panel {
		listW = permListW
	}
	var list []string
	if len(rows) == 0 {
		list = []string{"  " + th.muted.Render(clip(disp(trf(lang, mFilterNoMatchFmt, m.perms.filter.String())), listW-2))}
	}
	for _, r := range window(rows, m.perms.scroll, listH) {
		list = append(list, m.permLine(th, r, r.key() == m.perms.cursor, listW))
	}
	list = padLines(list, listH)
	if panel {
		side := m.permPanel(th, w-listW-panelGap, listH)
		for i := range list {
			out = append(out, padRight(list[i], listW+panelGap)+side[i])
		}
		return out
	}
	out = append(append(out, list...), make([]string, detailGap(bodyH))...)
	return append(out, m.permDetail(th, w)...)
}

// detailGap is the blank line above a detail bar, dropped when the body is
// too short to spare it.
func detailGap(bodyH int) int {
	if bodyH < 12 {
		return 0
	}
	return 1
}

// filterBar is the live filter's input field; its stripe lights up while
// it takes keys.
func (m Model) filterBar(th theme, w int) string {
	label := tr(m.lang(), mFilterLabel)
	field := m.perms.filter.render(th, m.perms.typing, max(1, w-width(label)-6))
	return inputBar(th, m.perms.typing, th.accent.Render("/")+" "+th.secondary.Render(label)+" "+field, w)
}

func (m Model) permLine(th theme, r permRow, selected bool, w int) string {
	lang := m.lang()
	switch r.kind {
	case rowBlank:
		return ""
	case rowHeader:
		title := r.cat.Title().In(string(lang))
		if lang == config.LangEN {
			title = strings.ToUpper(title)
		}
		return "  " + th.header(title, w-2)
	case rowMode:
		modes := config.Modes()
		parts := []string{
			rowLabel(th, tr(lang, mRowMode), selected, permLabelW),
			choices(th, toStrings(modes), slices.Index(modes, m.st.draft.Mode), func(i int) tone { return modeTone(modes[i]) }),
		}
		return rowLine(th, append(parts, m.changedTag(th, m.st.draft.Mode != m.st.original.Mode)), selected, w)
	case rowPrograms:
		p := m.st.draft.Programs
		vals := []string{string(config.ProgramsAll), trf(lang, mListedFmt, len(p.Allowlist))}
		parts := []string{
			rowLabel(th, tr(lang, mRowPrograms), selected, permLabelW),
			choices(th, vals, slices.Index(config.ProgramsModes(), p.Mode), func(int) tone { return toneInfo }),
			" " + th.muted.Render(tr(lang, mEnterEdit)),
		}
		changed := p.Mode != m.st.original.Programs.Mode || !slices.Equal(p.Allowlist, m.st.original.Programs.Allowlist)
		return rowLine(th, append(parts, m.changedTag(th, changed)), selected, w)
	}
	t := r.tool
	cur := m.st.draft.Permission(t)
	parts := []string{rowLabel(th, string(t.ID), selected, permLabelW)}
	for _, p := range tools.Permissions() {
		switch {
		case p == cur:
			parts = append(parts, padRight(th.pill(permTone(p), string(p)), permCellW))
		case p == tools.Allow && t.HumanOnly():
			parts = append(parts, th.muted.Render(padRight(" -", permCellW)))
		default:
			parts = append(parts, th.muted.Render(padRight(" "+string(p), permCellW)))
		}
	}
	if t.HumanOnly() {
		parts = append(parts, th.muted.Render(tr(lang, mHumanOnly)))
	}
	return rowLine(th, append(parts, m.changedTag(th, cur != m.st.original.Permission(t))), selected, w)
}

// changedTag marks a row whose staged value differs from the saved one.
func (m Model) changedTag(th theme, changed bool) string {
	if !changed {
		return ""
	}
	return "  " + th.changed.Render(tr(m.lang(), mChanged))
}

func toStrings[T ~string](vals []T) []string {
	out := make([]string, len(vals))
	for i, v := range vals {
		out[i] = string(v)
	}
	return out
}

// permDetail is the detail bar under the list on narrow terminals: what
// the selected row does and what it risks, behind a stripe in the row's
// tone.
func (m Model) permDetail(th theme, w int) []string {
	lang := m.lang()
	var lines []string
	t := toneInfo
	switch m.perms.cursor {
	case "":
		return nil
	case rowKeyMode:
		lines = append(wrapStyled(th.plain, tr(lang, mDetailMode), w-2, 2), th.secondary.Render(clip(tr(lang, mDetailModeRisk), w-2)))
	case rowKeyPrograms:
		lines = append(wrapStyled(th.plain, tr(lang, mDetailPrograms), w-2, 2), th.secondary.Render(clip(m.allowlistText(), w-2)))
	default:
		tool, _ := tools.Lookup(tools.ID(m.perms.cursor))
		t = categoryTone(tool.Category)
		lines = append([]string{th.plain.Render(clip(tool.Description.In(string(lang)), w-2))},
			labeled(th, th.text(t), tr(lang, mDetRisk), tool.Risk.In(string(lang)), w-2, 2)...)
	}
	return th.aside(t, padLines(lines, detailLines), w)
}

// allowlistText names the allowlisted programs.
func (m Model) allowlistText() string {
	list := tr(m.lang(), mAllowlistEmpty)
	if a := m.st.draft.Programs.Allowlist; len(a) > 0 {
		list = disp(strings.Join(a, ", "))
	}
	return trf(m.lang(), mDetailAllowlistFmt, list)
}

// permPanel is the detail card beside the list on wide terminals.
func (m Model) permPanel(th theme, w, h int) []string {
	lang := m.lang()
	frame := th.sideCard(w, h)
	iw := max(1, frame.textW())
	var lines []string
	add := func(ls ...string) { lines = append(lines, ls...) }
	para := func(style lipgloss.Style, s string) {
		for _, l := range wrap(s, iw) {
			add(style.Render(l))
		}
	}
	labels := []msgID{mDetCategory, mDetDefault, mDetHourly, mDetSaved, mDetStaged}
	labelW := 0
	for _, id := range labels {
		labelW = max(labelW, width(tr(lang, id)))
	}
	kv := func(id msgID, v string) { add(clip(th.muted.Render(padRight(tr(lang, id), labelW))+"  "+v, iw)) }
	// A tampered config stages the unverified file, so its values are raw.
	savedStaged := func(saved, staged string, toneOf func(string) tone) {
		kv(mDetSaved, th.pill(toneOf(saved), disp(saved)))
		shown := th.pill(toneOf(staged), disp(staged))
		if staged == saved {
			kv(mDetStaged, shown)
			return
		}
		tag := th.changed.Render(tr(lang, mChanged))
		if labelW+2+width(shown)+2+width(tag) <= iw {
			kv(mDetStaged, shown+"  "+tag)
			return
		}
		// A narrow card puts the tag under the value.
		kv(mDetStaged, shown)
		add(strings.Repeat(" ", labelW+2) + tag)
	}
	modeTones := func(s string) tone { return modeTone(config.Mode(s)) }
	infoTones := func(string) tone { return toneInfo }
	permTones := func(s string) tone { return permTone(tools.Permission(s)) }
	switch m.perms.cursor {
	case "":
	case rowKeyMode:
		add(th.title.Render(tr(lang, mRowMode)), "")
		para(th.secondary, tr(lang, mDetailMode))
		add("")
		savedStaged(string(m.st.original.Mode), string(m.st.draft.Mode), modeTones)
		add(th.rule(iw), "")
		add(th.callout(toneInfo, wrapStyled(th.secondary, tr(lang, mDetailModeRisk), iw-2, 3), iw)...)
	case rowKeyPrograms:
		add(th.title.Render(tr(lang, mRowPrograms)), "")
		para(th.secondary, tr(lang, mDetailPrograms))
		add("")
		savedStaged(string(m.st.original.Programs.Mode), string(m.st.draft.Programs.Mode), infoTones)
		add(th.rule(iw), "")
		para(th.secondary, m.allowlistText())
	default:
		t, _ := tools.Lookup(tools.ID(m.perms.cursor))
		rt := categoryTone(t.Category)
		add(th.title.Render(clip(string(t.ID), iw)))
		method := th.pill(methodTone(t.Method), t.Method)
		if width(method)+1+width(t.Path) <= iw {
			add(method + " " + th.secondary.Render(t.Path))
		} else {
			add(method)
			para(th.secondary, t.Path)
		}
		add("")
		kv(mDetCategory, th.plain.Render(t.Category.Title().In(string(lang))))
		kv(mDetDefault, th.pill(permTone(t.Default), string(t.Default)))
		kv(mDetHourly, th.plain.Render(trf(lang, mCallsPerHourFmt, t.HourlyCap())))
		savedStaged(string(m.st.original.Permission(t)), string(m.st.draft.Permission(t)), permTones)
		add(th.rule(iw), "")
		para(th.plain, t.Description.In(string(lang)))
		add("")
		risk := append([]string{th.text(rt).Render(tr(lang, mDetRisk))}, wrapStyled(th.secondary, t.Risk.In(string(lang)), iw-2, 4)...)
		add(th.callout(rt, risk, iw)...)
	}
	return th.card(fitCard(lines, frame), frame)
}
