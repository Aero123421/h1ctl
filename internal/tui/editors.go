package tui

import (
	"context"
	"slices"
	"strings"

	tea "charm.land/bubbletea/v2"

	"github.com/Aero123421/h1ctl/internal/config"
	"github.com/Aero123421/h1ctl/internal/tools"
)

// listItem is a candidate value with an optional description.
type listItem struct{ value, note string }

// listSpec adapts the set editor to one config list (the program allowlist
// or the attachment directories).
type listSpec struct {
	title msgID // formatted with the list length
	input msgID // label of the text field
	// filter makes the text field narrow the rows as well.
	filter bool
	get    func(c config.Config) []string
	add    func(c *config.Config, v string)
	remove func(c *config.Config, v string)
	// parse turns input into a value, or returns the problem to show.
	parse func(lang config.Language, raw string) (string, string)
	notes func(m Model) []string
	// suggest returns extra candidates and a status line (loading, error).
	suggest func(m Model, th theme) ([]listItem, string)
}

// listEditor edits a set-like list: a text field offers to add its value
// (and filters the rows when the spec says so); enter toggles the selected
// row. Rows keep a stable order while the editor is open, so a removed
// value stays where it was and can be re-added in place. Every toggle is a
// staged, undoable edit.
type listEditor struct {
	spec   listSpec
	input  field
	cursor int
	scroll int
	// order is every value shown so far: the list at open, then additions.
	order []string
}

func newListEditor(spec listSpec, c config.Config) *listEditor {
	return &listEditor{spec: spec, order: slices.Clone(spec.get(c))}
}

type editorRow struct {
	add     bool
	value   string
	note    string
	member  bool
	problem string
}

func (o *listEditor) busy() bool           { return false }
func (o *listEditor) context(Model) keyCtx { return ctxListEditor }
func (o *listEditor) tone(Model) tone      { return toneInfo }

func (o *listEditor) rows(m Model, th theme) ([]editorRow, string) {
	raw := o.input.String()
	q := strings.ToLower(strings.TrimSpace(raw))
	members := o.spec.get(m.st.draft)
	match := func(texts ...string) bool {
		return q == "" || !o.spec.filter || slices.ContainsFunc(texts, func(s string) bool { return strings.Contains(strings.ToLower(s), q) })
	}
	var rows []editorRow
	if raw != "" {
		v, problem := o.spec.parse(m.lang(), raw)
		if problem != "" || !slices.Contains(members, v) {
			rows = append(rows, editorRow{add: true, value: v, problem: problem})
		}
	}
	seen := map[string]bool{}
	for _, v := range append(slices.Clone(o.order), members...) {
		if !seen[v] && match(v) {
			rows = append(rows, editorRow{value: v, member: slices.Contains(members, v)})
		}
		seen[v] = true
	}
	var status string
	if o.spec.suggest != nil {
		var items []listItem
		items, status = o.spec.suggest(m, th)
		for _, it := range items {
			if !seen[it.value] && match(it.value, it.note) {
				seen[it.value] = true
				rows = append(rows, editorRow{value: it.value, note: it.note})
			}
		}
	}
	return rows, status
}

func (o *listEditor) key(m *Model, msg tea.KeyPressMsg) tea.Cmd {
	th := m.theme()
	switch {
	case is(msg, keyEsc):
		if o.input.String() == "" {
			m.overlay = nil
			return nil
		}
		o.input.clear()
		o.cursor = 0
	case arrow(msg) != 0:
		o.cursor += arrow(msg)
	case is(msg, keyEnter):
		o.toggle(m, th)
	default:
		if o.input.key(msg) {
			o.cursor = 0
		}
	}
	rows, _ := o.rows(*m, th)
	o.cursor = max(0, min(o.cursor, len(rows)-1))
	w, h := m.overlaySize()
	o.scroll = follow(o.scroll, o.cursor, o.listHeight(*m, th, w, h), len(rows))
	return nil
}

func (o *listEditor) paste(m *Model, s string) {
	o.input.insert(s)
	o.cursor, o.scroll = 0, 0
}

func (o *listEditor) toggle(m *Model, th theme) {
	rows, _ := o.rows(*m, th)
	if o.cursor >= len(rows) {
		return
	}
	r := rows[o.cursor]
	switch {
	case r.problem != "":
		return
	case r.member:
		m.stage("", func(c *config.Config) { o.spec.remove(c, r.value) })
	default:
		m.stage("", func(c *config.Config) { o.spec.add(c, r.value) })
		if !slices.Contains(o.order, r.value) {
			o.order = append(o.order, r.value)
		}
		if r.add {
			o.input.clear()
		}
	}
}

// head and foot are the lines around the row list.
func (o *listEditor) chrome(m Model, th theme, w int) (head, foot []string) {
	lang := m.lang()
	label := tr(lang, o.spec.input)
	head = []string{inputBar(th, true, th.secondary.Render(label)+" "+o.input.render(th, true, max(1, w-width(label)-3)), w), ""}
	_, status := o.rows(m, th)
	if status != "" {
		foot = append(foot, status)
	}
	notes := o.spec.notes(m)
	if len(notes) > 0 {
		foot = append(foot, "")
	}
	for _, n := range notes {
		foot = append(foot, mutedLines(th, wrapMax(n, w, 2))...)
	}
	return head, foot
}

func (o *listEditor) listHeight(m Model, th theme, w, h int) int {
	head, foot := o.chrome(m, th, w)
	return max(1, h-len(head)-len(foot))
}

func (o *listEditor) view(m Model, th theme, w, h int) (string, []string) {
	lang := m.lang()
	rows, _ := o.rows(m, th)
	head, foot := o.chrome(m, th, w)
	listH := o.listHeight(m, th, w, h)
	var list []string
	for i, r := range window(rows, o.scroll, listH) {
		list = append(list, o.rowLine(th, lang, r, o.scroll+i == o.cursor, w))
	}
	if len(rows) == 0 {
		list = []string{th.muted.Render(tr(lang, mListEmpty))}
	}
	out := append(head, list...)
	return trf(lang, o.spec.title, len(o.spec.get(m.st.draft))), append(out, foot...)
}

func (o *listEditor) rowLine(th theme, lang config.Language, r editorRow, selected bool, w int) string {
	parts := []string{th.marker(selected)}
	switch {
	case r.problem != "":
		parts = append(parts, th.danger.Render("+ "+disp(r.problem)))
	case r.add:
		parts = append(parts, th.accent.Render("+ "+trf(lang, mAllowAddFmt, disp(r.value))))
	default:
		box, style := "[ ] ", th.muted
		if r.member {
			box, style = "[x] ", th.ok.Bold(true)
		}
		value := th.plain
		if selected {
			value = th.title
		}
		parts = append(parts, style.Render(box), value.Render(disp(r.value)))
		if r.note != "" {
			parts = append(parts, "  "+th.muted.Render(disp(r.note)))
		}
	}
	return rowLine(th, parts, selected, w)
}

var allowlistSpec = listSpec{
	title:  mAllowTitleFmt,
	input:  mAllowInput,
	filter: true,
	get:    func(c config.Config) []string { return c.Programs.Allowlist },
	add:    func(c *config.Config, v string) { c.Programs.Allowlist = append(c.Programs.Allowlist, v) },
	remove: func(c *config.Config, v string) {
		c.Programs.Allowlist = slices.DeleteFunc(c.Programs.Allowlist, func(s string) bool { return s == v })
	},
	parse: func(lang config.Language, raw string) (string, string) {
		v := tools.NormalizeHandle(raw)
		if !tools.ValidHandle(v) {
			return v, trf(lang, mAllowInvalidFmt, raw)
		}
		return v, ""
	},
	notes: func(m Model) []string {
		if m.st.draft.Programs.Mode == config.ProgramsAll {
			return []string{tr(m.lang(), mAllowModeAll)}
		}
		return nil
	},
	suggest: func(m Model, th theme) ([]listItem, string) {
		p := m.programs
		lang := m.lang()
		switch {
		case p.loading:
			return nil, th.muted.Render(th.spinnerFrame(m.frame) + " " + tr(lang, mAllowLoading))
		case p.err != nil:
			return nil, th.danger.Render(trf(lang, mAllowErrFmt, disp(p.err.Error())))
		}
		items := make([]listItem, 0, len(p.list))
		for _, prog := range p.list {
			if h := tools.NormalizeHandle(prog.Handle); tools.ValidHandle(h) {
				items = append(items, listItem{h, prog.Name})
			}
		}
		return items, ""
	},
}

var attachDirsSpec = listSpec{
	title: mDirsTitleFmt,
	input: mDirsInput,
	get:   func(c config.Config) []string { return c.Constraints.AllowedAttachDirs },
	add: func(c *config.Config, v string) {
		if !slices.Contains(c.Constraints.AllowedAttachDirs, v) {
			c.Constraints.AllowedAttachDirs = append(c.Constraints.AllowedAttachDirs, v)
		}
	},
	remove: func(c *config.Config, v string) {
		c.Constraints.AllowedAttachDirs = slices.DeleteFunc(c.Constraints.AllowedAttachDirs, func(s string) bool { return s == v })
	},
	parse: parseAttachDir,
	notes: func(m Model) []string {
		notes := []string{tr(m.lang(), mDirsRelative)}
		if len(m.st.draft.Constraints.AllowedAttachDirs) == 0 {
			notes = append(notes, tr(m.lang(), mDirsEmptyNote))
		}
		return notes
	},
}

// parseAttachDir accepts any non-empty path without control characters,
// kept as typed (relative paths resolve per invocation).
func parseAttachDir(lang config.Language, raw string) (string, string) {
	v := strings.TrimSpace(raw)
	if !config.ValidAttachDir(v) {
		return v, tr(lang, mDirsInvalid)
	}
	return v, ""
}

func (m *Model) openAllowlist() tea.Cmd {
	m.overlay = newListEditor(allowlistSpec, m.st.draft)
	if m.programs.fetched || m.programs.loading {
		return nil
	}
	m.programs.loading, m.programs.err = true, nil
	b, gen := m.backend, m.acctGen
	return m.netCmd(func(ctx context.Context) tea.Msg {
		list, err := b.Programs(ctx)
		return programsMsg{gen: gen, list: list, err: err}
	})
}

func (m *Model) openAttachDirs() tea.Cmd {
	m.overlay = newListEditor(attachDirsSpec, m.st.draft)
	return nil
}

// proxyOverlay edits network.proxy_url, the only proxy h1ctl ever uses.
type proxyOverlay struct {
	input   field
	problem string
}

func (m *Model) openProxy() tea.Cmd {
	o := &proxyOverlay{input: field{limit: 2048}}
	o.input.insert(m.st.draft.Network.ProxyURL)
	m.overlay = o
	return nil
}

func (o *proxyOverlay) busy() bool           { return false }
func (o *proxyOverlay) context(Model) keyCtx { return ctxProxy }
func (o *proxyOverlay) tone(Model) tone      { return toneInfo }

func (o *proxyOverlay) key(m *Model, msg tea.KeyPressMsg) tea.Cmd {
	switch {
	case is(msg, keyEsc):
		m.overlay = nil
	case is(msg, keyEnter):
		raw := strings.TrimSpace(o.input.String())
		if raw != "" {
			if _, err := config.ParseProxyURL(raw); err != nil {
				o.problem = trf(m.lang(), mProxyInvalidFmt, err.Error())
				return nil
			}
		}
		m.stage("", func(c *config.Config) { c.Network.ProxyURL = raw })
		m.overlay = nil
	default:
		if o.input.key(msg) {
			o.problem = ""
		}
	}
	return nil
}

func (o *proxyOverlay) paste(_ *Model, s string) {
	o.input.insert(s)
	o.problem = ""
}

func (o *proxyOverlay) view(m Model, th theme, w, _ int) (string, []string) {
	lang := m.lang()
	label := tr(lang, mProxyInput)
	lines := []string{inputBar(th, true, th.secondary.Render(label)+" "+o.input.render(th, true, max(1, w-width(label)-3)), w)}
	if o.problem != "" {
		lines = append(lines, "")
		lines = append(lines, th.callout(toneDanger, wrapStyled(th.danger, disp(o.problem), w-2, 2), w)...)
	}
	lines = append(lines, "")
	for _, id := range []msgID{mProxyOnly, mProxyEmpty, mProxyFormats} {
		lines = append(lines, mutedLines(th, wrapMax(tr(lang, id), w, 2))...)
	}
	return tr(lang, mProxyTitle), lines
}
