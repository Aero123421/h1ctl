package tui

import (
	"strings"

	tea "charm.land/bubbletea/v2"

	"github.com/Aero123421/h1ctl/internal/audit"
	"github.com/Aero123421/h1ctl/internal/tools"
)

// Log column widths (the decision column takes the rest).
const (
	colTime    = 14
	colTool    = 17
	colProgram = 10
	// Wide terminals give the decision column up to maxDecision cells and
	// the rest to the program column.
	maxDecision = 36
	maxProgram  = 40
	colOutcome  = 9
	colGap      = "  "
	logChrome   = 3 // title, chain status, column header
)

// logView is the Log tab state. req tags each refresh so a slow, stale
// response never overwrites a newer one.
type logView struct {
	loading, verifying bool
	req                int
	entries            []audit.Entry
	err                error
	verify             audit.VerifyResult
	verifyErr          error
	blockedOnly        bool
	cursor, scroll     int
}

// logEntries are the visible entries, newest first.
func (m Model) logEntries() []audit.Entry {
	if !m.log.blockedOnly {
		return m.log.entries
	}
	var out []audit.Entry
	for _, e := range m.log.entries {
		if e.Blocked() {
			out = append(out, e)
		}
	}
	return out
}

func logListHeight(bodyH int) int { return max(1, bodyH-logChrome-detailBarH) }

func (m *Model) clampLog(bodyH int) {
	n := len(m.logEntries())
	m.log.cursor = max(0, min(m.log.cursor, n-1))
	m.log.scroll = follow(m.log.scroll, m.log.cursor, logListHeight(bodyH), n)
}

func (m *Model) logKey(msg tea.KeyPressMsg) (tea.Cmd, bool) {
	switch {
	case is(msg, keyMove):
		m.log.cursor += direction(msg)
	case is(msg, keyBlocked):
		m.log.blockedOnly = !m.log.blockedOnly
		m.log.cursor, m.log.scroll = 0, 0
	case is(msg, keyEnter), msg.String() == "right", msg.String() == "l":
		return m.jumpFromLog(), true
	default:
		return nil, false
	}
	return nil, true
}

// jumpFromLog opens the permission row of the selected blocked entry.
func (m *Model) jumpFromLog() tea.Cmd {
	entries := m.logEntries()
	if len(entries) == 0 {
		return nil
	}
	e := entries[m.log.cursor]
	if !e.Blocked() {
		return m.notify(toastInfo, tr(m.lang(), mLogNotBlocked))
	}
	t, ok := tools.Lookup(tools.ID(e.Tool))
	if !ok {
		return m.notify(toastInfo, trf(m.lang(), mLogNotToolFmt, e.Tool))
	}
	m.jumpToTool(t.ID)
	return m.notify(toastInfo, trf(m.lang(), mJumpedFmt, t.ID, bindings[keyChange].short.in(m.theme().g)))
}

func (m Model) logStatus() string {
	if n := len(m.logEntries()); n > 0 {
		return trf(m.lang(), mEntryFmt, m.log.cursor+1, n)
	}
	return ""
}

func (m Model) viewLog(th theme, w, bodyH int) []string {
	lang := m.lang()
	title := tr(lang, mLogTitleAll)
	if m.log.blockedOnly {
		title = tr(lang, mLogTitleBlocked)
	}
	if m.log.loading {
		title += "  " + th.accent.Render(th.spinnerFrame(m.frame))
	}
	out := []string{th.title.Render(title), m.chainLine(th, w)}
	entries := m.logEntries()
	listH := logListHeight(bodyH)
	switch {
	case m.log.err != nil:
		return append(out, "", th.danger.Render(clip(trf(lang, mLogErrFmt, disp(m.log.err.Error())), w)))
	case m.log.entries == nil && m.log.loading:
		return append(out, "", th.muted.Render(tr(lang, mLogLoading)))
	case len(entries) == 0 && m.log.blockedOnly:
		return append(out, "", th.muted.Render(clip(tr(lang, mLogEmptyBlocked), w)))
	case len(entries) == 0:
		return append(out, "", th.muted.Render(tr(lang, mLogEmpty)))
	}
	cols := logColumns(w)
	header := "  " + strings.Join([]string{
		padRight(tr(lang, mColTime), colTime), padRight(tr(lang, mColTool), colTool),
		padRight(tr(lang, mColProgram), cols.program), padRight(tr(lang, mColDecision), cols.decision), tr(lang, mColOutcome),
	}, colGap)
	out = append(out, th.muted.Render(clip(header, w)))
	var list []string
	for i, e := range window(entries, m.log.scroll, listH) {
		list = append(list, m.logLine(th, e, m.log.scroll+i == m.log.cursor, cols, w))
	}
	out = append(out, padLines(list, listH)...)
	out = append(out, th.rule(w))
	return append(out, m.logDetail(th, entries[m.log.cursor], w)...)
}

func (m Model) chainLine(th theme, w int) string {
	lang := m.lang()
	v := m.log.verify
	switch {
	case m.log.verifying:
		return th.muted.Render(th.spinnerFrame(m.frame) + " " + tr(lang, mChainChecking))
	case m.log.verifyErr != nil:
		return th.danger.Render(clip(trf(lang, mChainErrFmt, disp(m.log.verifyErr.Error())), w))
	case !v.OK:
		return th.danger.Render(clip(trf(lang, mChainBrokenFmt, v.BrokenAt, disp(v.Problem)), w))
	}
	return th.ok.Render(clip(trf(lang, mChainOKFmt, v.Entries), w))
}

func decisionText(e audit.Entry) string {
	if e.Blocked() && e.Reason != "" {
		return string(e.Decision) + " (" + e.Reason + ")"
	}
	return string(e.Decision)
}

func (m Model) entryTime(e audit.Entry, layout string) string {
	t := e.Time()
	if t.IsZero() {
		return "-"
	}
	return t.In(m.now().Location()).Format(layout)
}

// logCols are the widths of the two flexible log columns.
type logCols struct{ program, decision int }

func logColumns(w int) logCols {
	rest := w - 2 - colTime - colTool - colProgram - colOutcome - 4*len(colGap)
	dec := max(8, min(maxDecision, rest))
	return logCols{program: colProgram + min(maxProgram-colProgram, max(0, rest-dec)), decision: dec}
}

func (m Model) logLine(th theme, e audit.Entry, selected bool, cols logCols, w int) string {
	program := e.Program
	if program == "" {
		program = "-"
	}
	decStyle, outStyle := th.plain.Render, th.plain.Render
	switch {
	case e.Blocked():
		decStyle = th.danger.Render
	case e.Decision == audit.DecisionCancelled:
		decStyle = th.warn.Render
	}
	switch e.Outcome {
	case audit.OutcomeOK:
		outStyle = th.ok.Render
	case audit.OutcomeError:
		outStyle = th.danger.Render
	}
	cell := func(s string, cw int) string { return padRight(clip(disp(s), cw), cw) + colGap }
	return rowLine(th, []seg{
		{marker(selected) + cell(m.entryTime(e, "01-02 15:04:05"), colTime), th.muted.Render},
		{cell(e.Tool, colTool), th.plain.Render},
		{cell(program, cols.program), th.plain.Render},
		{cell(decisionText(e), cols.decision), decStyle},
		{disp(string(e.Outcome)), outStyle},
	}, selected, w)
}

// logDetail explains the selected entry and what enter does with it.
func (m Model) logDetail(th theme, e audit.Entry, w int) []string {
	lang := m.lang()
	first := trf(lang, mLogDetailFmt, e.Seq, m.entryTime(e, "2006-01-02 15:04:05 MST"),
		decisionText(e), e.ExitCode, e.DurationMS)
	var second string
	_, isTool := tools.Lookup(tools.ID(e.Tool))
	switch {
	case !e.Blocked():
		second = tr(lang, mLogNotBlocked)
	case !isTool:
		second = trf(lang, mLogNotToolFmt, e.Tool)
	default:
		second = trf(lang, mLogJumpHintFmt, e.Tool)
	}
	return []string{clip(disp(first), w), th.muted.Render(clip(disp(second), w))}
}
