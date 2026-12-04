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
	colOutcome  = 11 // " cancelled " pill
	colGap      = "  "
	// logChrome is the title, a spacer, the column header and its hairline;
	// logDetailLines the detail bar under the list.
	logChrome      = 4
	logDetailLines = 2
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

func logListHeight(bodyH int) int {
	return max(1, bodyH-logChrome-logDetailLines-detailGap(bodyH))
}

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
	out := []string{m.logTitle(th, w), ""}
	entries := m.logEntries()
	listH := logListHeight(bodyH)
	switch {
	case m.log.err != nil:
		return append(out, "  "+th.danger.Render(clip(trf(lang, mLogErrFmt, disp(m.log.err.Error())), w-2)))
	case m.log.entries == nil && m.log.loading:
		return append(out, "  "+th.muted.Render(tr(lang, mLogLoading)))
	case len(entries) == 0 && m.log.blockedOnly:
		return append(out, "  "+th.muted.Render(clip(tr(lang, mLogEmptyBlocked), w-2)))
	case len(entries) == 0:
		return append(out, "  "+th.muted.Render(tr(lang, mLogEmpty)))
	}
	cols := logColumns(w)
	header := "  " + strings.Join([]string{
		padRight(tr(lang, mColTime), colTime), padRight(tr(lang, mColTool), colTool),
		padRight(tr(lang, mColProgram), cols.program), padRight(tr(lang, mColDecision), cols.decision), tr(lang, mColOutcome),
	}, colGap)
	out = append(out, th.secondary.Bold(true).Render(clip(header, w)), th.rule(w))
	var list []string
	for i, e := range window(entries, m.log.scroll, listH) {
		list = append(list, m.logLine(th, e, m.log.scroll+i == m.log.cursor, cols, w))
	}
	out = append(out, padLines(list, listH)...)
	out = append(out, make([]string, detailGap(bodyH))...)
	return append(out, m.logDetail(th, entries[m.log.cursor], w)...)
}

// logTitle is the title with the active filter, and the hash chain status
// on the right.
func (m Model) logTitle(th theme, w int) string {
	lang := m.lang()
	filter := th.pill(toneNeutral, tr(lang, mLogAll))
	if m.log.blockedOnly {
		filter = th.pill(toneWarn, tr(lang, mLogBlocked))
	}
	left := th.title.Render(tr(lang, mLogTitle)) + "  " + filter
	if m.log.loading {
		left += "  " + th.accent.Render(th.spinnerFrame(m.frame))
	}
	chain := clip(m.chainStatus(th), max(0, w-width(left)-2))
	return left + strings.Repeat(" ", max(2, w-width(left)-width(chain))) + chain
}

// chainStatus is the result of the hash chain check.
func (m Model) chainStatus(th theme) string {
	lang := m.lang()
	v := m.log.verify
	switch {
	case m.log.verifying:
		return th.muted.Render(th.spinnerFrame(m.frame) + " " + tr(lang, mChainChecking))
	case m.log.verifyErr != nil:
		return th.pill(toneDanger, trf(lang, mChainErrFmt, disp(m.log.verifyErr.Error())))
	case !v.OK:
		return th.pill(toneDanger, trf(lang, mChainBrokenFmt, v.BrokenAt, disp(v.Problem)))
	}
	return th.pill(toneOK, trf(lang, mChainOKFmt, v.Entries))
}

func decisionText(e audit.Entry) string {
	if e.Blocked() && e.Reason != "" {
		return string(e.Decision) + " (" + e.Reason + ")"
	}
	return string(e.Decision)
}

// decisionTone grades what the policy decided.
func decisionTone(e audit.Entry) tone {
	switch {
	case e.Blocked():
		return toneDanger
	case e.Decision == audit.DecisionCancelled:
		return toneWarn
	case e.Decision == audit.DecisionNone:
		return toneNeutral
	}
	return toneOK
}

// outcomeTone grades what happened to the call.
func outcomeTone(o audit.Outcome) tone {
	switch o {
	case audit.OutcomeOK:
		return toneOK
	case audit.OutcomeError:
		return toneDanger
	case audit.OutcomeBlocked, audit.OutcomeCancelled:
		return toneWarn
	}
	return toneNeutral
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
	cell := func(s string, cw int) string { return padRight(clip(s, cw), cw) + colGap }
	decision := th.pill(decisionTone(e), disp(string(e.Decision)))
	if e.Blocked() && e.Reason != "" {
		decision += " " + th.muted.Render(disp(e.Reason))
	}
	tool := th.plain
	if selected {
		tool = th.title
	}
	return rowLine(th, []string{
		th.marker(selected) + cell(th.secondary.Render(m.entryTime(e, "01-02 15:04:05")), colTime),
		cell(tool.Render(disp(e.Tool)), colTool),
		cell(th.secondary.Render(disp(program)), cols.program),
		cell(decision, cols.decision),
		th.pill(outcomeTone(e.Outcome), disp(string(e.Outcome))),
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
	lines := []string{th.plain.Render(clip(disp(first), w-2)), th.secondary.Render(clip(disp(second), w-2))}
	return th.aside(decisionTone(e), lines, w)
}
