package tui

import (
	"strings"

	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"
)

// The widgets every screen builds rows and fields from.

// inputBar draws a one-line text field across w cells as a well on the
// surface color, which stands out both on the terminal background and
// inside an elevated card. A stripe on its left lights up in the accent
// color while it has the focus; without color the focus shows as ">".
func inputBar(th theme, focused bool, content string, w int) string {
	var stripe string
	switch {
	case th.noColor && focused:
		stripe = th.accent.Render(">")
	case th.noColor:
		stripe = " "
	default:
		edge := th.p.border
		if focused {
			edge = th.p.accent
		}
		stripe = lipgloss.NewStyle().Foreground(edge).Render(th.g.bar)
	}
	return th.fill(stripe+" "+content, th.p.surface, w)
}

// rowLine joins a row's rendered parts and clips them to w cells. The
// selected row keeps every part's color on the selected surface; without
// color it is drawn in reverse video instead.
func rowLine(th theme, parts []string, selected bool, w int) string {
	line := clip(strings.Join(parts, ""), w)
	switch {
	case !selected:
		return line
	case th.noColor:
		return th.selected.Render(padRight(ansi.Strip(line), w))
	}
	return th.fill(line, th.p.selected, w)
}

// rowLabel is a row's marker and label: bold when selected.
func rowLabel(th theme, label string, selected bool, w int) string {
	style := th.plain
	if selected {
		style = th.title
	}
	return th.marker(selected) + style.Render(padRight(label, w))
}

// choices renders a segmented control: the active value as a pill in its
// tone, the others muted, each in a cell one space wider than its pill so
// that values never shift when the selection moves.
func choices(th theme, vals []string, active int, toneOf func(i int) tone) string {
	var b strings.Builder
	for i, v := range vals {
		cell := th.muted.Render(" " + v + " ")
		if i == active {
			cell = th.pill(toneOf(i), v)
		}
		b.WriteString(cell + " ")
	}
	return b.String()
}

// labeled wraps text into at most n lines of w cells after a styled label,
// continuation lines indented under the text.
func labeled(th theme, style lipgloss.Style, label, text string, w, n int) []string {
	lw := width(label) + 2
	lines := wrapMax(text, max(1, w-lw), n)
	out := make([]string, len(lines))
	for i, l := range lines {
		lead := strings.Repeat(" ", lw)
		if i == 0 {
			lead = style.Render(label) + "  "
		}
		out[i] = lead + th.secondary.Render(l)
	}
	return out
}
