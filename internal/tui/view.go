package tui

import (
	"strings"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/Aero123421/h1ctl/internal/config"
)

// Screen geometry. Anything smaller than minWidth x minHeight gets a
// one-line request to enlarge the terminal.
const (
	minWidth  = 50
	minHeight = 14
	// wideWidth is the width from which the header takes a single line and
	// the Permissions and Settings screens open a detail card.
	wideWidth = 100
	// margin is the breathing room left and right of everything below the
	// top bar.
	margin = 1
	// footerLines are the status line and the key hints.
	footerLines = 2
	// maxBoxInner is the widest text column of an overlay card.
	maxBoxInner = 70
)

// tooSmall reports whether the terminal is below the smallest size the
// layout supports, where View shows only a request to enlarge it.
func (m Model) tooSmall() bool {
	w, h := m.size()
	return w < minWidth || h < minHeight
}

// layout is where the main screen puts its parts. View draws from it, and
// scrolling and mouse hit-testing measure with it, so they always agree.
type layout struct {
	// wide puts brand, tabs and status on one bar.
	wide bool
	// head is the number of header lines above the banner; the tab bar sits
	// on row tabsY from column tabsX.
	head, tabsY, tabsX  int
	banner              []string
	bodyY, bodyW, bodyH int
}

func (m Model) layout(th theme) layout {
	w, h := m.size()
	l := layout{wide: w >= wideWidth, bodyW: max(1, w-2*margin), banner: m.bannerLines(th, w)}
	if l.wide {
		// The bar, then a blank line of breathing room.
		l.head, l.tabsX = 2, 1+width(th.badge(tr(m.lang(), mAppName)))+2
	} else {
		// The bar, the tab bar and a hairline.
		l.head, l.tabsY, l.tabsX = 3, 1, margin
	}
	l.bodyY = l.head + len(l.banner)
	l.bodyH = max(1, h-l.bodyY-footerLines)
	return l
}

// View renders the whole screen. It only reads the model.
func (m Model) View() tea.View {
	w, h := m.size()
	th := m.theme()
	var lines []string
	switch {
	case m.tooSmall():
		lines = wrap(trf(m.lang(), mTooSmallFmt, minWidth, minHeight), w)
	case !m.loaded:
		lines = m.viewLoading(th, w, h)
	case m.wizard != nil:
		lines = m.wizard.view(m, th, w, h)
	default:
		lines = m.viewMain(th, w)
	}
	v := tea.NewView(fitScreen(lines, w, h))
	v.AltScreen = true
	v.WindowTitle = "h1ctl config"
	if m.st.draft.Display.Mouse == config.On {
		v.MouseMode = tea.MouseModeCellMotion
	}
	return v
}

func (m Model) viewLoading(th theme, w, h int) []string {
	lines := make([]string, max(0, h/2-2), h)
	brand := th.badge(tr(m.lang(), mAppName))
	msg := th.accent.Render(th.spinnerFrame(m.frame)) + " " + th.secondary.Render(tr(m.lang(), mLoadingConfig))
	lines = append(lines, lipgloss.PlaceHorizontal(w, lipgloss.Center, brand), "", lipgloss.PlaceHorizontal(w, lipgloss.Center, msg))
	for len(lines) < h-1 {
		lines = append(lines, "")
	}
	return append(lines, indent(footerLine(th, m.lang(), ctxLoading, w-2*margin)))
}

func (m Model) viewMain(th theme, w int) []string {
	l := m.layout(th)
	lines := m.headerLines(th, l, w)
	lines = append(lines, l.banner...)
	var body []string
	if m.overlay != nil {
		body = m.overlayBox(th, l.bodyW, l.bodyH)
	} else {
		switch m.tab {
		case tabPermissions:
			body = m.viewPermissions(th, l.bodyW, l.bodyH)
		case tabLog:
			body = m.viewLog(th, l.bodyW, l.bodyH)
		case tabSettings:
			body = m.viewSettings(th, l.bodyW, l.bodyH)
		}
	}
	for _, b := range padLines(body, l.bodyH) {
		lines = append(lines, indent(b))
	}
	return append(lines, m.statusLine(th, w), indent(footerLine(th, m.lang(), m.keyContext(), l.bodyW)))
}

// indent puts the side margin in front of a body line.
func indent(s string) string { return strings.Repeat(" ", margin) + s }

func padLines(lines []string, n int) []string {
	if len(lines) >= n {
		return lines[:n]
	}
	out := make([]string, n)
	copy(out, lines)
	return out
}

func (m Model) keyContext() keyCtx {
	switch {
	case !m.loaded:
		return ctxLoading
	case m.wizard != nil:
		return m.wizard.context(m)
	case m.overlay != nil:
		return m.overlay.context(m)
	case m.tab == tabLog:
		return ctxLog
	case m.tab == tabSettings:
		return ctxSettings
	case m.perms.typing:
		return ctxFilter
	case m.trust == config.StateTampered:
		return ctxPermsTampered
	}
	return ctxPerms
}

// headerLines are the top bar and, on narrow terminals, the tab bar below
// it on a hairline.
func (m Model) headerLines(th theme, l layout, w int) []string {
	brand := th.badge(tr(m.lang(), mAppName))
	if l.wide {
		return []string{m.topBar(th, brand+"  "+m.tabBar(th), w), ""}
	}
	return []string{m.topBar(th, brand, w), indent(m.tabBar(th)), indent(th.rule(w - 2*margin))}
}

// topBar is the elevated bar across the top: left on the left, who is
// logged in, whether the config is trusted, the enforced mode and the
// number of staged changes on the right. Every state is text; color only
// reinforces it.
func (m Model) topBar(th theme, left string, w int) string {
	room := w - 2 - width(left) - 2
	right := m.statusItems(th, room)
	gap := max(2, w-2-width(left)-width(right))
	return th.fill(" "+left+strings.Repeat(" ", gap)+right, th.p.elevated, w)
}

// statusItems fits the account and trust status into room cells. The
// username gives way first: trust, mode and unsaved changes must stay
// readable.
func (m Model) statusItems(th theme, room int) string {
	lang := m.lang()
	var user string
	switch {
	case m.acct.loading:
		user = th.muted.Render(th.spinnerFrame(m.frame))
	case m.acct.acct.LoggedIn:
		user = th.title.Render("@" + disp(m.acct.acct.Username))
	default:
		user = th.muted.Render(tr(lang, mNotLoggedIn))
	}
	items := []string{m.signature(th), th.secondary.Render(trf(lang, mModeFmt, "")) + m.modePill(th)}
	if n := len(m.st.Diff()); n > 0 {
		items = append(items, th.pill(toneWarn, trf(lang, mUnsavedFmt, n)))
	}
	status := strings.Join(items, "  ")
	if left := room - width(status) - 2; left >= 4 {
		return clip(user, left) + "  " + status
	}
	return clip(status, max(0, room))
}

func (m Model) signature(th theme) string {
	lang := m.lang()
	switch m.trust {
	case config.StateVerified:
		return th.pill(toneOK, tr(lang, mSigSigned))
	case config.StateFirstRun:
		return th.pill(toneNeutral, tr(lang, mSigFirstRun))
	case config.StateNoKeychain:
		return th.pill(toneWarn, tr(lang, mSigNoKeychain))
	case config.StateTampered:
		return th.pill(toneDanger, tr(lang, mSigTampered))
	case config.StateUnverifiable:
		return th.pill(toneDanger, tr(lang, mSigUnverifiable))
	}
	return th.pill(toneNeutral, tr(lang, mSigLoading))
}

// modePill is the mode h1ctl actually enforces right now, which can be
// stricter than the saved one.
func (m Model) modePill(th theme) string {
	lang := m.lang()
	switch {
	case m.trust.FailsClosed():
		return th.pill(toneDanger, tr(lang, mModeBlocked))
	case m.trust == config.StateNoKeychain || m.acct.acct.Source == config.SourceEnv:
		return th.pill(toneWarn, trf(lang, mModeForcedFmt, config.ModeReadOnly))
	}
	mode := m.st.original.Mode
	return th.pill(modeTone(mode), disp(string(mode)))
}

var tabTitles = [tabCount]msgID{mTabPermissions, mTabLog, mTabSettings}

// tabLabels returns each tab's label without decoration.
func (m Model) tabLabels() []string {
	out := make([]string, tabCount)
	for t := range tabCount {
		out[t] = string(rune('1'+t)) + " " + tr(m.lang(), tabTitles[t])
	}
	return out
}

// tabCell is the width of a tab label on the bar: a pill or bracket pair
// around the active one, a space on each side of the others.
func tabCell(label string) int { return width(label) + 2 }

const tabGap = " "

// tabBar shows every screen; the active one is a tinted pill (bracketed
// without color) so the labels never shift when switching.
func (m Model) tabBar(th theme) string {
	labels := m.tabLabels()
	for t, label := range labels {
		if tab(t) == m.tab {
			labels[t] = th.pill(toneInfo, label)
		} else {
			labels[t] = th.secondary.Render(" " + label + " ")
		}
	}
	return strings.Join(labels, tabGap)
}

// bannerLines explain a trust state that restricts tools: a tinted callout
// of at most three lines across the body width, and a spacer when the
// terminal is tall enough to spare one.
func (m Model) bannerLines(th theme, w int) []string {
	if !m.loaded || m.wizard != nil {
		return nil
	}
	lang := m.lang()
	var head msgID
	t := toneDanger
	switch m.trust {
	case config.StateTampered:
		head = mBannerTampered
	case config.StateUnverifiable:
		head = mBannerUnverifiable
	case config.StateNoKeychain:
		head, t = mBannerNoKeychain, toneWarn
	default:
		return nil
	}
	bw := w - 2*margin
	var lines []string
	for _, l := range wrapMax(tr(lang, head), bw-2, 2) {
		lines = append(lines, th.text(t).Render(l))
	}
	if m.problem != "" {
		lines = append(lines, th.secondary.Render(clip(trf(lang, mReasonFmt, disp(m.problem)), bw-2)))
	}
	out := th.callout(t, lines, bw)
	for i := range out {
		out[i] = indent(out[i])
	}
	if _, h := m.size(); h >= 20 {
		out = append(out, "")
	}
	return out
}

// statusLine shows a toast as a tinted bar across the screen, otherwise the
// scroll position, right-aligned.
func (m Model) statusLine(th theme, w int) string {
	if m.toast.kind == toastNone {
		s := clip(m.tabStatus(), w-2*margin)
		if s == "" {
			return ""
		}
		return strings.Repeat(" ", w-margin-width(s)) + th.muted.Render(s)
	}
	t := toneInfo
	switch m.toast.kind {
	case toastWarn, toastArmed:
		t = toneWarn
	case toastError:
		t = toneDanger
	}
	// Toasts carry raw values (undo labels, errors, names); the catalog text
	// around them passes disp unchanged.
	text := clip(disp(m.toast.text), w)
	var prefix string
	switch {
	case width(text)+3 <= w:
		prefix = " " + th.text(t).UnsetBold().Render(th.g.bar) + " "
	case width(text)+1 <= w:
		prefix = " "
	}
	var bg = th.p.tones[t].bg
	return th.fill(prefix+th.text(t).Render(text), bg, w)
}

func (m Model) tabStatus() string {
	if m.overlay != nil || m.wizard != nil {
		return ""
	}
	switch m.tab {
	case tabPermissions:
		return m.permsStatus()
	case tabLog:
		return m.logStatus()
	case tabSettings:
		return m.settingsStatus()
	}
	return ""
}

// overlayFrame is the overlay card for a body of w x h: generous padding,
// trimmed on small terminals.
func overlayFrame(w, h int) box {
	b := box{padX: 2, padY: 1}
	if w < 64 {
		b.padX = 1
	}
	if h < 16 {
		b.padY = 0
	}
	b.w = min(w, maxBoxInner+2+2*b.padX)
	return b
}

// overlayInner is the text area of an overlay card in a body of w x h.
func overlayInner(w, h int) (int, int) { return overlayArea(overlayFrame(w, h), h) }

func overlayArea(b box, h int) (int, int) { return max(1, b.textW()), max(1, h-2-2*b.padY) }

// overlayBox draws the overlay as an elevated card centered on the body,
// its border colored by what confirming it does. Content comes first: an
// overlay too long for the padded card takes the padding rows.
func (m Model) overlayBox(th theme, w, h int) []string {
	frame := overlayFrame(w, h)
	lines := m.overlayLines(th, frame, h)
	if _, ih := overlayArea(frame, h); frame.padY > 0 && len(lines) > ih {
		frame.padY = 0
		lines = m.overlayLines(th, frame, h)
	}
	_, ih := overlayArea(frame, h)
	lines = lines[:min(len(lines), ih)]
	frame.edge, frame.bg = th.p.accent, th.p.elevated
	if t := m.overlay.tone(m); t != toneInfo {
		frame.edge = th.p.tones[t].fg
	}
	card := th.card(lines, frame)
	return strings.Split(lipgloss.Place(w, h, lipgloss.Center, lipgloss.Center, strings.Join(card, "\n")), "\n")
}

// overlayLines is the overlay's title, a blank line and its content, for a
// card frame in a body h lines high.
func (m Model) overlayLines(th theme, frame box, h int) []string {
	iw, ih := overlayArea(frame, h)
	title, body := m.overlay.view(m, th, iw, ih-2)
	return append([]string{th.title.Render(clip(title, iw)), ""}, body...)
}

// overlaySize is the content area an overlay can use for its own lines,
// so overlays can clamp scrolling in Update the same way View draws.
func (m Model) overlaySize() (int, int) {
	l := m.layout(m.theme())
	iw, ih := overlayInner(l.bodyW, l.bodyH)
	return iw, ih - 2
}

// clampScroll keeps every cursor on a visible row after any update.
func (m *Model) clampScroll() {
	l := m.layout(m.theme())
	m.clampPerms(l.bodyW, l.bodyH)
	m.clampLog(l.bodyH)
	m.clampSettings(l.bodyW, l.bodyH)
}
