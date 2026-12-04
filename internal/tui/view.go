package tui

import (
	"strings"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/Aero123421/h1ctl/internal/config"
)

// Smallest terminal the full layout supports; anything smaller gets a
// one-line request to enlarge it.
const (
	minWidth  = 50
	minHeight = 14
	// chromeLines are header, tab bar, two rules, key hints and status.
	chromeLines = 6
	maxBoxInner = 70
)

// tooSmall reports whether the terminal is below the smallest size the
// layout supports, where View shows only a request to enlarge it.
func (m Model) tooSmall() bool {
	w, h := m.size()
	return w < minWidth || h < minHeight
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
		lines = m.viewMain(th, w, h)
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
	lines := make([]string, max(0, h/2-1), h)
	msg := th.accent.Render(th.spinnerFrame(m.frame)) + " " + tr(m.lang(), mLoadingConfig)
	lines = append(lines, lipgloss.PlaceHorizontal(w, lipgloss.Center, msg))
	for len(lines) < h-1 {
		lines = append(lines, "")
	}
	return append(lines, footerLine(th, m.lang(), ctxLoading, w))
}

func (m Model) viewMain(th theme, w, h int) []string {
	banner := m.bannerLines(th, w)
	bodyH := m.bodyHeight(th, w, h)
	lines := []string{m.headerLine(th, w)}
	lines = append(lines, banner...)
	lines = append(lines, m.tabLine(th), th.rule(w))
	var body []string
	if m.overlay != nil {
		body = m.overlayBox(th, w, bodyH)
	} else {
		switch m.tab {
		case tabPermissions:
			body = m.viewPermissions(th, w, bodyH)
		case tabLog:
			body = m.viewLog(th, w, bodyH)
		case tabSettings:
			body = m.viewSettings(th, w, bodyH)
		}
	}
	lines = append(lines, padLines(body, bodyH)...)
	return append(lines, th.rule(w), footerLine(th, m.lang(), m.keyContext(), w), m.statusLine(th, w))
}

// bodyHeight is the number of lines between the chrome, shared by View and
// the scroll logic in Update.
func (m Model) bodyHeight(th theme, w, h int) int {
	return max(1, h-chromeLines-len(m.bannerLines(th, w)))
}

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

// headerLine shows who is logged in, whether the config is trusted, the
// enforced mode and the number of staged changes. Every state is text;
// color only reinforces it.
func (m Model) headerLine(th theme, w int) string {
	lang := m.lang()
	parts := []string{th.accent.Render(tr(lang, mAppName))}
	switch {
	case m.acct.loading:
		parts = append(parts, th.muted.Render(th.spinnerFrame(m.frame)))
	case m.acct.acct.LoggedIn:
		parts = append(parts, "@"+disp(m.acct.acct.Username))
	default:
		parts = append(parts, th.muted.Render(tr(lang, mNotLoggedIn)))
	}
	parts = append(parts, m.signature(th), trf(lang, mModeFmt, m.modeText(th)))
	if n := len(m.st.Diff()); n > 0 {
		parts = append(parts, th.changed.Render(trf(lang, mUnsavedFmt, n)))
	}
	return clip(strings.Join(parts, "  "), w)
}

func (m Model) signature(th theme) string {
	lang := m.lang()
	switch m.trust {
	case config.StateVerified:
		return th.ok.Render(tr(lang, mSigSigned))
	case config.StateFirstRun:
		return th.muted.Render(tr(lang, mSigFirstRun))
	case config.StateNoKeychain:
		return th.warn.Render(tr(lang, mSigNoKeychain))
	case config.StateTampered:
		return th.danger.Render(tr(lang, mSigTampered))
	case config.StateUnverifiable:
		return th.danger.Render(tr(lang, mSigUnverifiable))
	}
	return th.muted.Render(tr(lang, mSigLoading))
}

// modeText is the mode h1ctl actually enforces right now, which can be
// stricter than the saved one.
func (m Model) modeText(th theme) string {
	lang := m.lang()
	switch {
	case m.trust.FailsClosed():
		return th.danger.Render(tr(lang, mModeBlocked))
	case m.trust == config.StateNoKeychain || m.acct.acct.Source == config.SourceEnv:
		return th.warn.Render(trf(lang, mModeForcedFmt, config.ModeReadOnly))
	}
	switch mode := m.st.original.Mode; mode {
	case config.ModeStopped:
		return th.danger.Render(string(mode))
	case config.ModeReadOnly:
		return th.warn.Render(string(mode))
	default:
		return string(mode)
	}
}

var tabTitles = [tabCount]msgID{mTabPermissions, mTabLog, mTabSettings}

// tabLabels returns each tab's label; the active one is bracketed and the
// others are padded so labels never shift when switching.
func (m Model) tabLabels() []string {
	out := make([]string, tabCount)
	for t := range tabCount {
		label := string(rune('1'+t)) + " " + tr(m.lang(), tabTitles[t])
		if t == m.tab {
			out[t] = "[" + label + "]"
		} else {
			out[t] = " " + label + " "
		}
	}
	return out
}

const tabGap = "  "

func (m Model) tabLine(th theme) string {
	labels := m.tabLabels()
	for t := range labels {
		if tab(t) == m.tab {
			labels[t] = th.tabOn.Render(labels[t])
		} else {
			labels[t] = th.tabOff.Render(labels[t])
		}
	}
	return strings.Join(labels, tabGap)
}

// bannerLines explains a trust state that restricts tools (at most three
// lines).
func (m Model) bannerLines(th theme, w int) []string {
	if !m.loaded || m.wizard != nil {
		return nil
	}
	lang := m.lang()
	var head msgID
	style := th.danger
	switch m.trust {
	case config.StateTampered:
		head = mBannerTampered
	case config.StateUnverifiable:
		head = mBannerUnverifiable
	case config.StateNoKeychain:
		head, style = mBannerNoKeychain, th.warn
	default:
		return nil
	}
	var out []string
	for _, l := range wrapMax(tr(lang, head), w, 2) {
		out = append(out, style.Render(l))
	}
	if m.problem != "" {
		out = append(out, th.muted.Render(clip(trf(lang, mReasonFmt, disp(m.problem)), w)))
	}
	return out
}

func (m Model) statusLine(th theme, w int) string {
	if m.toast.kind == toastNone {
		return th.muted.Render(clip(m.tabStatus(), w))
	}
	style := th.accent
	switch m.toast.kind {
	case toastWarn, toastArmed:
		style = th.warn
	case toastError:
		style = th.danger
	}
	// Toasts carry raw values (undo labels, errors, names); the catalog text
	// around them passes disp unchanged.
	return style.Render(clip(disp(m.toast.text), w))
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

// overlayInner is the content area of an overlay box in a body of w x h.
func overlayInner(w, h int) (int, int) {
	return max(1, min(w-4, maxBoxInner)), max(1, h-2)
}

func (m Model) overlayBox(th theme, w, h int) []string {
	iw, ih := overlayInner(w, h)
	title, body := m.overlay.view(m, th, iw, ih-2)
	lines := []string{th.title.Render(clip(title, iw)), ""}
	for _, l := range body {
		lines = append(lines, clip(l, iw))
	}
	lines = padLines(lines, min(len(lines), ih))
	box := th.box.Width(iw + 4).Render(strings.Join(lines, "\n"))
	return strings.Split(lipgloss.Place(w, h, lipgloss.Center, lipgloss.Center, box), "\n")
}

// overlaySize is the content area an overlay can use for its own lines,
// so overlays can clamp scrolling in Update the same way View draws.
func (m Model) overlaySize() (int, int) {
	w, h := m.size()
	th := m.theme()
	iw, ih := overlayInner(w, m.bodyHeight(th, w, h))
	return iw, ih - 2
}

// clampScroll keeps every cursor on a visible row after any update.
func (m *Model) clampScroll() {
	w, h := m.size()
	bodyH := m.bodyHeight(m.theme(), w, h)
	m.clampPerms(w, bodyH)
	m.clampLog(bodyH)
	m.clampSettings(bodyH)
}
