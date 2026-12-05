package tui

import (
	"image/color"
	"net/http"
	"strconv"
	"strings"

	"charm.land/bubbles/v2/spinner"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/colorprofile"
	"github.com/charmbracelet/x/ansi"

	"github.com/Aero123421/h1ctl/internal/config"
	"github.com/Aero123421/h1ctl/internal/tools"
)

// glyphSet is the character repertoire a screen may use. The ASCII set emits
// no East Asian ambiguous-width rune at all; the Unicode set adds box
// drawing, block elements and arrows, which are ambiguous-width.
type glyphSet struct {
	ascii  bool
	border lipgloss.Border
	// rule is the hairline character; bar is the left accent stripe of
	// callouts and of the selected row.
	rule, bar string
	spinner   spinner.Spinner
}

func glyphsFor(ascii bool) glyphSet {
	if ascii {
		return glyphSet{ascii: true, border: lipgloss.ASCIIBorder(), rule: "-", bar: "|", spinner: spinner.Line}
	}
	return glyphSet{border: lipgloss.RoundedBorder(), rule: "─", bar: "▎", spinner: spinner.MiniDot}
}

// asciiGlyphs resolves display.borders. "auto" picks Unicode on any UTF-8
// terminal, Japanese and other CJK locales included, and falls back to
// ASCII only where Unicode may not render or would be misaligned: a
// non-UTF-8 locale, the Linux console, a dumb or unknown terminal, or
// RUNEWIDTH_EASTASIAN set to a true value (parsed as the width code that
// lays out the screen parses it), which says ambiguous-width runes take two
// cells.
func asciiGlyphs(b config.Borders, getenv func(string) string) bool {
	switch b {
	case config.BordersASCII:
		return true
	case config.BordersUnicode:
		return false
	}
	if wide, err := strconv.ParseBool(getenv("RUNEWIDTH_EASTASIAN")); err == nil && wide {
		return true
	}
	switch getenv("TERM") {
	case "linux", "dumb":
		return true
	case "":
		// Windows Terminal and modern terminal emulators on Windows omit
		// POSIX TERM/LANG while natively supporting UTF-8 box drawing.
		if getenv("WT_SESSION") != "" || getenv("TERM_PROGRAM") != "" {
			return false
		}
		return true
	}
	locale := ""
	for _, name := range []string{"LC_ALL", "LC_CTYPE", "LANG"} {
		if v := getenv(name); v != "" {
			locale = strings.ToLower(v)
			break
		}
	}
	return !strings.Contains(locale, "utf-8") && !strings.Contains(locale, "utf8")
}

// localeLanguage guesses the UI language from the locale, for the screens
// shown before a configuration exists.
func localeLanguage(getenv func(string) string) config.Language {
	for _, name := range []string{"LC_ALL", "LC_MESSAGES", "LANG"} {
		if v := getenv(name); v != "" {
			if strings.HasPrefix(strings.ToLower(v), "ja") {
				return config.LangJA
			}
			return config.LangEN
		}
	}
	return config.LangEN
}

// tone is the meaning a color carries. Every tone has a soft tinted
// background and a crisp foreground for pills, and the foreground alone
// for text.
type tone int

const (
	toneNeutral tone = iota
	toneOK           // allow, signed, normal, stricter
	toneWarn         // ask, changed, read-only, unsaved
	toneDanger       // deny, tampered, stopped, looser
	toneInfo         // informational: programs, methods, the active step
	toneCount
)

// swatch is one tone's pill colors.
type swatch struct{ bg, fg color.Color }

// palette is every color of a theme, resolved for the terminal background
// and color depth. It stays zero with NO_COLOR.
type palette struct {
	// Surfaces, from the terminal background up: panels and cards, bars
	// and modals, the selected row, keycaps.
	surface, elevated, selected, keycap color.Color
	border, accent, onAccent            color.Color
	// Text hierarchy.
	text, secondary, muted color.Color
	tones                  [toneCount]swatch
}

// shade is one palette color for light and dark backgrounds, as hex for
// truecolor terminals and as a hand-picked index for 256-color ones:
// automatic downsampling would turn the dark surfaces into saturated navy
// and the amber tint into red.
type shade struct {
	light, dark       string
	light256, dark256 uint8
}

var (
	shSurface  = shade{"#f3f5fa", "#181b24", 255, 234}
	shElevated = shade{"#e9edf6", "#1e2230", 254, 235}
	shSelected = shade{"#dce7fb", "#232a3e", 189, 236}
	shKeycap   = shade{"#e2e8f0", "#252b3d", 253, 237}
	shBorder   = shade{"#cbd5e1", "#2d344a", 251, 238}
	shAccent   = shade{"#1d4ed8", "#7aa2f7", 26, 111}
	shOnAccent = shade{"#ffffff", "#11131a", 231, 233}
	shText     = shade{"#0f172a", "#e6edf7", 234, 254}
	shSecond   = shade{"#475569", "#9aa5be", 240, 248}
	shMuted    = shade{"#64748b", "#626d8a", 243, 60}
	// Tone pills: soft tinted backgrounds under crisp foregrounds.
	shOKBg     = shade{"#dcfce7", "#143028", 194, 23}
	shOKFg     = shade{"#15803d", "#5eead4", 28, 86}
	shWarnBg   = shade{"#fef3c7", "#332714", 230, 58}
	shWarnFg   = shade{"#b45309", "#fbbf24", 130, 214}
	shDangerBg = shade{"#fee2e2", "#381822", 224, 52}
	shDangerFg = shade{"#b91c1c", "#fb7185", 124, 204}
	shInfoBg   = shade{"#dbeafe", "#1c2b4a", 195, 17}
	shInfoFg   = shade{"#1d4ed8", "#93c5fd", 25, 153}
)

func newPalette(dark bool, profile colorprofile.Profile) palette {
	if profile < colorprofile.ANSI256 {
		return flatPalette(dark)
	}
	c := func(s shade) color.Color {
		switch {
		case profile < colorprofile.TrueColor && dark:
			return lipgloss.ANSIColor(s.dark256)
		case profile < colorprofile.TrueColor:
			return lipgloss.ANSIColor(s.light256)
		case dark:
			return lipgloss.Color(s.dark)
		}
		return lipgloss.Color(s.light)
	}
	p := palette{
		surface: c(shSurface), elevated: c(shElevated), selected: c(shSelected), keycap: c(shKeycap),
		border: c(shBorder), accent: c(shAccent), onAccent: c(shOnAccent),
		text: c(shText), secondary: c(shSecond), muted: c(shMuted),
	}
	p.tones[toneNeutral] = swatch{p.keycap, p.secondary}
	p.tones[toneOK] = swatch{c(shOKBg), c(shOKFg)}
	p.tones[toneWarn] = swatch{c(shWarnBg), c(shWarnFg)}
	p.tones[toneDanger] = swatch{c(shDangerBg), c(shDangerFg)}
	p.tones[toneInfo] = swatch{c(shInfoBg), c(shInfoFg)}
	return p
}

// flatPalette serves 16-color terminals, where any background but the
// accent badge's would be loud: no surfaces or tints, the basic colors for
// text, and the terminal's own foreground for body text.
func flatPalette(dark bool) palette {
	pick := func(light, darkIdx uint8) color.Color {
		if dark {
			return lipgloss.ANSIColor(darkIdx)
		}
		return lipgloss.ANSIColor(light)
	}
	p := palette{
		border: lipgloss.ANSIColor(8), accent: pick(4, 12), onAccent: lipgloss.ANSIColor(0),
		secondary: pick(8, 7), muted: lipgloss.ANSIColor(8),
	}
	p.tones[toneNeutral] = swatch{fg: p.secondary}
	p.tones[toneOK] = swatch{fg: pick(2, 10)}
	p.tones[toneWarn] = swatch{fg: pick(3, 11)}
	p.tones[toneDanger] = swatch{fg: pick(1, 9)}
	p.tones[toneInfo] = swatch{fg: pick(4, 12)}
	return p
}

// theme holds every style a screen uses. Colors only reinforce meaning that
// text and brackets already carry: with NO_COLOR the styles carry no color
// at all (bold, faint and reverse remain), every state value shows in
// [brackets] and the selected row starts with ">".
type theme struct {
	g       glyphSet
	noColor bool
	p       palette

	plain     lipgloss.Style
	title     lipgloss.Style
	secondary lipgloss.Style
	muted     lipgloss.Style
	accent    lipgloss.Style
	// selected is the whole selected row without color; with color the row
	// keeps its segments' styles on the selected surface instead.
	selected lipgloss.Style
	ok       lipgloss.Style
	warn     lipgloss.Style
	danger   lipgloss.Style
	changed  lipgloss.Style
}

// newTheme builds the styles for a terminal. A profile without color (as
// when NO_COLOR is set or the terminal is dumb) gets the NO_COLOR styles,
// since the renderer would strip the tints that tell states apart.
func newTheme(noColor, dark, ascii bool, profile colorprofile.Profile) theme {
	noColor = noColor || profile < colorprofile.ANSI
	base := lipgloss.NewStyle()
	th := theme{
		g:         glyphsFor(ascii),
		noColor:   noColor,
		plain:     base,
		title:     base.Bold(true),
		secondary: base,
		muted:     base.Faint(true),
		accent:    base.Bold(true),
		selected:  base.Bold(true).Reverse(true),
		ok:        base,
		warn:      base.Bold(true),
		danger:    base.Bold(true),
		changed:   base.Bold(true),
	}
	if noColor {
		return th
	}
	p := newPalette(dark, profile)
	th.p = p
	th.plain = base.Foreground(p.text)
	th.title = base.Bold(true).Foreground(p.text)
	th.secondary = base.Foreground(p.secondary)
	th.muted = base.Foreground(p.muted)
	th.accent = base.Bold(true).Foreground(p.accent)
	th.ok = base.Foreground(p.tones[toneOK].fg)
	th.warn = base.Bold(true).Foreground(p.tones[toneWarn].fg)
	th.danger = base.Bold(true).Foreground(p.tones[toneDanger].fg)
	th.changed = base.Bold(true).Foreground(p.tones[toneWarn].fg)
	return th
}

// text is the foreground style of a tone.
func (th theme) text(t tone) lipgloss.Style {
	switch t {
	case toneOK:
		return th.ok
	case toneWarn:
		return th.warn
	case toneDanger:
		return th.danger
	case toneInfo:
		return th.accent
	}
	return th.muted
}

// pill renders a state value: a soft tinted chip " s " in color, "[s]"
// without color. Both are two cells wider than s, so columns line up the
// same way in every mode.
func (th theme) pill(t tone, s string) string {
	if th.noColor {
		return "[" + s + "]"
	}
	sw := th.p.tones[t]
	return lipgloss.NewStyle().Bold(true).Foreground(sw.fg).Background(sw.bg).Padding(0, 1).Render(s)
}

// chip tints a label that decorates rather than states: " s " on t's tint
// in color, " s " in plain text without color (where brackets would read
// as the selection).
func (th theme) chip(t tone, s string) string {
	if th.noColor {
		return " " + s + " "
	}
	sw := th.p.tones[t]
	return lipgloss.NewStyle().Foreground(sw.fg).Background(sw.bg).Padding(0, 1).Render(s)
}

// badge is a decorative chip that names rather than states (the brand):
// accent chip " s " in color, bold s without color.
func (th theme) badge(s string) string {
	if th.noColor {
		return th.title.Render(s)
	}
	return lipgloss.NewStyle().Bold(true).Foreground(th.p.onAccent).Background(th.p.accent).Padding(0, 1).Render(s)
}

// keycap renders a key label: " k " on the keycap surface in color, bold k
// without color.
func (th theme) keycap(k string) string {
	if th.noColor {
		return th.title.Render(k)
	}
	return lipgloss.NewStyle().Bold(true).Foreground(th.p.text).Background(th.p.keycap).Padding(0, 1).Render(k)
}

// permTone is the tone of a permission value: traffic lights (go, caution,
// stop) on top of the value text itself.
func permTone(p tools.Permission) tone {
	switch p {
	case tools.Allow:
		return toneOK
	case tools.Ask:
		return toneWarn
	}
	return toneDanger
}

// modeTone is the tone of a global mode: the stricter, the louder.
func modeTone(mode config.Mode) tone {
	switch mode {
	case config.ModeNormal:
		return toneOK
	case config.ModeReadOnly:
		return toneWarn
	}
	return toneDanger
}

// riskTone is the tone of a change by its risk class.
func riskTone(r config.Risk) tone {
	switch r {
	case config.Looser:
		return toneDanger
	case config.Stricter:
		return toneOK
	}
	return toneNeutral
}

// categoryTone grades a tool category from harmless to irreversible.
func categoryTone(c tools.Category) tone {
	switch c {
	case tools.PublicRead:
		return toneInfo
	case tools.PrivateRead, tools.Drafts:
		return toneWarn
	}
	return toneDanger
}

// methodTone colors an HTTP method by what it can do.
func methodTone(method string) tone {
	switch method {
	case http.MethodGet:
		return toneInfo
	case http.MethodDelete:
		return toneDanger
	}
	return toneWarn
}

// spinnerFrame returns the spinner glyph for a heartbeat count.
func (th theme) spinnerFrame(n int) string {
	frames := th.g.spinner.Frames
	return frames[n%len(frames)]
}

// rule draws a hairline w cells wide.
func (th theme) rule(w int) string {
	if w <= 0 {
		return ""
	}
	return th.edge().Render(strings.Repeat(th.g.rule, w))
}

// edge is the style of borders and hairlines.
func (th theme) edge() lipgloss.Style {
	if th.noColor {
		return th.muted
	}
	return lipgloss.NewStyle().Foreground(th.p.border)
}

// marker starts every list row: the accent bar on the selected row (">"
// without color or Unicode), blank otherwise.
func (th theme) marker(selected bool) string {
	switch {
	case !selected:
		return "  "
	case th.noColor || th.g.ascii:
		return th.accent.Render(">") + " "
	}
	return th.accent.Render(th.g.bar) + " "
}

// fill clips line to w cells, pads it to exactly w and paints bg behind
// every cell that has no background of its own. Each reset inside line
// re-applies bg, so pills keep their tint and text keeps its color. Without
// color it only pads.
func (th theme) fill(line string, bg color.Color, w int) string {
	line = padRight(ansi.Truncate(line, w, ""), w)
	if th.noColor || bg == nil || w <= 0 {
		return line
	}
	on := ansi.Style{}.BackgroundColor(bg).String()
	return on + strings.NewReplacer("\x1b[m", "\x1b[m"+on, "\x1b[0m", "\x1b[0m"+on).Replace(line) + "\x1b[m"
}

// header is a section title with a hairline to the right edge of w cells.
func (th theme) header(title string, w int) string {
	title = clip(title, w)
	if width(title)+2 > w {
		return th.secondary.Bold(true).Render(title)
	}
	return th.secondary.Bold(true).Render(title) + " " + th.rule(w-width(title)-1)
}

// callout draws an alert: lines behind a left stripe in tone t on t's
// tinted background, each line exactly w cells. The caller styles the
// lines.
func (th theme) callout(t tone, lines []string, w int) []string {
	var bg color.Color
	if !th.noColor {
		bg = th.p.tones[t].bg
		if t == toneNeutral {
			bg = th.p.surface
		}
	}
	return th.striped(t, bg, lines, w)
}

// aside draws quiet details: lines behind a left stripe in tone t on the
// surface, each line exactly w cells.
func (th theme) aside(t tone, lines []string, w int) []string {
	return th.striped(t, th.p.surface, lines, w)
}

func (th theme) striped(t tone, bg color.Color, lines []string, w int) []string {
	stripe := th.g.bar
	if !th.noColor {
		stripe = th.text(t).UnsetBold().Render(stripe)
	}
	out := make([]string, len(lines))
	for i, l := range lines {
		out[i] = th.fill(stripe+" "+l, bg, w)
	}
	return out
}

// box is a card's outer size, padding and colors. h 0 fits the content;
// a larger h stretches the card down. Without a bg the inside stays clear;
// with one the whole card, border included, sits on it.
type box struct {
	w, h       int
	padX, padY int
	edge, bg   color.Color
}

// textW is the width a box leaves for its lines.
func (b box) textW() int { return max(0, b.w-2-2*b.padX) }

// card draws lines in a box with rounded corners; lines are clipped to fit.
func (th theme) card(lines []string, b box) []string {
	g := th.g.border
	border := th.edge()
	if !th.noColor {
		if b.edge != nil {
			border = lipgloss.NewStyle().Foreground(b.edge)
		}
		if b.bg != nil {
			border = border.Background(b.bg)
		}
	}
	inner, textW := max(0, b.w-2), b.textW()
	pad := strings.Repeat(" ", b.padX)
	rows := make([]string, b.padY, max(b.h, len(lines)+2*b.padY+2))
	rows = append(rows, lines...)
	for len(rows) < b.h-2-b.padY {
		rows = append(rows, "")
	}
	rows = append(rows, make([]string, b.padY)...)
	out := make([]string, 0, len(rows)+2)
	out = append(out, border.Render(g.TopLeft+strings.Repeat(g.Top, inner)+g.TopRight))
	for _, l := range rows {
		out = append(out, border.Render(g.Left)+th.fill(pad+clip(l, textW), b.bg, inner)+border.Render(g.Right))
	}
	return append(out, border.Render(g.BottomLeft+strings.Repeat(g.Bottom, inner)+g.BottomRight))
}

// sideCard is the detail card beside a list: a hairline frame as tall as
// the list, with less padding when it is narrow.
func (th theme) sideCard(w, h int) box {
	b := box{w: w, h: h, padX: 2, padY: 1, edge: th.p.border}
	if w < 40 {
		b.padX = 1
	}
	return b
}

// fitCard keeps the lines that fit inside b.
func fitCard(lines []string, b box) []string {
	return lines[:min(len(lines), max(0, b.h-2-2*b.padY))]
}
