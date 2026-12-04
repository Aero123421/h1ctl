package tui

import (
	"image/color"
	"strings"

	"charm.land/bubbles/v2/spinner"
	"charm.land/lipgloss/v2"

	"github.com/Aero123421/h1ctl/internal/config"
	"github.com/Aero123421/h1ctl/internal/tools"
)

// glyphSet is the character repertoire a screen may use. The ASCII set emits
// no East Asian ambiguous-width rune at all; the Unicode set adds box drawing
// and arrows, which are ambiguous-width and therefore never placed where a
// column follows them.
type glyphSet struct {
	ascii   bool
	border  lipgloss.Border
	rule    string
	spinner spinner.Spinner
}

func glyphsFor(ascii bool) glyphSet {
	if ascii {
		return glyphSet{ascii: true, border: lipgloss.ASCIIBorder(), rule: "-", spinner: spinner.Line}
	}
	return glyphSet{border: lipgloss.RoundedBorder(), rule: "─", spinner: spinner.MiniDot}
}

// asciiGlyphs resolves display.borders. "auto" falls back to ASCII wherever
// ambiguous-width runes may render two cells wide (CJK locales and the
// Japanese UI) or where the terminal may lack Unicode (non-UTF-8 locale,
// Linux console, dumb or unknown terminal).
func asciiGlyphs(b config.Borders, lang config.Language, getenv func(string) string) bool {
	switch b {
	case config.BordersASCII:
		return true
	case config.BordersUnicode:
		return false
	}
	if lang == config.LangJA || getenv("RUNEWIDTH_EASTASIAN") == "1" {
		return true
	}
	switch getenv("TERM") {
	case "", "linux", "dumb":
		return true
	}
	locale := ""
	for _, name := range []string{"LC_ALL", "LC_CTYPE", "LANG"} {
		if v := getenv(name); v != "" {
			locale = strings.ToLower(v)
			break
		}
	}
	for _, cjk := range []string{"ja", "zh", "ko"} {
		if strings.HasPrefix(locale, cjk) {
			return true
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

// theme holds every style a screen uses. Colors only reinforce meaning that
// text and brackets already carry; with NO_COLOR the styles carry no color
// at all (bold, faint and reverse remain).
type theme struct {
	g glyphSet

	plain    lipgloss.Style
	title    lipgloss.Style
	muted    lipgloss.Style
	accent   lipgloss.Style
	key      lipgloss.Style
	selected lipgloss.Style
	tabOn    lipgloss.Style
	tabOff   lipgloss.Style
	ok       lipgloss.Style
	warn     lipgloss.Style
	danger   lipgloss.Style
	changed  lipgloss.Style
	box      lipgloss.Style
}

func newTheme(noColor, dark, ascii bool) theme {
	g := glyphsFor(ascii)
	base := lipgloss.NewStyle()
	th := theme{
		g:        g,
		plain:    base,
		title:    base.Bold(true),
		muted:    base.Faint(true),
		accent:   base.Bold(true),
		key:      base.Bold(true),
		selected: base.Bold(true).Reverse(true),
		tabOn:    base.Bold(true).Reverse(true),
		tabOff:   base,
		ok:       base,
		warn:     base.Bold(true),
		danger:   base.Bold(true),
		changed:  base.Bold(true),
		box:      base.Border(g.border).Padding(0, 1),
	}
	if noColor {
		return th
	}
	ld := lipgloss.LightDark(dark)
	c := func(light, darkHex string) color.Color { return ld(lipgloss.Color(light), lipgloss.Color(darkHex)) }
	accent := c("#1d4ed8", "#7aa2f7")
	green := c("#15803d", "#73daca")
	amber := c("#a15c07", "#e0af68")
	red := c("#b91c1c", "#f7768e")
	gray := c("#5c6370", "#8b92a8")

	th.muted = base.Foreground(gray)
	th.accent = base.Bold(true).Foreground(accent)
	th.key = base.Bold(true).Foreground(accent)
	th.selected = base.Bold(true).
		Foreground(c("#0b1f3a", "#e8efff")).
		Background(c("#dbe6fd", "#2b3a5e"))
	th.tabOn = base.Bold(true).Foreground(c("#ffffff", "#1a1b26")).Background(accent)
	th.tabOff = base.Foreground(gray)
	th.ok = base.Foreground(green)
	th.warn = base.Bold(true).Foreground(amber)
	th.danger = base.Bold(true).Foreground(red)
	th.changed = base.Bold(true).Foreground(amber)
	th.box = th.box.BorderForeground(accent)
	return th
}

// perm styles a permission value: traffic-light colors (go, caution, stop)
// on top of the value text itself.
func (th theme) perm(p tools.Permission) lipgloss.Style {
	switch p {
	case tools.Allow:
		return th.ok
	case tools.Ask:
		return th.warn
	}
	return th.danger
}

// risk styles a change by its risk class.
func (th theme) risk(r config.Risk) lipgloss.Style {
	switch r {
	case config.Looser:
		return th.danger
	case config.Stricter:
		return th.ok
	}
	return th.muted
}

// spinnerFrame returns the spinner glyph for a heartbeat count.
func (th theme) spinnerFrame(n int) string {
	frames := th.g.spinner.Frames
	return frames[n%len(frames)]
}

// rule draws a horizontal line w cells wide.
func (th theme) rule(w int) string {
	if w <= 0 {
		return ""
	}
	return th.muted.Render(strings.Repeat(th.g.rule, w))
}
