package tui

import (
	"strings"
	"testing"

	"github.com/charmbracelet/colorprofile"
	"github.com/charmbracelet/x/ansi"
	"github.com/mattn/go-runewidth"

	"github.com/Aero123421/h1ctl/internal/config"
)

// The README table, the help overlay and the footer all come from bindings.
func TestKeybindingDocsComeFromOneTable(t *testing.T) {
	for _, lang := range config.Languages() {
		md := KeybindingsMarkdown(string(lang))
		help := ansi.Strip(strings.Join(helpLines(newTheme(true, true, false, colorprofile.TrueColor), lang, 0), "\n"))
		for _, b := range bindings {
			action := b.help.In(string(lang))
			if !strings.Contains(md, "| "+action+" |") {
				t.Errorf("%s README table lacks %q", lang, action)
			}
			if !strings.Contains(help, action) || !strings.Contains(help, b.label.unicode) {
				t.Errorf("%s help overlay lacks %q / %q", lang, action, b.label.unicode)
			}
			for _, alt := range strings.Fields(b.label.unicode) {
				if !strings.Contains(md, "`"+alt+"`") {
					t.Errorf("README table lacks key %q", alt)
				}
			}
		}
	}
	if got := strings.Count(KeybindingsMarkdown("en"), "\n"); got != len(bindings)+2 {
		t.Errorf("README table has %d lines, want header, separator and %d rows", got, len(bindings))
	}
}

func TestKeybindingsMarkdownShape(t *testing.T) {
	md := KeybindingsMarkdown("en")
	for _, want := range []string{
		"| Key | Action |\n|---|---|\n",
		"| `↑↓` `j/k` | Move |",
		"| `tab` `1` `2` `3` | Switch screen |",
		"| `ctrl+c` | Quit now (press twice to discard unsaved changes) |",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown lacks %q:\n%s", want, md)
		}
	}
}

// Every screen has 1-6 hints, and they fit 80 columns in every language
// and glyph set without dropping any.
func TestFooterHints(t *testing.T) {
	for c := range ctxCount {
		hs, ok := footers[c]
		if !ok || len(hs) == 0 || len(hs) > 6 {
			t.Errorf("context %d has %d hints", c, len(hs))
			continue
		}
		for _, lang := range config.Languages() {
			for _, ascii := range []bool{false, true} {
				th := newTheme(true, true, ascii, colorprofile.TrueColor)
				line := ansi.Strip(footerLine(th, lang, c, 80))
				for _, h := range hs {
					want := footerKey(th.g, c, h) + " " + tr(lang, h.verb)
					if !strings.Contains(line, want) {
						t.Errorf("context %d (%s, ascii %v) footer %q lacks %q", c, lang, ascii, line, want)
					}
				}
			}
		}
	}
}

func TestASCIIKeyLabelsAreASCII(t *testing.T) {
	for _, b := range bindings {
		for _, s := range []string{b.label.ascii, b.short.ascii} {
			for _, r := range s {
				if r > 0x7e || runewidth.IsAmbiguousWidth(r) {
					t.Errorf("ASCII label %q contains %U", s, r)
				}
			}
		}
	}
}

// In the filter and the list editors letters type into the text field, so
// the move hint offers only the arrows: j/k would type, not move.
func TestTypingFootersOfferOnlyArrowsToMove(t *testing.T) {
	for _, c := range []keyCtx{ctxFilter, ctxListEditor} {
		for _, lang := range config.Languages() {
			for _, ascii := range []bool{false, true} {
				arrows := "↑↓"
				if ascii {
					arrows = "up/down"
				}
				want := arrows + " " + tr(lang, vMove)
				line := ansi.Strip(footerLine(newTheme(true, true, ascii, colorprofile.TrueColor), lang, c, 80))
				if !strings.HasPrefix(line, want) || strings.Contains(line, "j/k") {
					t.Errorf("context %d (%s, ascii %v) footer %q, want it to start with %q and offer no j/k", c, lang, ascii, line, want)
				}
			}
		}
	}
}
