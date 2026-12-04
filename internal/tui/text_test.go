package tui

import (
	"strings"
	"testing"

	"github.com/Aero123421/h1ctl/internal/config"
)

func TestWrap(t *testing.T) {
	cases := []struct {
		name string
		in   string
		w    int
		want []string
	}{
		{"words break at spaces", "Store a HackerOne token in the keychain", 16,
			[]string{"Store a", "HackerOne token", "in the keychain"}},
		{"explicit newlines and blank lines are kept", "a\n\nb", 10, []string{"a", "", "b"}},
		{"indentation is kept", "  - item", 20, []string{"  - item"}},
		{"long words are split", "abcdefghij", 4, []string{"abcd", "efgh", "ij"}},
		// 12 cells per line: the 。 must not start the second line, so
		// it travels with the rune before it.
		{"closing punctuation never starts a line", "扱うことにする。次へ", 14,
			[]string{"扱うことにす", "る。次へ"}},
		{"ideographic comma stays attached", "ログイン、プリセット", 10,
			[]string{"ログイン、", "プリセット"}},
		{"mixed latin and japanese", "API トークンを keychain に保存", 12,
			[]string{"API トークン", "を keychain", "に保存"}},
	}
	for _, c := range cases {
		got := wrap(c.in, c.w)
		if strings.Join(got, "|") != strings.Join(c.want, "|") {
			t.Errorf("%s: wrap(%q, %d) = %q, want %q", c.name, c.in, c.w, got, c.want)
		}
		for _, l := range got {
			if width(l) > c.w {
				t.Errorf("%s: line %q is %d cells, over %d", c.name, l, width(l), c.w)
			}
			if r := []rune(l); len(r) > 0 && strings.ContainsRune(noLineStart, r[0]) {
				t.Errorf("%s: line %q starts with forbidden punctuation", c.name, l)
			}
		}
	}
	if wrap("x", 0) != nil {
		t.Error("zero width wraps to nothing")
	}
}

// borders "auto" keeps Unicode on every UTF-8 terminal, Japanese included,
// and falls back to ASCII only where Unicode would break.
func TestAutoBordersPickUnicodeOnUTF8Terminals(t *testing.T) {
	cases := []struct {
		name    string
		borders config.Borders
		env     env
		ascii   bool
	}{
		{"english utf-8", config.BordersAuto, env{"TERM": "xterm-256color", "LANG": "en_US.UTF-8"}, false},
		{"japanese utf-8", config.BordersAuto, env{"TERM": "xterm-256color", "LANG": "ja_JP.UTF-8"}, false},
		{"chinese utf8 via LC_CTYPE", config.BordersAuto, env{"TERM": "xterm", "LC_CTYPE": "zh_CN.utf8"}, false},
		{"ambiguous runes drawn wide", config.BordersAuto, env{"TERM": "xterm", "LANG": "ja_JP.UTF-8", "RUNEWIDTH_EASTASIAN": "1"}, true},
		// The width code accepts any strconv.ParseBool spelling.
		{"ambiguous runes drawn wide, spelled true", config.BordersAuto, env{"TERM": "xterm", "LANG": "ja_JP.UTF-8", "RUNEWIDTH_EASTASIAN": "true"}, true},
		{"ambiguous runes declared narrow", config.BordersAuto, env{"TERM": "xterm", "LANG": "ja_JP.UTF-8", "RUNEWIDTH_EASTASIAN": "0"}, false},
		{"linux console", config.BordersAuto, env{"TERM": "linux", "LANG": "en_US.UTF-8"}, true},
		{"dumb terminal", config.BordersAuto, env{"TERM": "dumb", "LANG": "en_US.UTF-8"}, true},
		{"unknown terminal", config.BordersAuto, env{"LANG": "en_US.UTF-8"}, true},
		{"non-utf-8 locale", config.BordersAuto, env{"TERM": "xterm", "LANG": "ja_JP.eucJP"}, true},
		{"LC_ALL wins", config.BordersAuto, env{"TERM": "xterm", "LC_ALL": "C", "LANG": "en_US.UTF-8"}, true},
		{"explicit ascii", config.BordersASCII, env{"TERM": "xterm-256color", "LANG": "en_US.UTF-8"}, true},
		{"explicit unicode", config.BordersUnicode, env{"TERM": "linux"}, false},
	}
	for _, c := range cases {
		if got := asciiGlyphs(c.borders, c.env.get); got != c.ascii {
			t.Errorf("%s: asciiGlyphs = %v, want %v", c.name, got, c.ascii)
		}
	}
}
