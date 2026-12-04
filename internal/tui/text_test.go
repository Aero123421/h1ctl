package tui

import (
	"strings"
	"testing"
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
