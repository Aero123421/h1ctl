package repocheck

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"
)

// suspicious reports runes that must never appear raw in source or docs:
// they can hide or reorder code ("Trojan Source", CVE-2021-42574) or smuggle
// terminal escapes. Tests that need them must spell them as escapes
// (\u202e, \x1b).
func suspicious(r rune) bool {
	switch {
	case r == '\t' || r == '\n' || r == '\r':
		return false
	case r < 0x20, r == 0x7f, r >= 0x80 && r <= 0x9f: // C0, DEL, C1
		return true
	case r == 0x061c, r >= 0x200b && r <= 0x200f, r >= 0x202a && r <= 0x202e, // bidi, zero-width
		r >= 0x2060 && r <= 0x206f, r == 0xfeff, r == 0x00ad, r == 0x034f, r == 0x180e,
		r >= 0xe0000 && r <= 0xe007f: // tags
		return true
	}
	return false
}

var checked = map[string]bool{
	".go": true, ".md": true, ".yml": true, ".yaml": true, ".tape": true, ".json": true,
	".golden": true, ".txt": true, ".mod": true, ".sum": true,
}

func TestNoHiddenCharactersInTheTree(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	files := 0
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := d.Name()
		if d.IsDir() {
			if name == ".git" || name == "bin" || name == "dist" {
				return filepath.SkipDir
			}
			return nil
		}
		if !checked[filepath.Ext(name)] && name != "Makefile" && name != ".gitignore" && name != "LICENSE" {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		files++
		rel, _ := filepath.Rel(root, path)
		if !utf8.Valid(data) {
			t.Errorf("%s is not valid UTF-8", rel)
			return nil
		}
		for i, line := range strings.Split(string(data), "\n") {
			for _, r := range line {
				if suspicious(r) {
					t.Errorf("%s:%d contains raw %U; write it as an escape", rel, i+1, r)
					break
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files < 20 {
		t.Fatalf("only %d files checked; is the repository root right?", files)
	}
}
