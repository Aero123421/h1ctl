package docgen

import (
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Aero123421/h1ctl/internal/tools"
)

var update = flag.Bool("update", false, "rewrite README.md's generated blocks")

func readmePath(t *testing.T) string {
	t.Helper()
	p, err := filepath.Abs(filepath.Join("..", "..", "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// TestREADMEGeneratedBlocksAreCurrent fails when the README's tool or
// keybinding table no longer matches the code. Fix with `make docs`.
func TestREADMEGeneratedBlocksAreCurrent(t *testing.T) {
	path := readmePath(t)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	current := strings.ReplaceAll(string(raw), "\r\n", "\n")
	want, err := Apply(current, Sections())
	if err != nil {
		t.Fatal(err)
	}
	if *update {
		if err := os.WriteFile(path, []byte(want), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	if current != want {
		t.Fatal("README.md generated blocks are stale; run `make docs` " +
			"(go test ./internal/docgen -run README -update)")
	}
}

func TestToolsTableListsEveryTool(t *testing.T) {
	table := ToolsTable()
	for _, tl := range tools.All() {
		if !strings.Contains(table, "`"+string(tl.ID)+"`") || !strings.Contains(table, "`h1ctl "+tl.CLIPath()+"`") {
			t.Errorf("table lacks %s", tl.ID)
		}
	}
	if strings.Count(table, "`human-only`") != 2 {
		t.Error("the two human-only tools must show human-only as their default")
	}
	if got := strings.Count(table, "\n"); got != len(tools.All())+2 {
		t.Errorf("table has %d lines, want header + separator + %d rows", got, len(tools.All()))
	}
}

func TestApply(t *testing.T) {
	doc := "intro\n<!-- BEGIN GENERATED: tools -->\nold\n<!-- END GENERATED: tools -->\nend\n"
	got, err := Apply(doc, map[string]string{"tools": "new table\n"})
	if err != nil {
		t.Fatal(err)
	}
	if got != "intro\n<!-- BEGIN GENERATED: tools -->\nnew table\n<!-- END GENERATED: tools -->\nend\n" {
		t.Errorf("Apply = %q", got)
	}
	if again, _ := Apply(got, map[string]string{"tools": "new table\n"}); again != got {
		t.Error("Apply must be idempotent")
	}
	if _, err := Apply("no markers", map[string]string{"tools": "x"}); err == nil {
		t.Error("a missing block must be an error")
	}
	bad := "<!-- BEGIN GENERATED: tools -->\nx\n<!-- END GENERATED: keys -->\n"
	if _, err := Apply(bad, map[string]string{"tools": "x"}); err == nil {
		t.Error("mismatched markers must be an error")
	}
}
