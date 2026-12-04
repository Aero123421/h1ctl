// Package docgen keeps the generated parts of README.md in sync with the
// code they describe: the tool permission table comes from the tool registry
// and the TUI keybinding table from internal/tui's key definitions. Run
// `make docs` (go test ./internal/docgen -run README -update) to refresh.
package docgen

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/Aero123421/h1ctl/internal/tools"
	"github.com/Aero123421/h1ctl/internal/tui"
)

// Sections returns the generated content for each README marker name.
func Sections() map[string]string {
	return map[string]string{
		"tools":       ToolsTable(),
		"keybindings": tui.KeybindingsMarkdown("en"),
	}
}

// ToolsTable renders the registry as a Markdown table.
func ToolsTable() string {
	var b strings.Builder
	b.WriteString("| Category | Tool | Command | Endpoint | Default | Risk |\n")
	b.WriteString("|---|---|---|---|---|---|\n")
	for _, t := range tools.All() {
		def := "`" + string(t.Default) + "`"
		if t.HumanOnly() {
			def = "`human-only`"
		}
		fmt.Fprintf(&b, "| %s | `%s` | `h1ctl %s` | `%s %s` | %s | %s |\n",
			t.Category.Title().EN, t.ID, t.CLIPath(), t.Method, t.Path, def, escapeCell(t.Risk.EN))
	}
	return b.String()
}

func escapeCell(s string) string { return strings.ReplaceAll(s, "|", `\|`) }

var marker = regexp.MustCompile(`(?s)(<!-- BEGIN GENERATED: ([a-z-]+) -->\n).*?(<!-- END GENERATED: ([a-z-]+) -->)`)

// Apply replaces the body of every generated block in doc. Every section
// must appear exactly once and every block must have a known name.
func Apply(doc string, sections map[string]string) (string, error) {
	seen := map[string]int{}
	var errs []string
	out := marker.ReplaceAllStringFunc(doc, func(block string) string {
		m := marker.FindStringSubmatch(block)
		name, end := m[2], m[4]
		seen[name]++
		content, ok := sections[name]
		switch {
		case name != end:
			errs = append(errs, fmt.Sprintf("block %q is closed by %q", name, end))
			return block
		case !ok:
			errs = append(errs, fmt.Sprintf("unknown generated block %q", name))
			return block
		}
		return m[1] + strings.TrimRight(content, "\n") + "\n" + m[3]
	})
	for name := range sections {
		if seen[name] != 1 {
			errs = append(errs, fmt.Sprintf("README must contain exactly one %q block (found %d)", name, seen[name]))
		}
	}
	if len(errs) > 0 {
		return "", fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return out, nil
}
