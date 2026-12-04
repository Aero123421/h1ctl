package policy

import (
	"strings"

	"github.com/Aero123421/h1ctl/internal/tools"
)

// Arg is one command-line flag of the call being described.
type Arg struct {
	Name  string // flag name without dashes
	Value string // ignored when Bool is set
	Bool  bool   // a boolean flag that was set
}

// StdinPlaceholder replaces "--file -" in hints: the user cannot replay the
// agent's stdin, so the hint asks for a file instead.
const StdinPlaceholder = "<path-to-body.json>"

// ApprovalHint builds the "Ask the user to run: h1ctl ..." hint for a call
// that needs approval, with every value shell-quoted so the user can paste
// it. --dry-run is dropped (the user wants to run the real thing).
func ApprovalHint(t tools.Tool, args []Arg) string {
	return "Ask the user to run: " + Command(t, args)
}

// Command renders the h1ctl command line for t and args.
func Command(t tools.Tool, args []Arg) string {
	parts := []string{"h1ctl", t.ID.Group(), t.ID.Action()}
	for _, a := range args {
		if a.Name == tools.OptionDryRun.Name {
			continue
		}
		if a.Bool {
			parts = append(parts, "--"+a.Name)
			continue
		}
		v := a.Value
		if a.Name == "file" && v == "-" {
			parts = append(parts, "--file", StdinPlaceholder)
			continue
		}
		parts = append(parts, "--"+a.Name, ShellQuote(v))
	}
	return strings.Join(parts, " ")
}

// ShellQuote quotes s for POSIX shells. Plain words stay bare; anything else
// is single-quoted with embedded single quotes escaped. Control characters
// never reach here (the CLI rejects them at parse time), and the result is
// still sanitized before display.
func ShellQuote(s string) string {
	if s != "" && strings.IndexFunc(s, func(r rune) bool { return !safeShellRune(r) }) < 0 {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func safeShellRune(r rune) bool {
	switch {
	case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		return true
	}
	return strings.ContainsRune("_-./:=@,+%", r)
}
