package cli

import (
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/Aero123421/h1ctl/internal/tools"
)

const disclaimer = "Unofficial: not affiliated with, endorsed by, or supported by HackerOne."

func (a *app) runHelp(args []string) int {
	switch len(args) {
	case 0:
		a.printHelp(a.env.Stdout)
	case 1:
		if len(tools.InGroup(args[0])) == 0 {
			return a.fail("", usage("unknown command %q", args[0]), nil)
		}
		a.printGroupHelp(a.env.Stdout, args[0])
	default:
		t, ok := tools.LookupCLI(args[0], args[1])
		if !ok {
			return a.fail("", usage("unknown command %q", args[0]+" "+args[1]), nil)
		}
		a.printToolHelp(a.env.Stdout, t)
	}
	return ExitOK
}

func (a *app) printHelp(w io.Writer) {
	fmt.Fprintf(w, "h1ctl: a security-first CLI for the HackerOne Hacker API, built for AI agents.\n%s\n\n", disclaimer)
	fmt.Fprint(w, "Usage:\n  h1ctl                          open the configuration TUI (in a terminal)\n")
	fmt.Fprint(w, "  h1ctl <group> <action> [flags] run a HackerOne API tool (JSON output)\n")
	fmt.Fprint(w, "  h1ctl <command> [flags]\n\nTools:\n")
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	for _, g := range tools.Groups() {
		var actions []string
		for _, t := range tools.InGroup(g) {
			actions = append(actions, t.ID.Action())
		}
		fmt.Fprintf(tw, "  %s\t%s\n", g, strings.Join(actions, ", "))
	}
	tw.Flush()
	fmt.Fprint(w, `
Commands:
  config      edit permissions, view the audit log, change settings (interactive)
  tools       print every tool with its JSON Schema and current permission
  guide       print usage rules to paste into CLAUDE.md or AGENTS.md
  auth        login [--stdin] | logout | status
  doctor      check the keychain, config signature, audit chain and API access
  audit       [--blocked] [--limit N] | verify
  version     print version information

Run "h1ctl <group> --help" or "h1ctl <group> <action> --help" for details.

Exit codes: 0 ok, 1 internal error, 2 invalid arguments, 3 blocked by policy,
4 authentication, 5 API or network error, 6 rate limit, 7 tampering detected.
`)
}

func (a *app) printGroupHelp(w io.Writer, group string) {
	fmt.Fprintf(w, "Usage: h1ctl %s <action> [flags]\n\nActions:\n", group)
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	for _, t := range tools.InGroup(group) {
		fmt.Fprintf(tw, "  %s\t%s\t[%s]\n", t.ID.Action(), t.Description.EN, defaultLabel(t))
	}
	tw.Flush()
	fmt.Fprintf(w, "\nRun \"h1ctl %s <action> --help\" for flags.\n", group)
}

func (a *app) printToolHelp(w io.Writer, t tools.Tool) {
	fmt.Fprintf(w, "Usage: h1ctl %s [flags]\n\n%s\n\n", t.CLIPath(), t.Description.EN)
	fmt.Fprintf(w, "Category:   %s (default: %s)\n", t.Category.Title().EN, defaultLabel(t))
	fmt.Fprintf(w, "Endpoint:   %s %s\n", t.Method, t.Path)
	fmt.Fprintf(w, "Risk:       %s\n\nFlags:\n", t.Risk.EN)
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	for _, p := range append(append([]tools.Param{}, t.Params...), t.Options()...) {
		arg := " <value>"
		if p.Kind == tools.KindBoolean {
			arg = ""
		}
		req := ""
		if p.Required {
			req = " (required)"
		}
		fmt.Fprintf(tw, "  --%s%s\t%s%s\n", p.Name, arg, p.Description.EN, req)
	}
	tw.Flush()
	if t.Body != nil {
		fmt.Fprintf(w, "\nBody (--file): a JSON object with these attributes (type %q):\n", t.Body.Type)
		tw = tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		for _, f := range t.Body.Fields {
			req := ""
			if f.Required {
				req = " (required)"
			}
			fmt.Fprintf(tw, "  %s\t%s%s\n", f.Name, f.Description.EN, req)
		}
		tw.Flush()
	}
}

// defaultLabel renders a tool's default permission the way SPEC.md's table
// does: human-only tools read "human-only".
func defaultLabel(t tools.Tool) string {
	if t.HumanOnly() {
		return "human-only"
	}
	return string(t.Default)
}
