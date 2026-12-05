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
		if a.printCommandHelp(a.env.Stdout, args[0]) {
			return ExitOK
		}
		if len(tools.InGroup(args[0])) == 0 {
			return a.fail("", usage("unknown command %q", args[0]), nil)
		}
		a.printGroupHelp(a.env.Stdout, args[0])
	case 2:
		if a.printCommandHelp(a.env.Stdout, args[0]+" "+args[1]) {
			return ExitOK
		}
		t, ok := tools.LookupCLI(args[0], args[1])
		if !ok {
			return a.fail("", usage("unknown command %q", args[0]+" "+args[1]), nil)
		}
		a.printToolHelp(a.env.Stdout, t)
	default:
		return a.fail("", usage("unexpected argument %q", args[2]), nil)
	}
	return ExitOK
}

// commandHelp holds plain-text usage for non-tool commands.
var commandHelp = map[string]string{
	"config": `Usage: h1ctl config

Open the interactive configuration TUI to edit permissions, presets,
program allowlist, output/network settings, credentials and the audit log.
`,
	"tools": `Usage: h1ctl tools [--lang en|ja]

Print every HackerOne API tool with its JSON Schema and current effective
permission.

Flags:
  --lang <en|ja>  language for descriptions (default: en)
`,
	"guide": `Usage: h1ctl guide [--lang en|ja]

Print ready-to-paste h1ctl usage rules for CLAUDE.md or AGENTS.md.

Flags:
  --lang <en|ja>  language for the snippet (default: en)
`,
	"auth": `Usage: h1ctl auth <subcommand> [flags]

Subcommands:
  login [--stdin] [--username NAME]  verify and store Hacker API credentials in the OS keychain
  logout                             remove stored credentials from the OS keychain
  status                             show current authentication status and credential source

Run "h1ctl auth <subcommand> --help" for details.
`,
	"auth login": `Usage: h1ctl auth login [--stdin] [--username NAME]

Verify HackerOne Hacker API credentials and store them in the OS keychain.

Flags:
  --stdin            read credentials from stdin (username on line 1, token on line 2; or token only with --username)
  --username <name>  API username (token identifier)
`,
	"auth logout": `Usage: h1ctl auth logout

Remove stored HackerOne credentials from the OS keychain.
`,
	"auth status": `Usage: h1ctl auth status

Show whether HackerOne credentials are available, their source, and whether
read-only mode is forced.
`,
	"doctor": `Usage: h1ctl doctor

Check the OS keychain, config signature, file permissions, audit hash chain
and HackerOne API connectivity.
`,
	"audit": `Usage: h1ctl audit [--blocked] [--limit N]
       h1ctl audit verify

Read entries from the hash-chained audit log, or verify its integrity.

Flags:
  --blocked      only show blocked (denied or approval-required) calls
  --limit <int>  maximum entries to return, 1-10000 (default: 50)
`,
	"audit verify": `Usage: h1ctl audit verify

Verify the SHA-256 hash chain of the audit log from line 1 to the end.
`,
	"version": `Usage: h1ctl version [--json]

Print h1ctl version, commit, build date, Go version and platform.

Flags:
  --json  print version information in the JSON envelope
`,
}

func (a *app) printCommandHelp(w io.Writer, cmd string) bool {
	text, ok := commandHelp[cmd]
	if !ok {
		return false
	}
	fmt.Fprint(w, text)
	return true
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
  tools       [--lang en|ja] print every tool with its JSON Schema and current permission
  guide       [--lang en|ja] print usage rules to paste into CLAUDE.md or AGENTS.md
  auth        login [--stdin] [--username NAME] | logout | status
  doctor      check the keychain, config signature, audit chain and API access
  audit       [--blocked] [--limit N] | verify
  version     [--json] print version information

Run "h1ctl <command> --help", "h1ctl <group> --help" or "h1ctl <group> <action> --help" for details.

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
		arg := paramPlaceholder(p)
		desc := p.Description.EN
		if len(p.Enum) > 0 {
			desc += " [" + strings.Join(p.Enum, "|") + "]"
		}
		if p.Required {
			desc += " (required)"
		}
		fmt.Fprintf(tw, "  --%s%s\t%s\n", p.Name, arg, desc)
	}
	tw.Flush()
	if t.Body != nil {
		fmt.Fprintf(w, "\nBody (--file): a JSON object with these attributes (omit \"type\", or wrap in {\"data\":{\"type\":%q,\"attributes\":{...}}}):\n", t.Body.Type)
		tw = tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		for _, f := range t.Body.Fields {
			typ := fieldTypeName(f.Kind)
			desc := f.Description.EN
			if len(f.Enum) > 0 {
				desc += " [" + strings.Join(f.Enum, "|") + "]"
			}
			if f.Required {
				desc += " (required)"
			}
			fmt.Fprintf(tw, "  %s\t(%s) %s\n", f.Name, typ, desc)
		}
		tw.Flush()
	}
}

func paramPlaceholder(p tools.Param) string {
	switch p.Kind {
	case tools.KindBoolean:
		return ""
	case tools.KindInteger:
		return " <int>"
	}
	switch p.In {
	case tools.InBody, tools.InAttachment:
		return " <path>"
	}
	if p.Name == "program" {
		return " <handle>"
	}
	return " <value>"
}

func fieldTypeName(k tools.Kind) string {
	switch k {
	case tools.KindInteger:
		return "integer"
	case tools.KindBoolean:
		return "boolean"
	default:
		return "string"
	}
}

// defaultLabel renders a tool's default permission.
func defaultLabel(t tools.Tool) string {
	return string(t.Default)
}
