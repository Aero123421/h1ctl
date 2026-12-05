package cli

import (
	"errors"
	"flag"
	"io"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Aero123421/h1ctl/internal/h1api"
	"github.com/Aero123421/h1ctl/internal/policy"
	"github.com/Aero123421/h1ctl/internal/sanitize"
	"github.com/Aero123421/h1ctl/internal/tools"
)

// errHelp signals that the user asked for --help.
var errHelp = errors.New("help requested")

// invocation is a parsed, validated tool call.
type invocation struct {
	tool tools.Tool
	// args are the flags as given, in registry order (for hints, prompts
	// and the audit input digest).
	args              []policy.Arg
	path              map[string]string
	query             url.Values
	page              h1api.Paging
	fields            []string
	fieldOffset       int
	includeSignedURLs bool
	dryRun            bool
	// program is the normalized program handle named by --program or the
	// body's team_handle ("" when the call names none).
	program string
	// bodyFile is the --file value of a body tool ("-" for stdin). It is
	// read only once the policy precheck has passed (see readBody).
	bodyFile string
	// body is the JSON:API request document; attrs are its attributes.
	body  []byte
	attrs map[string]any
	// attach is the user-supplied attachment path.
	attach string
}

// parseToolArgs parses and validates argv for t. It never opens --file: the
// request body is read by readBody, after the policy precheck.
func parseToolArgs(t tools.Tool, argv []string) (*invocation, error) {
	fs := flag.NewFlagSet(t.CLIPath(), flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}
	params := append(append([]tools.Param{}, t.Params...), t.Options()...)
	strs := map[string]*string{}
	bools := map[string]*bool{}
	for _, p := range params {
		if p.Kind == tools.KindBoolean {
			bools[p.Name] = fs.Bool(p.Name, false, "")
		} else {
			strs[p.Name] = fs.String(p.Name, "", "")
		}
	}
	if err := fs.Parse(argv); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil, errHelp
		}
		return nil, usage("%v", err).withHint(unknownFlagHint(t, err))
	}
	if fs.NArg() > 0 {
		return nil, usage("unexpected argument %q: h1ctl only accepts named flags", fs.Arg(0)).
			withHint("Run `h1ctl " + t.CLIPath() + " --help` for its flags.")
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })

	inv := &invocation{tool: t, path: map[string]string{}, query: url.Values{}}
	for _, p := range params {
		if !set[p.Name] {
			if p.Required {
				return nil, usage("missing required flag --%s (%s)", p.Name, p.Description.EN)
			}
			continue
		}
		if p.Kind == tools.KindBoolean {
			if *bools[p.Name] {
				inv.args = append(inv.args, policy.Arg{Name: p.Name, Bool: true})
			}
			continue
		}
		v := *strs[p.Name]
		if (p.In == tools.InBody || p.In == tools.InAttachment) && strings.TrimSpace(v) == "" {
			return nil, usage("--%s must not be empty", p.Name)
		}
		if err := checkText(p.Name, v); err != nil {
			return nil, err
		}
		if err := p.Validate(v); err != nil {
			return nil, usage("%v", err)
		}
		inv.args = append(inv.args, policy.Arg{Name: p.Name, Value: v})
	}

	for _, p := range t.Params {
		if !set[p.Name] || p.Kind == tools.KindBoolean {
			continue
		}
		v := *strs[p.Name]
		switch p.In {
		case tools.InPath:
			if p.Name == "program" {
				h := tools.NormalizeHandle(v)
				inv.path[p.API] = h
				inv.program = h
			} else {
				inv.path[p.API] = v
			}
		case tools.InQuery:
			if v != "" {
				inv.query.Set(p.API, v)
			}
		case tools.InBodyField:
			inv.program = tools.NormalizeHandle(v)
		case tools.InAttachment:
			inv.attach = v
		}
	}
	if err := inv.parseOptions(t, set, strs, bools); err != nil {
		return nil, err
	}
	if t.Body != nil {
		inv.bodyFile = *strs["file"]
	}
	return inv, nil
}

func (inv *invocation) parseOptions(t tools.Tool, set map[string]bool, strs map[string]*string, bools map[string]*bool) error {
	inv.dryRun = *bools[tools.OptionDryRun.Name]
	if t.MayHaveSignedURLs {
		inv.includeSignedURLs = *bools[tools.OptionIncludeSignedURLs.Name]
	}
	fields, err := h1api.ParseFields(*strs[tools.OptionFields.Name])
	if err != nil {
		return usage("--fields: %v", err)
	}
	inv.fields = fields
	num := func(name string, lo, hi int) (int, error) {
		if !set[name] {
			return 0, nil
		}
		n, err := strconv.Atoi(*strs[name])
		if err != nil || n < lo || n > hi {
			return 0, usage("--%s must be a whole number from %d to %d", name, lo, hi)
		}
		return n, nil
	}
	if inv.fieldOffset, err = num(tools.OptionFieldOffset.Name, 0, tools.MaxFieldOffset); err != nil {
		return err
	}
	if !t.Paginated {
		return nil
	}
	if inv.page.Number, err = num(tools.OptionPage.Name, 1, 1_000_000); err != nil {
		return err
	}
	if inv.page.Size, err = num(tools.OptionPageSize.Name, 1, t.EffectiveMaxPageSize()); err != nil {
		return err
	}
	if inv.page.MaxItems, err = num(tools.OptionMaxItems.Name, 1, tools.MaxMaxItems); err != nil {
		return err
	}
	inv.page.All = *bools[tools.OptionAll.Name]
	switch {
	case inv.page.All && set[tools.OptionPage.Name]:
		return usage("--all fetches every page; it cannot be combined with --page")
	case !inv.page.All && set[tools.OptionMaxItems.Name]:
		return usage("--max-items only applies with --all")
	}
	return nil
}

// unknownFlagHint adds targeted guidance for common flag-name mistakes while
// keeping the standard --help pointer.
func unknownFlagHint(t tools.Tool, err error) string {
	base := "Run `h1ctl " + t.CLIPath() + " --help` for its flags."
	const prefix = "flag provided but not defined: -"
	name, ok := strings.CutPrefix(err.Error(), prefix)
	if !ok {
		return base
	}
	name = strings.TrimLeft(name, "-")
	switch name {
	case "handle", "team", "team-handle", "team_handle":
		if _, has := t.Param("program"); has {
			return "Did you mean --program? " + base
		}
	case "page", "page-size", "all", "max-items":
		if !t.Paginated {
			return string(t.ID) + " is not paginated (HackerOne does not paginate this endpoint). " + base
		}
	case "limit":
		if t.Paginated {
			return "Did you mean --page-size (or --max-items with --all)? " + base
		}
	case "offset":
		if t.Paginated {
			return "Did you mean --page (or --field-offset for truncated text)? " + base
		}
		return "Did you mean --field-offset? " + base
	case "no-truncate":
		return "Use --field-offset <N> to read past max_field_length, or raise output.max_field_length in `h1ctl config`. " + base
	case "body", "input", "data":
		if _, has := t.Param("file"); has {
			return "Did you mean --file? " + base
		}
	case "include-signed-urls":
		if !t.MayHaveSignedURLs {
			return string(t.ID) + " does not return attachment signed URLs. " + base
		}
	case "include-signed-url", "signed-urls":
		if t.MayHaveSignedURLs {
			return "Did you mean --include-signed-urls? " + base
		}
	}
	return base
}

// checkText rejects flag values that could smuggle terminal control
// sequences or invisible characters into prompts, hints and logs.
func checkText(name, v string) error {
	if !utf8.ValidString(v) {
		return usage("--%s is not valid UTF-8", name)
	}
	if out, _ := sanitize.String(v, sanitize.Options{Level: sanitize.Strict, SingleLine: true}); out != v {
		return usage("--%s contains a control or invisible character", name)
	}
	return nil
}

// summary renders the flags on one line, e.g. `--id 4567 --fields id`.
func (inv *invocation) summary() string {
	cmd := policy.Command(inv.tool, inv.args)
	prefix := "h1ctl " + inv.tool.CLIPath()
	return strings.TrimSpace(strings.TrimPrefix(cmd, prefix))
}
