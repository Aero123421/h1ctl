package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"runtime"
	"runtime/debug"

	"github.com/Aero123421/h1ctl/internal/guide"
	"github.com/Aero123421/h1ctl/internal/policy"
	"github.com/Aero123421/h1ctl/internal/tools"
)

// newFlagSet returns a quiet flag set: errors become JSON usage failures.
func newFlagSet(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}
	return fs
}

// parseFlags parses args and rejects positional arguments. When the caller
// passed -h/--help, help is true and f is nil.
func parseFlags(fs *flag.FlagSet, args []string) (help bool, f *failure) {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return true, nil
		}
		return false, usage("%v", err)
	}
	if fs.NArg() > 0 {
		return false, usage("unexpected argument %q", fs.Arg(0))
	}
	return false, nil
}

func langFlag(fs *flag.FlagSet) *string {
	return fs.String("lang", "en", "language: en or ja")
}

func checkLang(lang string) *failure {
	if lang != "en" && lang != "ja" {
		return usage("--lang must be en or ja")
	}
	return nil
}

// toolInfo is one entry of the `h1ctl tools` catalog.
type toolInfo struct {
	ID                   string         `json:"id"`
	CLI                  string         `json:"cli"`
	Category             string         `json:"category"`
	Method               string         `json:"method"`
	Path                 string         `json:"path"`
	Description          string         `json:"description"`
	Risk                 string         `json:"risk"`
	ReadOnly             bool           `json:"read_only"`
	Submission           bool           `json:"submission"`
	Paginated            bool           `json:"paginated"`
	ProgramAllowlist     bool           `json:"program_allowlist_applies"`
	DefaultPermission    string         `json:"default_permission"`
	ConfiguredPermission string         `json:"configured_permission"`
	EffectivePermission  string         `json:"effective_permission"`
	EffectiveReason      string         `json:"effective_reason"`
	HourlyCap            int            `json:"hourly_cap"`
	ParamsSchema         map[string]any `json:"params_schema"`
	BodySchema           map[string]any `json:"body_schema,omitempty"`
}

type policyContext struct {
	ConfigState    string `json:"config_state"`
	Mode           string `json:"mode"`
	Programs       string `json:"programs"`
	ReadOnlyForced bool   `json:"read_only_forced"`
	Reason         string `json:"reason,omitempty"`
}

// runTools prints the catalog with each tool's effective permission (engine
// steps 1–4; steps 5–7 depend on the arguments of a concrete call).
func (a *app) runTools(args []string) int {
	fs := newFlagSet("tools")
	lang := langFlag(fs)
	if help, f := parseFlags(fs, args); help {
		a.printCommandHelp(a.env.Stdout, "tools")
		return ExitOK
	} else if f != nil {
		return a.fail("tools", f, nil)
	}
	if f := checkLang(*lang); f != nil {
		return a.fail("tools", f, nil)
	}
	loaded := a.store.Load()
	force, reason := forcedReadOnly(loaded, a.credentials())
	cfg := loaded.Config
	items := make([]toolInfo, 0, len(tools.All()))
	for _, t := range tools.All() {
		d := policy.Precheck(policy.Input{Tool: t, State: loaded.State, StateProblem: loaded.Problem,
			Config: cfg, ForceReadOnly: force, ForceReason: reason})
		items = append(items, toolInfo{
			ID: string(t.ID), CLI: "h1ctl " + t.CLIPath(), Category: t.Category.String(),
			Method: t.Method, Path: t.Path, Description: t.Description.In(*lang), Risk: t.Risk.In(*lang),
			ReadOnly: t.ReadOnly(), Submission: t.Submission(), Paginated: t.Paginated,
			ProgramAllowlist:     t.Category != tools.PublicRead && t.Scope != tools.ScopeNone,
			DefaultPermission:    string(t.Default),
			ConfiguredPermission: string(cfg.Permission(t)),
			EffectivePermission:  d.Verdict.String(),
			EffectiveReason:      string(d.Code),
			HourlyCap:            t.HourlyCap(),
			ParamsSchema:         t.ParamsSchema(*lang),
			BodySchema:           t.BodySchema(*lang),
		})
	}
	ctx := policyContext{
		ConfigState: loaded.State.String(), Mode: string(cfg.Mode), Programs: string(cfg.Programs.Mode),
		ReadOnlyForced: force, Reason: reason,
	}
	if loaded.State.FailsClosed() {
		ctx.Reason = cleanText(loaded.Problem)
	}
	a.ok("tools", map[string]any{"policy": ctx, "tools": items}, nil, nil)
	return ExitOK
}

func (a *app) runGuide(args []string) int {
	fs := newFlagSet("guide")
	lang := langFlag(fs)
	if help, f := parseFlags(fs, args); help {
		a.printCommandHelp(a.env.Stdout, "guide")
		return ExitOK
	} else if f != nil {
		return a.fail("guide", f, nil)
	}
	if f := checkLang(*lang); f != nil {
		return a.fail("guide", f, nil)
	}
	fmt.Fprint(a.env.Stdout, guide.Snippet(*lang))
	return ExitOK
}

// versionInfo fills in module and VCS data for builds without ldflags
// (e.g. `go install ...@v1.2.3`).
func versionInfo(b BuildInfo) BuildInfo {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return b
	}
	if b.Version == "" || b.Version == "dev" {
		if v := info.Main.Version; v != "" && v != "(devel)" {
			b.Version = v
		}
	}
	for _, s := range info.Settings {
		switch {
		case s.Key == "vcs.revision" && (b.Commit == "" || b.Commit == "none"):
			b.Commit = s.Value
		case s.Key == "vcs.time" && (b.Date == "" || b.Date == "unknown"):
			b.Date = s.Value
		}
	}
	return b
}

func (a *app) runVersion(args []string) int {
	fs := newFlagSet("version")
	asJSON := fs.Bool("json", false, "print JSON")
	if help, f := parseFlags(fs, args); help {
		a.printCommandHelp(a.env.Stdout, "version")
		return ExitOK
	} else if f != nil {
		return a.fail("version", f, nil)
	}
	b := versionInfo(a.env.Build)
	if *asJSON {
		a.ok("version", map[string]string{
			"version": b.Version, "commit": b.Commit, "date": b.Date,
			"go": runtime.Version(), "platform": runtime.GOOS + "/" + runtime.GOARCH,
		}, nil, nil)
		return ExitOK
	}
	fmt.Fprintf(a.env.Stdout, "h1ctl %s\ncommit:   %s\nbuilt:    %s\ngo:       %s\nplatform: %s/%s\n",
		b.Version, b.Commit, b.Date, runtime.Version(), runtime.GOOS, runtime.GOARCH)
	return ExitOK
}
