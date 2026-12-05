// Package cli is h1ctl's command-line front end: argument parsing, the tool
// execution pipeline and the non-tool commands. It wires the policy engine,
// API client, sanitizer, audit log, prompt and TUI together; none of those
// packages depend on flag parsing, so other front ends can reuse them.
package cli

import (
	"context"
	"io"
	"os"
	"time"

	"github.com/Aero123421/h1ctl/internal/audit"
	"github.com/Aero123421/h1ctl/internal/config"
	"github.com/Aero123421/h1ctl/internal/h1api"
	"github.com/Aero123421/h1ctl/internal/tools"
	"github.com/Aero123421/h1ctl/internal/tty"
	"github.com/Aero123421/h1ctl/internal/tui"
)

// BuildInfo identifies the binary (stamped via -ldflags by main).
type BuildInfo struct {
	Version string
	Commit  string
	Date    string
}

// Env is the process environment. main fills it from the OS; tests inject
// fakes for everything that touches the keychain, terminal, disk or network.
type Env struct {
	Args   []string // arguments after the program name
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
	Getenv func(string) string
	// Cwd resolves relative --file paths and attachment directories.
	Cwd string
	// ConfigDir holds config.json and audit.jsonl.
	ConfigDir string
	Keyring   config.Keyring
	Now       func() time.Time
	// StdoutTerminal pretty-prints JSON for humans.
	StdoutTerminal bool
	// TUITerminal reports whether stdin and stdout are a terminal. `h1ctl
	// config` (and bare `h1ctl`) require it and Interactive.
	TUITerminal bool
	// Interactive reports whether approval prompts may be shown
	// (see tty.Interactive); OpenTerminal opens the controlling terminal.
	Interactive  bool
	OpenTerminal func() (tty.Terminal, error)
	// Sleep implements the submission prompt delay.
	Sleep func(time.Duration)
	// NewClient builds the HackerOne client; tests point it at httptest.
	NewClient func(config.Credentials, h1api.Options) (*h1api.Client, error)
	// RunTUI starts the configuration TUI.
	RunTUI func(context.Context, tui.Options) (string, error)
	Build  BuildInfo
}

// OSEnv returns the real process environment.
func OSEnv(build BuildInfo) Env {
	cwd, _ := os.Getwd()
	interactive := tty.Interactive(os.Getenv, os.Stdin, os.Stderr)
	dir, err := config.DefaultDir()
	if err != nil {
		dir = ""
	}
	return Env{
		Args:           os.Args[1:],
		Stdin:          os.Stdin,
		Stdout:         os.Stdout,
		Stderr:         os.Stderr,
		Getenv:         os.Getenv,
		Cwd:            cwd,
		ConfigDir:      dir,
		Keyring:        config.OSKeyring(),
		Now:            time.Now,
		StdoutTerminal: tty.IsTerminal(os.Stdout),
		TUITerminal:    tty.IsTerminal(os.Stdin) && tty.IsTerminal(os.Stdout) && interactive,
		Interactive:    interactive,
		OpenTerminal:   tty.Open,
		Sleep:          time.Sleep,
		NewClient: func(c config.Credentials, o h1api.Options) (*h1api.Client, error) {
			return h1api.New(c, o), nil
		},
		RunTUI: tui.Run,
		Build:  build,
	}
}

// app holds per-invocation state.
type app struct {
	ctx   context.Context
	env   Env
	start time.Time
	store config.Store
	log   *audit.Log
}

// Run executes one h1ctl invocation and returns its exit code. If the result
// cannot be written to stdout, Run reports that on stderr and exits 1; a call
// that already reached HackerOne is never repeated.
func Run(ctx context.Context, env Env) int {
	out := &stdoutWriter{w: env.Stdout}
	env.Stdout = out
	a := &app{ctx: ctx, env: env, start: env.Now()}
	a.store = config.Store{Dir: env.ConfigDir, Keyring: env.Keyring}
	a.log = audit.Open(a.store.AuditPath())
	a.log.Now = env.Now
	code := ExitInternal
	if env.ConfigDir == "" && !needsNoConfigDir(env.Args) {
		code = a.fail("", fail(codeInternal, "cannot determine the user config directory"), nil)
	} else {
		code = a.dispatch(env.Args)
	}
	if out.err != nil {
		_, _ = io.WriteString(env.Stderr, "h1ctl: could not write the result to stdout: "+cleanText(out.err.Error())+"\n")
		return ExitInternal
	}
	return code
}

// needsNoConfigDir reports whether args invoke a pure-info command that works
// even when HOME / XDG_CONFIG_HOME is unset.
func needsNoConfigDir(args []string) bool {
	if len(args) == 0 {
		return false
	}
	switch args[0] {
	case "-h", "--help", "help", "-v", "--version", "version", "guide":
		return true
	}
	return false
}

// canOpenTUI reports whether the configuration TUI may start: stdin and
// stdout are a terminal and a human is plausibly there (not CI,
// H1CTL_NO_PROMPT or a background job).
func (a *app) canOpenTUI() bool { return a.env.TUITerminal && a.env.Interactive }

func (a *app) dispatch(args []string) int {
	if len(args) == 0 {
		if a.canOpenTUI() {
			return a.runConfig(nil)
		}
		a.printHelp(a.env.Stdout)
		return ExitOK
	}
	cmd, rest := args[0], args[1:]
	switch cmd {
	case "-h", "--help", "help":
		return a.runHelp(rest)
	case "-v", "--version":
		return a.runVersion(rest)
	case "version":
		return a.runVersion(rest)
	case "config":
		return a.runConfig(rest)
	case "tools":
		return a.runTools(rest)
	case "guide":
		return a.runGuide(rest)
	case "auth":
		return a.runAuth(rest)
	case "doctor":
		return a.runDoctor(rest)
	case "audit":
		return a.runAudit(rest)
	}
	if len(tools.InGroup(cmd)) > 0 {
		return a.runGroup(cmd, rest)
	}
	return a.fail("", usage("unknown command %q", cmd).withHint("Run `h1ctl --help` to list commands."), nil)
}

// pretty reports whether JSON output should be indented for a human.
func (a *app) pretty() bool { return a.env.StdoutTerminal }

// ok emits a success envelope and returns the bytes written. A write error
// is kept by the stdoutWriter that Run installed and reported there.
func (a *app) ok(tool string, data any, page *h1api.PageInfo, m *meta) []byte {
	out, _ := emit(a.env.Stdout, okEnvelope{V: envelopeVersion, OK: true, Tool: tool, Data: data, Page: page, Meta: m}, a.pretty())
	return out
}

// fail emits an error envelope (with optional diagnostic data) and returns
// the exit code for it.
func (a *app) fail(tool string, f *failure, data any) int {
	_, _ = emit(a.env.Stdout, newErrEnvelope(tool, f, data), a.pretty())
	return exitFor(f.code)
}

// failBytes is fail for callers that also need the emitted bytes.
func (a *app) failBytes(tool string, f *failure) ([]byte, int) {
	out, _ := emit(a.env.Stdout, newErrEnvelope(tool, f, nil), a.pretty())
	return out, exitFor(f.code)
}

// credentials resolves credentials and whether read-only mode is forced.
type creds struct {
	creds  config.Credentials
	source config.CredentialSource
	err    error
}

func (a *app) credentials() creds {
	c, src, err := config.ResolveCredentials(a.env.Keyring, a.env.Getenv)
	return creds{creds: c, source: src, err: err}
}

// forcedReadOnly decides SPEC §4 step 3's "CI env-var mode": environment
// credentials or an unreachable keychain force read-only mode.
func forcedReadOnly(l config.Loaded, c creds) (bool, string) {
	switch {
	case c.source == config.SourceEnv:
		return true, "credentials come from " + config.EnvUsername + "/" + config.EnvToken
	case l.State == config.StateNoKeychain:
		return true, "the OS keychain is unavailable"
	}
	return false, ""
}

// client builds an API client for the resolved credentials.
func (a *app) client(c creds, cfg config.Config) (*h1api.Client, *failure) {
	if c.err != nil {
		if config.IsUnavailable(c.err) {
			return nil, fail(codeAuthRequired, "no HackerOne credentials: %v", c.err).withHint(
				"Run `h1ctl auth login` once the keychain is available, or set " + config.EnvUsername + " and " +
					config.EnvToken + " for read-only use.")
		}
		return nil, fail(codeAuthRequired, "%v", c.err)
	}
	if c.source == config.SourceNone {
		return nil, fail(codeAuthRequired, "not logged in to HackerOne").withHint("Ask the user to run: h1ctl auth login")
	}
	// Every h1ctl process of the account shares HackerOne's rate windows
	// through a state file in the config directory.
	opts := h1api.Options{UserAgent: "h1ctl/" + versionInfo(a.env.Build).Version, RateStateDir: a.env.ConfigDir}
	if cfg.Network.ProxyURL != "" {
		u, err := config.ParseProxyURL(cfg.Network.ProxyURL)
		if err != nil {
			return nil, fail(codeInternal, "invalid proxy in config: %v", err)
		}
		opts.ProxyURL = u
	}
	cl, err := a.env.NewClient(c.creds, opts)
	if err != nil {
		return nil, fail(codeInternal, "creating the API client: %v", err)
	}
	return cl, nil
}

// record appends an audit entry. Audit failures never change the command's
// result; they are reported on stderr so the human notices.
func (a *app) record(e audit.Entry, output []byte) {
	e.DurationMS = a.env.Now().Sub(a.start).Milliseconds()
	if output != nil {
		e.OutputHash = audit.Digest(output)
	}
	if _, err := a.log.Append(e); err != nil {
		_, _ = io.WriteString(a.env.Stderr, "h1ctl: warning: could not write the audit log: "+cleanText(err.Error())+"\n")
	}
}
