package cli

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Aero123421/h1ctl/internal/audit"
	"github.com/Aero123421/h1ctl/internal/config"
	"github.com/Aero123421/h1ctl/internal/h1api"
	"github.com/Aero123421/h1ctl/internal/sanitize"
	"github.com/Aero123421/h1ctl/internal/tools"
	"github.com/Aero123421/h1ctl/internal/tty"
	"github.com/Aero123421/h1ctl/internal/tui"
)

// runConfig opens the TUI. Policy can only change here, and only with a
// human at an interactive terminal.
func (a *app) runConfig(args []string) int {
	if help, f := parseFlags(newFlagSet("config"), args); help {
		a.printCommandHelp(a.env.Stdout, "config")
		return ExitOK
	} else if f != nil {
		return a.fail("config", f, nil)
	}
	if !a.canOpenTUI() {
		return a.fail("config", fail(codeInteractiveRequired,
			"h1ctl config needs an interactive terminal: only a human can change h1ctl's policy").withHint(
			"Run it yourself in the foreground of a terminal, without CI or "+tty.EnvNoPrompt+" set."), nil)
	}
	summary, err := a.env.RunTUI(a.ctx, tui.Options{Backend: &backend{a: a}, Getenv: a.env.Getenv, Now: a.env.Now})
	if err != nil {
		fmt.Fprintf(a.env.Stderr, "h1ctl: %s\n", cleanText(err.Error()))
		return ExitInternal
	}
	if summary != "" {
		// The summary quotes config values (attach directories, the proxy).
		clean, _ := sanitize.String(summary, sanitize.Options{Level: sanitize.Strict})
		fmt.Fprintln(a.env.Stdout, clean)
	}
	return ExitOK
}

// backend implements tui.Backend on top of the config store, keychain,
// HackerOne client and audit log.
type backend struct{ a *app }

var _ tui.Backend = (*backend)(nil)

func (b *backend) Load() config.Loaded { return b.a.store.Load() }

func (b *backend) Save(cfg config.Config, expectedRevision uint64) (config.Config, error) {
	started := b.a.env.Now()
	before := b.a.store.Load().Config
	saved, err := b.a.store.Save(cfg, expectedRevision)
	after := saved
	if err != nil {
		after = cfg
	}
	b.recordConfig("config.save", started, before, after, err)
	return saved, err
}

func (b *backend) Recover(cfg config.Config) (config.Config, error) {
	started := b.a.env.Now()
	saved, err := b.a.store.Recover(cfg)
	after := saved
	if err != nil {
		after = cfg
	}
	b.recordConfig("config.recover", started, config.Default(), after, err)
	return saved, err
}

// recordConfig audits a config write; the input digest covers the change
// list so the log shows that something changed without what.
func (b *backend) recordConfig(event string, started time.Time, before, after config.Config, err error) {
	e := audit.Entry{Tool: event, Decision: audit.DecisionNone, Outcome: audit.OutcomeOK}
	var parts []string
	for _, c := range config.Diff(before, after) {
		parts = append(parts, c.String())
	}
	e.InputHash = audit.Digest([]byte(strings.Join(parts, "\n")))
	if err != nil {
		e.Outcome, e.Reason, e.ExitCode = audit.OutcomeError, codeInternal, ExitInternal
	}
	b.recordOp(e, started)
}

// recordOp appends an audit entry for one interactive TUI action with its own
// duration, avoiding raw stderr writes while Bubble Tea owns the alt-screen.
func (b *backend) recordOp(e audit.Entry, started time.Time) {
	e.DurationMS = b.a.env.Now().Sub(started).Milliseconds()
	_, _ = b.a.log.Append(e)
}

func (b *backend) Account() (tui.Account, error) {
	c := b.a.credentials()
	if c.err != nil {
		return tui.Account{}, c.err
	}
	return tui.Account{LoggedIn: c.source != config.SourceNone, Username: c.creds.Username, Source: c.source}, nil
}

func (b *backend) Login(ctx context.Context, c config.Credentials) (tui.Account, error) {
	started := b.a.env.Now()
	c = config.TrimCredentials(c.Username, c.Token)
	if err := c.Validate(); err != nil {
		return tui.Account{}, err
	}
	f := b.a.verifyAndStore(ctx, c)
	e := audit.Entry{Tool: "auth.login", Decision: audit.DecisionNone, Outcome: audit.OutcomeOK}
	if f != nil {
		e.Outcome, e.Reason, e.ExitCode = audit.OutcomeError, f.code, exitFor(f.code)
		b.recordOp(e, started)
		return tui.Account{}, tuiError(f)
	}
	if b.a.store.Load().State == config.StateFirstRun {
		_ = b.a.store.Bind()
	}
	b.recordOp(e, started)
	// Re-resolve active credentials so H1_USERNAME/H1_API_TOKEN env overrides
	// remain accurately reported as env / forced read-only in the TUI header.
	return b.Account()
}

func (b *backend) Logout() error {
	started := b.a.env.Now()
	err := config.DeleteCredentials(b.a.env.Keyring)
	e := audit.Entry{Tool: "auth.logout", Decision: audit.DecisionNone, Outcome: audit.OutcomeOK}
	if err != nil {
		e.Outcome, e.Reason, e.ExitCode = audit.OutcomeError, codeKeychainUnavailable, ExitAuth
	}
	b.recordOp(e, started)
	return err
}

func (b *backend) TestConnection(ctx context.Context) error {
	cl, f := b.client()
	if f != nil {
		return tuiError(f)
	}
	if err := cl.Ping(ctx); err != nil {
		return tuiError(asFailure(err))
	}
	return nil
}

// maxSuggestions bounds the program suggestions fetched for the allowlist
// editor.
const maxSuggestions = 500

func (b *backend) Programs(ctx context.Context) ([]tui.Program, error) {
	cl, f := b.client()
	if f != nil {
		return nil, tuiError(f)
	}
	t, _ := tools.Lookup("programs.list")
	res, err := cl.Execute(ctx, h1api.Call{Tool: t, Page: h1api.Paging{All: true, MaxItems: maxSuggestions}})
	if err != nil {
		return nil, tuiError(asFailure(err))
	}
	opts := sanitize.Options{Level: sanitize.Strict, MaxFieldLength: 120}
	items, _ := h1api.Flatten(sanitize.Value(res.Data, opts)).([]any)
	var out []tui.Program
	for _, it := range items {
		m, ok := it.(map[string]any)
		if !ok {
			continue
		}
		h := sanitizedString(m["handle"])
		if !tools.ValidHandle(h) {
			continue
		}
		name := sanitizedString(m["name"])
		out = append(out, tui.Program{Handle: tools.NormalizeHandle(h), Name: name})
	}
	slices.SortFunc(out, func(x, y tui.Program) int { return strings.Compare(x.Handle, y.Handle) })
	return out, nil
}

func sanitizedString(v any) string {
	switch s := v.(type) {
	case string:
		return s
	case sanitize.Truncated:
		return string(s)
	}
	return ""
}

func (b *backend) AuditEntries(limit int) ([]audit.Entry, error) {
	return b.a.log.Read(audit.Filter{Limit: limit})
}

func (b *backend) VerifyAudit() (audit.VerifyResult, error) { return b.a.log.Verify() }

// client builds an API client from the current credentials, using the
// proxy only from a verified config.
func (b *backend) client() (*h1api.Client, *failure) {
	l := b.a.store.Load()
	cfg := config.Default()
	if l.State == config.StateVerified {
		cfg = l.Config
	}
	return b.a.client(b.a.credentials(), cfg)
}

// tuiError converts a failure for the TUI, marking 401s as
// tui.ErrUnauthorized and missing credentials as tui.ErrNoCredentials.
func tuiError(f *failure) error {
	msg := cleanText(f.message)
	if f.hint != "" {
		msg += " " + cleanText(f.hint)
	}
	switch f.code {
	case codeAuthFailed:
		return fmt.Errorf("%w: %s", tui.ErrUnauthorized, msg)
	case codeAuthRequired:
		return fmt.Errorf("%w: %s", tui.ErrNoCredentials, msg)
	}
	return errors.New(msg)
}
