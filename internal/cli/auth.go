package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/Aero123421/h1ctl/internal/audit"
	"github.com/Aero123421/h1ctl/internal/config"
	"github.com/Aero123421/h1ctl/internal/h1api"
	"github.com/Aero123421/h1ctl/internal/tty"
)

// tokenPage is where hackers create Hacker API tokens.
const tokenPage = "https://hackerone.com/settings/api_token/edit"

func (a *app) runAuth(args []string) int {
	if len(args) == 0 {
		return a.fail("auth", usage("missing subcommand: login, logout or status"), nil)
	}
	switch args[0] {
	case "-h", "--help", "help":
		a.printCommandHelp(a.env.Stdout, "auth")
		return ExitOK
	case "login":
		return a.runLogin(args[1:])
	case "logout":
		return a.runLogout(args[1:])
	case "status":
		return a.runAuthStatus(args[1:])
	}
	return a.fail("auth", usage("unknown subcommand %q: use login, logout or status", args[0]), nil)
}

// runLogin reads credentials (from the terminal, or stdin with --stdin),
// checks them against HackerOne and stores them in the keychain only if
// HackerOne accepts them. There is deliberately no --token flag: tokens on
// the command line leak into shell history and process listings.
func (a *app) runLogin(args []string) int {
	const event = "auth.login"
	fs := newFlagSet(event)
	fromStdin := fs.Bool("stdin", false, "read credentials from stdin")
	username := fs.String("username", "", "API username (token identifier)")
	if help, f := parseFlags(fs, args); help {
		a.printCommandHelp(a.env.Stdout, "auth login")
		return ExitOK
	} else if f != nil {
		return a.fail(event, f, nil)
	}
	// Fail fast before prompting or calling HackerOne if the OS keychain is unavailable.
	if _, err := config.LoadCredentials(a.env.Keyring); config.IsUnavailable(err) {
		f := fail(codeKeychainUnavailable, "cannot access the OS keychain: %v", err).withHint(
			"For headless or CI use, set " + config.EnvUsername + " and " + config.EnvToken +
				" instead (h1ctl then runs read-only).")
		code := a.fail(event, f, nil)
		a.record(audit.Entry{Tool: event, Decision: audit.DecisionNone, Reason: f.code, Outcome: audit.OutcomeError, ExitCode: code}, nil)
		return code
	}
	var creds config.Credentials
	var f *failure
	if *fromStdin {
		creds, f = readStdinCredentials(a.env.Stdin, *username)
	} else {
		creds, f = a.promptCredentials(*username)
	}
	if f == nil {
		f = a.confirmLogin(creds, *fromStdin)
	}
	if f == nil {
		f = a.verifyAndStore(a.ctx, creds)
	}
	if f != nil {
		code := a.fail(event, f, nil)
		a.record(audit.Entry{Tool: event, Decision: audit.DecisionNone, Reason: f.code, Outcome: audit.OutcomeError, ExitCode: code}, nil)
		return code
	}
	if a.store.Load().State == config.StateFirstRun {
		_ = a.store.Bind()
	}
	data := map[string]any{"logged_in": true, "username": creds.Username, "source": config.SourceKeychain}
	if _, ok, _ := config.CredentialsFromEnv(a.env.Getenv); ok {
		data["active_source"] = config.SourceEnv
		data["note"] = config.EnvUsername + "/" + config.EnvToken + " are set in the environment and take precedence over the keychain (forcing read-only mode)"
	}
	out := a.ok(event, data, nil, nil)
	a.record(audit.Entry{Tool: event, Decision: audit.DecisionNone, Outcome: audit.OutcomeOK, ExitCode: ExitOK}, out)
	return ExitOK
}

// readStdinCredentials reads "username\ntoken" (or just the token when
// --username is given).
func readStdinCredentials(r io.Reader, username string) (config.Credentials, *failure) {
	if r == nil {
		return config.Credentials{}, usage("--stdin needs credentials on stdin")
	}
	sc := bufio.NewScanner(io.LimitReader(r, 8<<10))
	var lines []string
	for sc.Scan() {
		if l := strings.TrimSpace(sc.Text()); l != "" {
			lines = append(lines, l)
		}
	}
	if err := sc.Err(); err != nil {
		return config.Credentials{}, usage("--stdin: reading credentials: %v", err)
	}
	want := 2
	if username != "" {
		want = 1
		lines = append([]string{username}, lines...)
	}
	if len(lines) < 2 {
		if want == 1 {
			return config.Credentials{}, usage("--stdin expects the API token on the first line")
		}
		return config.Credentials{}, usage("--stdin expects the API username on line 1 and the API token on line 2")
	}
	c := config.TrimCredentials(lines[0], lines[1])
	if err := c.Validate(); err != nil {
		return config.Credentials{}, usage("%v", err)
	}
	return c, nil
}

func (a *app) promptCredentials(username string) (config.Credentials, *failure) {
	if !a.env.Interactive || a.env.OpenTerminal == nil {
		return config.Credentials{}, usage("auth login needs an interactive terminal; pipe the credentials with --stdin instead")
	}
	term, err := a.env.OpenTerminal()
	if err != nil {
		return config.Credentials{}, usage("cannot open the terminal: %v", err)
	}
	defer term.Close()
	_, _ = io.WriteString(term, "Create a Hacker API token at "+tokenPage+"\r\n"+
		"(organization / Customer API tokens do not work with the Hacker API).\r\n\r\n")
	if username == "" {
		if username, err = tty.ReadLine(term, "API username (token identifier): ", 0); err != nil {
			return config.Credentials{}, fail(codeCancelled, "login cancelled")
		}
	}
	token, err := tty.ReadLine(term, "API token: ", '*')
	if err != nil {
		return config.Credentials{}, fail(codeCancelled, "login cancelled")
	}
	c := config.TrimCredentials(username, token)
	if err := c.Validate(); err != nil {
		return config.Credentials{}, usage("%v", err)
	}
	return c, nil
}

// confirmLogin asks the human before credentials are stored. Credentials
// piped through --stdin always need a y at the terminal, because nothing
// proves a human supplied them; credentials typed at the terminal need one
// only when they would replace a different account.
func (a *app) confirmLogin(c config.Credentials, fromStdin bool) *failure {
	existing, err := config.LoadCredentials(a.env.Keyring)
	replacing := err == nil && existing.Username != c.Username
	if !fromStdin && !replacing {
		return nil
	}
	question := fmt.Sprintf("Store the HackerOne credentials for @%s in the OS keychain?", c.Username)
	if replacing {
		question = fmt.Sprintf("Replace the stored HackerOne credentials for @%s with @%s?", existing.Username, c.Username)
	}
	return a.confirmCredentialChange(question, "h1ctl auth login")
}

// confirmCredentialChange makes a keychain credential change from the CLI a
// human decision. Otherwise an agent could swap in its own HackerOne account
// (directly, or by logging out and then logging in), and the human's later
// approvals (uploads, submissions) would act as that account. Without an
// interactive terminal the change fails with approval_required.
func (a *app) confirmCredentialChange(question, command string) *failure {
	needed := &failure{
		code:    codeApprovalRequired,
		message: "changing the stored HackerOne credentials needs the user's confirmation in a terminal",
		hint:    "Ask the user to run: " + command,
	}
	if !a.env.Interactive || a.env.OpenTerminal == nil {
		return needed
	}
	term, err := a.env.OpenTerminal()
	if err != nil {
		return needed
	}
	defer term.Close()
	ok, err := tty.Confirm(term, question)
	if err != nil || !ok {
		return fail(codeCancelled, "the stored credentials were not changed")
	}
	return nil
}

// verifyAndStore checks c with a cheap authenticated request, then saves it.
func (a *app) verifyAndStore(ctx context.Context, c config.Credentials) *failure {
	if f := a.verifyCredentials(ctx, c); f != nil {
		return f
	}
	if err := config.SaveCredentials(a.env.Keyring, c); err != nil {
		if config.IsUnavailable(err) {
			return fail(codeKeychainUnavailable, "cannot store the credentials: %v", err).withHint(
				"For headless or CI use, set " + config.EnvUsername + " and " + config.EnvToken +
					" instead (h1ctl then runs read-only).")
		}
		return fail(codeInternal, "storing the credentials: %v", err)
	}
	return nil
}

func (a *app) verifyCredentials(ctx context.Context, c config.Credentials) *failure {
	cfg := config.Default()
	if l := a.store.Load(); l.State == config.StateVerified {
		cfg = l.Config // only a verified config may choose the proxy
	}
	cl, f := a.client(creds{creds: c, source: config.SourceKeychain}, cfg)
	if f != nil {
		return f
	}
	if err := cl.Ping(ctx); err != nil {
		f := asFailure(err)
		var apiErr *h1api.APIError
		if errors.As(err, &apiErr) && apiErr.Kind == h1api.KindAuth {
			f.message = "HackerOne rejected these credentials (401); nothing was stored"
		}
		return f
	}
	return nil
}

func (a *app) runLogout(args []string) int {
	const event = "auth.logout"
	if help, f := parseFlags(newFlagSet(event), args); help {
		a.printCommandHelp(a.env.Stdout, "auth logout")
		return ExitOK
	} else if f != nil {
		return a.fail(event, f, nil)
	}
	existing, err := config.LoadCredentials(a.env.Keyring)
	var f *failure
	switch {
	case errors.Is(err, config.ErrNotFound):
		// Nothing stored: logging out is already done.
	case config.IsUnavailable(err):
		f = fail(codeKeychainUnavailable, "cannot remove the credentials: %v", err)
	default:
		who := "the stored HackerOne credentials"
		if err == nil {
			who = "the stored HackerOne credentials for @" + existing.Username
		}
		if f = a.confirmCredentialChange("Remove "+who+" from the OS keychain?", "h1ctl auth logout"); f == nil {
			if err := config.DeleteCredentials(a.env.Keyring); err != nil {
				f = fail(codeKeychainUnavailable, "cannot remove the credentials: %v", err)
			}
		}
	}
	if f != nil {
		code := a.fail(event, f, nil)
		a.record(audit.Entry{Tool: event, Decision: audit.DecisionNone, Reason: f.code, Outcome: audit.OutcomeError, ExitCode: code}, nil)
		return code
	}
	data := map[string]any{"logged_in": false, "keychain_cleared": true}
	if _, ok, _ := config.CredentialsFromEnv(a.env.Getenv); ok {
		data["logged_in"] = true
		data["source"] = config.SourceEnv
		data["note"] = config.EnvUsername + "/" + config.EnvToken + " are still set in the environment"
	}
	out := a.ok(event, data, nil, nil)
	a.record(audit.Entry{Tool: event, Decision: audit.DecisionNone, Outcome: audit.OutcomeOK, ExitCode: ExitOK}, out)
	return ExitOK
}

func (a *app) runAuthStatus(args []string) int {
	const event = "auth.status"
	if help, f := parseFlags(newFlagSet(event), args); help {
		a.printCommandHelp(a.env.Stdout, "auth status")
		return ExitOK
	} else if f != nil {
		return a.fail(event, f, nil)
	}
	loaded := a.store.Load()
	c := a.credentials()
	force, reason := forcedReadOnly(loaded, c)
	data := map[string]any{
		"logged_in":        c.source != config.SourceNone,
		"source":           c.source,
		"read_only_forced": force,
		"config_state":     loaded.State.String(),
	}
	if c.source != config.SourceNone {
		data["username"] = c.creds.Username
	}
	if force {
		data["read_only_reason"] = reason
	}
	if c.err != nil {
		data["problem"] = cleanText(c.err.Error())
	}
	a.ok(event, data, nil, nil)
	return ExitOK
}
