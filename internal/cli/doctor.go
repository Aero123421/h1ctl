package cli

import (
	"errors"
	"fmt"
	"io/fs"
	"strings"

	"github.com/Aero123421/h1ctl/internal/config"
)

// check is one doctor finding.
type check struct {
	Name   string `json:"name"`
	Status string `json:"status"` // ok, warn or fail
	Detail string `json:"detail"`
	code   string // error code when Status is fail
}

const (
	statusOK   = "ok"
	statusWarn = "warn"
	statusFail = "fail"
)

// runDoctor checks the keychain, the config signature, file permissions,
// the audit chain and API connectivity. It exits non-zero with the most
// relevant code when any check fails.
func (a *app) runDoctor(args []string) int {
	if help, f := parseFlags(newFlagSet("doctor"), args); help {
		a.printCommandHelp(a.env.Stdout, "doctor")
		return ExitOK
	} else if f != nil {
		return a.fail("doctor", f, nil)
	}
	loaded := a.store.Load()
	c := a.credentials()
	checks := []check{a.checkKeychain(loaded, c), checkConfig(loaded, a.store), a.checkPermissions(), a.checkAudit(), a.checkCredentials(loaded, c), a.checkAPI(loaded, c)}

	var failed *check
	for i := range checks {
		checks[i].Detail = cleanText(checks[i].Detail)
		if checks[i].Status == statusFail && failed == nil {
			failed = &checks[i]
		}
	}
	data := map[string]any{"checks": checks}
	if failed == nil {
		a.ok("doctor", data, nil, nil)
		return ExitOK
	}
	return a.fail("doctor", fail(failed.code, "%s check failed: %s", failed.Name, failed.Detail), data)
}

func (a *app) checkKeychain(l config.Loaded, c creds) check {
	switch {
	case l.State == config.StateNoKeychain:
		return check{Name: "keychain", Status: statusWarn, Detail: l.Problem + "; h1ctl runs read-only with defaults"}
	case config.IsUnavailable(c.err):
		return check{Name: "keychain", Status: statusWarn, Detail: c.err.Error()}
	case l.State == config.StateUnverifiable && strings.Contains(l.Problem, "keychain"):
		return check{Name: "keychain", Status: statusFail, Detail: l.Problem, code: "config_unverifiable"}
	}
	return check{Name: "keychain", Status: statusOK, Detail: "the OS keychain is reachable"}
}

func checkConfig(l config.Loaded, s config.Store) check {
	switch l.State {
	case config.StateVerified:
		return check{Name: "config", Status: statusOK, Detail: fmt.Sprintf(
			"%s: signature verified (revision %d, key %s)", s.ConfigPath(), l.Config.Revision, l.KeyFingerprint)}
	case config.StateFirstRun:
		return check{Name: "config", Status: statusWarn, Detail: "no config saved yet; defaults apply (run `h1ctl config`)"}
	case config.StateNoKeychain:
		return check{Name: "config", Status: statusWarn, Detail: "no config; defaults apply in read-only mode"}
	case config.StateTampered:
		return check{Name: "config", Status: statusFail, code: "config_tampered",
			Detail: l.Problem + "; every tool is blocked until you reset or re-sign it with `h1ctl config`"}
	}
	return check{Name: "config", Status: statusFail, code: "config_unverifiable", Detail: l.Problem}
}

func (a *app) checkPermissions() check {
	var issues []string
	for _, p := range []string{a.store.Dir, a.store.ConfigPath(), a.store.AuditPath()} {
		ok, detail, err := config.CheckPrivate(p)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			continue
		case err != nil:
			issues = append(issues, fmt.Sprintf("%s: %v", p, err))
		case !ok:
			issues = append(issues, p+": "+detail)
		}
	}
	if len(issues) == 0 {
		return check{Name: "permissions", Status: statusOK, Detail: "config directory and files are owner-only"}
	}
	return check{Name: "permissions", Status: statusWarn, Detail: strings.Join(issues, "; ")}
}

func (a *app) checkAudit() check {
	res, err := a.log.Verify()
	switch {
	case err != nil:
		return check{Name: "audit", Status: statusFail, code: codeAuditUnavailable, Detail: err.Error()}
	case !res.OK:
		return check{Name: "audit", Status: statusFail, code: codeAuditBroken,
			Detail: fmt.Sprintf("hash chain broken at line %d: %s", res.BrokenAt, res.Problem)}
	}
	return check{Name: "audit", Status: statusOK, Detail: fmt.Sprintf("hash chain verified (%d entries)", res.Entries)}
}

func (a *app) checkCredentials(l config.Loaded, c creds) check {
	switch {
	case c.err != nil && !config.IsUnavailable(c.err):
		return check{Name: "credentials", Status: statusFail, code: codeAuthRequired, Detail: c.err.Error()}
	case c.err != nil && l.State != config.StateNoKeychain:
		return check{Name: "credentials", Status: statusWarn, Detail: "could not read credentials from keychain: " + c.err.Error()}
	case c.source == config.SourceEnv:
		return check{Name: "credentials", Status: statusWarn,
			Detail: "using " + config.EnvUsername + "/" + config.EnvToken + " (" + c.creds.Username + "); read-only mode is forced"}
	case c.source == config.SourceKeychain:
		return check{Name: "credentials", Status: statusOK, Detail: "logged in as " + c.creds.Username + " (keychain)"}
	}
	return check{Name: "credentials", Status: statusWarn, Detail: "not logged in (run `h1ctl auth login`)"}
}

func (a *app) checkAPI(l config.Loaded, c creds) check {
	if l.State.FailsClosed() {
		return check{Name: "api", Status: statusWarn, Detail: "skipped: config failed verification"}
	}
	if c.source == config.SourceNone {
		return check{Name: "api", Status: statusWarn, Detail: "skipped: no credentials"}
	}
	cfg := config.Default()
	if l.State == config.StateVerified {
		cfg = l.Config
	}
	cl, f := a.client(c, cfg)
	if f != nil {
		return check{Name: "api", Status: statusFail, code: f.code, Detail: f.message}
	}
	if err := cl.Ping(a.ctx); err != nil {
		f := asFailure(err)
		detail := f.message
		if f.hint != "" {
			detail += ". " + f.hint
		}
		return check{Name: "api", Status: statusFail, code: f.code, Detail: detail}
	}
	return check{Name: "api", Status: statusOK, Detail: "authenticated request to https://api.hackerone.com succeeded"}
}
