package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Aero123421/h1ctl/internal/audit"
	"github.com/Aero123421/h1ctl/internal/config"
	"github.com/Aero123421/h1ctl/internal/h1api"
	"github.com/Aero123421/h1ctl/internal/policy"
	"github.com/Aero123421/h1ctl/internal/sanitize"
	"github.com/Aero123421/h1ctl/internal/tools"
	"github.com/Aero123421/h1ctl/internal/tty"
)

// maxAttachmentBytes bounds uploads (shared with policy.MaxAttachmentBytes).
const maxAttachmentBytes = policy.MaxAttachmentBytes

// runGroup dispatches "h1ctl <group> <action> ...".
func (a *app) runGroup(group string, args []string) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		a.printGroupHelp(a.env.Stdout, group)
		return ExitOK
	}
	t, ok := tools.LookupCLI(group, args[0])
	if !ok {
		return a.fail("", usage("unknown command %q", group+" "+args[0]).
			withHint("Run `h1ctl "+group+" --help` to list its commands."), nil)
	}
	return a.runTool(t, args[1:])
}

// call is the state of one tool invocation as it moves through the pipeline.
type call struct {
	inv      *invocation
	loaded   config.Loaded
	creds    creds
	in       policy.Input
	decision policy.Decision
	// target is the call's resolved target; nil until something resolves it.
	target *target
	client *h1api.Client
	entry  audit.Entry
}

// runTool is the pipeline: parse -> load/verify config -> policy (Precheck,
// gather facts, Evaluate) -> dry run | prompt | approval_required ->
// execute -> sanitize -> flatten/project -> audit -> envelope + exit code.
func (a *app) runTool(t tools.Tool, argv []string) int {
	id := string(t.ID)
	inv, err := parseToolArgs(t, argv)
	if errors.Is(err, errHelp) {
		a.printToolHelp(a.env.Stdout, t)
		return ExitOK
	}
	if err != nil {
		f := asFailure(err)
		out, code := a.failBytes(id, f)
		a.record(audit.Entry{Tool: id, Decision: audit.DecisionNone, Reason: f.code, Outcome: audit.OutcomeError,
			ExitCode: code, InputHash: audit.Digest([]byte(fmt.Sprint(argv)))}, out)
		return code
	}

	c := &call{inv: inv, loaded: a.store.Load(), creds: a.credentials()}
	if c.loaded.State == config.StateFirstRun {
		// Tie the keychain to this config directory on first use, so a
		// later run pointed elsewhere (HOME, XDG_CONFIG_HOME) fails closed.
		if err := a.store.Bind(); err != nil {
			fmt.Fprintf(a.env.Stderr, "h1ctl: warning: could not bind the config directory in the keychain: %s\n", cleanText(err.Error()))
		} else {
			c.loaded = a.store.Load()
		}
	}
	c.entry = audit.Entry{Tool: id, Program: inv.program, InputHash: inputDigest(inv, "")}
	force, reason := forcedReadOnly(c.loaded, c.creds)
	c.in = policy.Input{
		Tool: t, State: c.loaded.State, StateProblem: c.loaded.Problem, Config: c.loaded.Config,
		ForceReadOnly: force, ForceReason: reason,
	}

	// Steps 1-5 need no I/O; a denial here never touches the network or
	// the --file request body.
	if c.decision = policy.Precheck(c.in); c.decision.Denied() {
		return a.denyOrReport(c)
	}
	// Step 8 needs only the audit log, so a tool at its hourly cap is denied
	// before --file is read or gatherFacts looks anything up.
	n, err := a.log.CountSince(id, a.env.Now().Add(-time.Hour))
	if err != nil {
		f := fail(codeAuditUnavailable, "cannot read the audit log to enforce the hourly limit: %v", err)
		return a.abort(c, f, audit.DecisionNone)
	}
	c.in.CallsLastHour = n
	if n >= t.HourlyCap() {
		c.decision = policy.RateCapDenial(t)
		return a.denyOrReport(c)
	}
	if t.Body != nil {
		if err := inv.readBody(a.env.Stdin, a.env.Cwd); err != nil {
			return a.abort(c, asFailure(err), audit.DecisionNone)
		}
		// The body can name the program (team_handle) and is part of the
		// input digest.
		c.entry.Program, c.entry.InputHash = inv.program, inputDigest(inv, "")
	}
	f := a.gatherFacts(c)
	// The attachment fact holds the file and directories it opened; release
	// them however the call ends.
	defer c.in.Attachment.Close()
	if f != nil {
		if f.code == string(policy.CodeRateLimited) || f.code == string(policy.CodeProgramUnresolved) {
			return a.abortAs(c, f, audit.DecisionDeny, audit.OutcomeBlocked)
		}
		return a.abort(c, f, audit.DecisionNone)
	}
	if att := c.in.Attachment; att != nil && att.SHA256 != "" {
		c.entry.InputHash = inputDigest(inv, att.SHA256)
	}
	if c.decision = policy.Evaluate(c.in); c.decision.Denied() || inv.dryRun {
		return a.denyOrReport(c)
	}
	// Never ask a human to approve a call that cannot run.
	if c.client == nil {
		cl, f := a.client(c.creds, c.loaded.Config)
		if f != nil {
			return a.abort(c, f, audit.DecisionNone)
		}
		c.client = cl
	}
	decision := audit.DecisionAllow
	if c.decision.Verdict == policy.Ask {
		approved, f := a.approve(c)
		switch {
		case f != nil && f.code == codeApprovalRequired:
			return a.abortAs(c, f, audit.DecisionApprovalRequired, audit.OutcomeBlocked)
		case f != nil && f.code == codeCancelled:
			return a.abortAs(c, f, audit.DecisionCancelled, audit.OutcomeCancelled)
		case f != nil: // the target of a submission call could not be verified
			if f.code == string(policy.CodeProgramUnresolved) || f.code == string(policy.CodeRateLimited) {
				return a.abortAs(c, f, audit.DecisionDeny, audit.OutcomeBlocked)
			}
			return a.abort(c, f, audit.DecisionNone)
		case !approved:
			f := fail(codeCancelled, "the user declined to run %s", id)
			return a.abortAs(c, f, audit.DecisionCancelled, audit.OutcomeCancelled)
		}
		decision = audit.DecisionApproved
		// Re-verify the signed config after waiting for human input so a kill
		// switch or permission change saved during approval takes effect before
		// anything is sent.
		if f, denied := a.recheckConfig(c); f != nil {
			if denied {
				return a.deny(c)
			}
			return a.abortAs(c, f, audit.DecisionCancelled, audit.OutcomeCancelled)
		}
	}
	return a.execute(c, decision)
}

// gatherFacts collects what steps 6 and 7 need: the target program (reading
// the report or intent when the allowlist applies) and the attachment, opened
// inside its allowed directory.
func (a *app) gatherFacts(c *call) *failure {
	t, cfg := c.inv.tool, c.loaded.Config
	if policy.NeedsProgram(t, cfg) {
		if t.Scope == tools.ScopeResource {
			cl, f := a.client(c.creds, cfg)
			if f != nil {
				return f
			}
			c.client = cl
		}
		tg, err := a.resolveTarget(c.client, c.inv)
		// A failed lookup leaves the program unknown, so step 6 denies.
		var failed *lookupError
		switch {
		case errors.As(err, &failed):
			tg = target{problem: failed.problem}
		case err != nil:
			return asFailure(err)
		}
		c.target = &tg
		looked := t.Scope == tools.ScopeResource
		c.in.Program = policy.ProgramFact{Handle: tg.program, Problem: tg.problem, Looked: looked}
		// The audit log is readable by the agent (h1ctl audit), so a program
		// learned by looking up the target is recorded only if allowlisted.
		if tg.program != "" && (!looked || cfg.Allows(tg.program)) {
			c.entry.Program = tg.program
		}
	}
	if policy.NeedsAttachment(t) {
		c.in.Attachment = policy.GatherAttachment(c.inv.attach, cfg.Constraints.AllowedAttachDirs, a.env.Cwd)
	}
	return nil
}

// denyOrReport ends a call the policy denied, or any --dry-run call: a dry
// run always reports the verdict instead of failing.
func (a *app) denyOrReport(c *call) int {
	if c.inv.dryRun {
		return a.dryRun(c)
	}
	return a.deny(c)
}

// deny emits a policy denial.
func (a *app) deny(c *call) int {
	f := fail(string(c.decision.Code), "%s", c.decision.Message)
	switch c.decision.Code {
	case policy.CodeConfigTampered, policy.CodeConfigUnverifiable, policy.CodeKillSwitch,
		policy.CodePolicyDeny, policy.CodeReadOnlyMode, policy.CodeProgramNotAllowed:
		f.hint = "Only the user can change this, in `h1ctl config`. Do not try to work around it."
	case policy.CodeRateLimited:
		f.hint = rateLimitHint
	}
	return a.abortAs(c, f, audit.DecisionDeny, audit.OutcomeBlocked)
}

// rateLimitHint answers every denial by one of h1ctl's own limits.
const rateLimitHint = "Wait before retrying; the limit protects against runaway loops."

// abort emits a failure that stopped the call before the policy decided.
func (a *app) abort(c *call, f *failure, decision audit.Decision) int {
	return a.abortAs(c, f, decision, audit.OutcomeError)
}

// abortAs emits f and records the call with the given decision and outcome.
func (a *app) abortAs(c *call, f *failure, decision audit.Decision, outcome audit.Outcome) int {
	out, code := a.failBytes(string(c.inv.tool.ID), f)
	c.entry.Decision, c.entry.Reason, c.entry.Outcome, c.entry.ExitCode = decision, f.code, outcome, code
	a.record(c.entry, out)
	return code
}

// approve asks the human, or fails with approval_required when no human
// can be asked. A submission prompt must show where the call goes, so its
// target is verified first and any failure to do so ends the call before
// anyone is asked.
func (a *app) approve(c *call) (bool, *failure) {
	t := c.inv.tool
	if !a.env.Interactive || a.env.OpenTerminal == nil {
		return false, &failure{
			code:    codeApprovalRequired,
			message: c.decision.Message,
			hint:    policy.ApprovalHint(t, c.inv.args),
		}
	}
	if t.Submission() {
		if f := a.verifyTarget(c); f != nil {
			return false, f
		}
	}
	term, err := a.env.OpenTerminal()
	if err != nil {
		return false, &failure{code: codeApprovalRequired, message: c.decision.Message + " (no terminal: " + err.Error() + ")",
			hint: policy.ApprovalHint(t, c.inv.args)}
	}
	defer term.Close()

	var tg target
	if c.target != nil {
		tg = *c.target
	}
	program := tg.program
	switch {
	case program == "" && tg.programID != "":
		program = "program_id:" + tg.programID
	case program == "":
		program = c.inv.program
	}
	var upload string
	if att := c.in.Attachment; att != nil {
		upload = fmt.Sprintf("%s (%d bytes)", att.Path, att.Size)
	}
	ok, err := tty.Approve(term, tty.Prompt{
		Tool: t, Account: c.creds.creds.Username, Program: program, Title: tg.title, State: tg.state, Severity: tg.severity,
		Summary: c.inv.summary(), Detail: c.detail(), Upload: upload, Lang: string(c.loaded.Config.Display.Language),
	}, a.env.Sleep)
	if err != nil {
		return false, fail(codeCancelled, "the approval prompt failed: %v", err)
	}
	return ok, nil
}

// verifyTarget resolves the target of a submission call, unless the
// allowlist already did. For reports.create and listed-program mode it fails
// closed unless the target names a program. For intents.submit in ProgramsAll
// mode, HackerOne's live GET /v1/hackers/report_intents/{id} does not return
// a program relationship; once the lookup succeeds and matches the intent ID,
// the approval prompt proceeds with an explicit unknown-program warning.
func (a *app) verifyTarget(c *call) *failure {
	if c.target == nil {
		tg, err := a.resolveTarget(c.client, c.inv)
		if err != nil {
			return asFailure(err)
		}
		c.target = &tg
	}
	if c.target.program != "" && c.entry.Program == "" &&
		(c.loaded.Config.Programs.Mode == config.ProgramsAll || c.loaded.Config.Allows(c.target.program)) {
		c.entry.Program = c.target.program
	}
	if c.target.program == "" && c.target.programID == "" {
		if c.loaded.Config.Programs.Mode == config.ProgramsAll &&
			c.inv.tool.ID == "intents.submit" && c.target.verified {
			return nil
		}
		return fail(string(policy.CodeProgramUnresolved),
			"%s must show the human which program it goes to, but %s", c.inv.tool.ID, c.target.problem)
	}
	return nil
}

// dryRun reports the verdict, the engine step that decided it and a
// sanitized request preview. It never prompts and never sends the request.
func (a *app) dryRun(c *call) int {
	t := c.inv.tool
	preview, err := h1api.PreviewCall(c.request())
	if err != nil {
		return a.abort(c, asFailure(err), audit.DecisionNone)
	}
	sanitizedReq := sanitize.Value(previewValue(preview), a.sanitizeOpts(c.loaded.Config))
	data := map[string]any{
		"dry_run":    true,
		"decision":   c.decision.Verdict.String(),
		"reason":     string(c.decision.Code),
		"step":       int(c.decision.Step),
		"message":    cleanText(c.decision.Message),
		"submission": t.Submission(),
		"request":    sanitizedReq,
	}
	// A program learned by looking up the target is shown only when it is
	// allowlisted; otherwise a dry run would reveal which program a report
	// the caller may not see belongs to.
	if p := c.in.Program.Handle; p != "" && (!c.in.Program.Looked || c.loaded.Config.Allows(p)) {
		data["program"] = p
	} else if c.inv.program != "" {
		data["program"] = c.inv.program
	}
	decision := audit.DecisionAllow
	switch c.decision.Verdict {
	case policy.Deny:
		decision = audit.DecisionDeny
	case policy.Ask:
		decision = audit.DecisionApprovalRequired
		data["approval"] = "the user must approve this call in an interactive terminal"
		data["hint"] = cleanText(policy.ApprovalHint(t, c.inv.args))
	}
	untrusted := false
	pfTruncated := false
	if pf, pfUntrusted := a.dryRunPreflight(c); pf != nil {
		pfOpts := a.sanitizeOpts(c.loaded.Config)
		pfOpts.SingleLine = true
		if pfOpts.MaxFieldLength <= 0 || pfOpts.MaxFieldLength > 2000 {
			pfOpts.MaxFieldLength = 2000
		}
		sanitizedPF := sanitize.Value(pf, pfOpts)
		data["preflight"] = sanitizedPF
		untrusted = pfUntrusted
		pfTruncated = sanitize.HasTruncated(sanitizedPF)
	}
	out := a.ok(string(t.ID), data, nil, newMeta(untrusted, sanitize.HasTruncated(sanitizedReq) || pfTruncated))
	c.entry.Decision, c.entry.Reason, c.entry.Outcome, c.entry.ExitCode = decision, string(c.decision.Code), audit.OutcomeDryRun, ExitOK
	a.record(c.entry, out)
	return ExitOK
}

// maxPreflightJobNames caps how many failed Assistant job names a preflight
// warning lists so an adversarial response cannot inflate the output.
const maxPreflightJobNames = 20

// closedSubmissionState reports whether a HackerOne submission_state value is
// a known closed state, returning the canonical ASCII literal. Both "open" and
// "api_only" accept API submissions.
func closedSubmissionState(state string) (string, bool) {
	switch state {
	case "disabled":
		return "disabled", true
	case "paused":
		return "paused", true
	default:
		return "", false
	}
}

// dryRunPreflight performs optional, strictly read-only server checks during
// --dry-run for submission and draft-creation tools so callers learn about
// paused/disabled programs or failing Report Assistant jobs before executing.
// It never runs on denied calls and never reads any resource whose GET tool is
// not already set to allow in the signed config.
func (a *app) dryRunPreflight(c *call) (map[string]any, bool) {
	t := c.inv.tool
	if c.decision.Denied() {
		return nil, false
	}
	if t.ID != "reports.create" && t.ID != "intents.create" && t.ID != "intents.submit" {
		return nil, false
	}
	if c.client == nil {
		cl, f := a.client(c.creds, c.loaded.Config)
		if f != nil {
			return map[string]any{"checked": false, "reason": cleanText(f.message)}, false
		}
		c.client = cl
	}
	programsGet, _ := tools.Lookup("programs.get")
	programsList, _ := tools.Lookup("programs.list")
	allowProgramsGet := c.loaded.Config.Permission(programsGet) == tools.Allow
	allowProgramsList := c.loaded.Config.Permission(programsList) == tools.Allow

	var (
		warnings  []string
		notes     []string
		untrusted bool
		pf        = map[string]any{"checked": true}
	)
	// checkProgram checks submission_state for handle. When primary is true
	// (reports.create / intents.create), a transport/budget failure marks the
	// whole preflight unchecked; when primary is false (secondary program check
	// after intents.get already succeeded), it records a note without wiping
	// the intent check results.
	checkProgram := func(handle string, primary bool) {
		if handle == "" || !allowProgramsGet {
			return
		}
		state, err := a.programSubmissionState(c.client, handle)
		if err != nil {
			var apiErr *h1api.APIError
			if errors.As(err, &apiErr) && (apiErr.Kind == h1api.KindNotFound || apiErr.Kind == h1api.KindForbidden) {
				warnings = append(warnings, fmt.Sprintf("program %q was not found or is not accessible with your credentials", handle))
				return
			}
			if primary {
				pf["checked"] = false
				pf["reason"] = cleanText(err.Error())
			} else {
				notes = append(notes, fmt.Sprintf("could not check program %q submission_state: %s", handle, cleanText(err.Error())))
			}
			return
		}
		untrusted = true
		if state != "" {
			pf["submission_state"] = state
			if state != "open" && state != "api_only" {
				warnings = append(warnings, fmt.Sprintf("program %q is not open for submissions (submission_state: %s)", handle, state))
			}
		}
	}

	switch t.ID {
	case "reports.create", "intents.create":
		if !allowProgramsGet {
			return map[string]any{"checked": false, "reason": "programs.get is not allowed"}, false
		}
		checkProgram(c.inv.program, true)
		if t.ID == "reports.create" {
			notes = append(notes, "HackerOne Hacker API does not support custom fields or attachments on reports.create; if this program requires custom fields, draft with intents and submit via the web UI.")
		}
	case "intents.submit":
		intentsGet, _ := tools.Lookup("intents.get")
		if c.loaded.Config.Permission(intentsGet) != tools.Allow {
			return map[string]any{"checked": false, "reason": "intents.get is not allowed (allow intents.get to preflight intent readiness)"}, false
		}
		tg := c.target
		var intentProgramID string
		if tg == nil {
			// Fetch ONLY intents.get directly; never invoke programs.list unless
			// both programs.get and programs.list are explicitly allowed.
			res, err := a.lookup(c.client, h1api.Call{Tool: intentsGet, Path: map[string]string{"id": c.inv.path["id"]}})
			if err != nil {
				var apiErr *h1api.APIError
				if errors.As(err, &apiErr) && (apiErr.Kind == h1api.KindNotFound || apiErr.Kind == h1api.KindForbidden) {
					warnings = append(warnings, fmt.Sprintf("report intent %s was not found or is not accessible", c.inv.path["id"]))
				} else {
					return map[string]any{"checked": false, "reason": cleanText(err.Error())}, false
				}
			} else {
				flat, _ := h1api.Flatten(res.Data).(map[string]any)
				if flat == nil || idString(flat["id"]) != c.inv.path["id"] {
					warnings = append(warnings, fmt.Sprintf("HackerOne returned an empty or mismatched response for report intent %s", c.inv.path["id"]))
				} else {
					hasFailing, failedJobs := intentJobFailures(flat)
					resolved := target{
						program:        handleOf(flat),
						title:          rawString(flat["title"]),
						state:          rawString(flat["state"]),
						severity:       severityOf(flat),
						verified:       rawString(flat["title"]) != "" || rawString(flat["state"]) != "",
						hasFailingJobs: hasFailing,
						failedJobs:     failedJobs,
						detail:         intentDetail(flat),
					}
					if resolved.program == "" {
						intentProgramID = programIDOf(flat)
					}
					c.target = &resolved
					tg = c.target
				}
			}
		}
		if tg != nil {
			untrusted = true
			if !tg.verified {
				if tg.problem != "" {
					warnings = append(warnings, tg.problem)
				} else {
					warnings = append(warnings, fmt.Sprintf("report intent %s has no title or state; submission verification may fail", c.inv.path["id"]))
				}
			}
			if tg.state != "" {
				pf["intent_state"] = tg.state
				if tg.state != "ready_to_submit" {
					warnings = append(warnings, fmt.Sprintf("report intent state is %q (expected \"ready_to_submit\")", tg.state))
				}
			}
			if tg.hasFailingJobs {
				if len(tg.failedJobs) > 0 {
					shown := tg.failedJobs
					extra := 0
					if len(shown) > maxPreflightJobNames {
						extra = len(shown) - maxPreflightJobNames
						shown = shown[:maxPreflightJobNames]
					}
					msg := fmt.Sprintf("report intent has failing Assistant jobs: %s", strings.Join(shown, ", "))
					if extra > 0 {
						msg += fmt.Sprintf(" (and %d more)", extra)
					}
					warnings = append(warnings, msg)
				} else {
					warnings = append(warnings, "report intent has failing Assistant jobs (has_failing_jobs: true)")
				}
			}
			progHandle := tg.program
			if progHandle == "" && tools.ValidID(intentProgramID) && allowProgramsGet && allowProgramsList {
				h, _, perr := a.programHandle(c.client, intentProgramID)
				if perr != nil {
					notes = append(notes, fmt.Sprintf("could not resolve program handle for submission_state check: %s", cleanText(perr.Error())))
				} else {
					progHandle = h
				}
			}
			if progHandle != "" && (c.loaded.Config.Programs.Mode == config.ProgramsAll || c.loaded.Config.Allows(progHandle)) {
				checkProgram(progHandle, false)
			}
		}
	}
	if len(warnings) > 0 {
		pf["warnings"] = toAnySlice(warnings)
	}
	if len(notes) > 0 {
		pf["notes"] = toAnySlice(notes)
	}
	return pf, untrusted
}

func toAnySlice(ss []string) []any {
	out := make([]any, len(ss))
	for i, s := range ss {
		out[i] = s
	}
	return out
}

// recheckConfig reloads and verifies the signed config to ensure a kill switch,
// tamper, signing-key rotation, or policy change saved while waiting (approval,
// rate-limit sleep, pagination) stops any unsent request. When denied is true,
// c.decision holds the new policy denial. When still allowed, c.loaded and c.in
// are updated to the fresh config so downstream guards and sanitization use it.
func (a *app) recheckConfig(c *call) (*failure, bool) {
	fresh := a.store.Load()
	forced, forceReason := forcedReadOnly(fresh, c.creds)
	if fresh.State == c.loaded.State &&
		fresh.Config.Revision == c.loaded.Config.Revision &&
		fresh.Config.Mode == c.loaded.Config.Mode &&
		fresh.KeyFingerprint == c.loaded.KeyFingerprint &&
		forced == c.in.ForceReadOnly {
		return nil, false
	}
	in := c.in
	in.State = fresh.State
	in.StateProblem = fresh.Problem
	in.Config = fresh.Config
	in.ForceReadOnly = forced
	in.ForceReason = forceReason
	d := policy.Evaluate(in)
	if d.Denied() {
		c.decision = d
		return fail(string(d.Code), "%s", d.Message), true
	}
	if policy.NeedsAttachment(c.inv.tool) &&
		!slices.Equal(c.loaded.Config.Constraints.AllowedAttachDirs, fresh.Config.Constraints.AllowedAttachDirs) {
		return fail(codeCancelled, "allowed attachment directories changed while the call was pending; re-run the command"), false
	}
	if c.loaded.Config.Network.ProxyURL != fresh.Config.Network.ProxyURL {
		return fail(codeCancelled, "proxy configuration changed while the call was pending; re-run the command"), false
	}
	if c.decision.Verdict == policy.Ask || d.Verdict == policy.Ask {
		return fail(codeCancelled, "configuration changed while the call was pending (revision %d -> %d); re-run the command",
			c.loaded.Config.Revision, fresh.Config.Revision), false
	}
	c.loaded = fresh
	c.in = in
	return nil, false
}

type recheckDeniedError struct {
	f      *failure
	denied bool
}

func (e *recheckDeniedError) Error() string { return e.f.Error() }

func previewValue(p h1api.Preview) any {
	raw, err := json.Marshal(p)
	if err != nil {
		return nil
	}
	var v any
	_ = json.Unmarshal(raw, &v)
	return v
}

// execute performs the API call and emits the sanitized result.
func (a *app) execute(c *call, decision audit.Decision) int {
	t := c.inv.tool
	c.entry.Decision = decision
	hc := c.request()
	if hc.Upload != nil {
		var cleanup func()
		var f *failure
		if hc.Upload.Content, hc.Upload.Size, cleanup, f = uploadContent(c.in.Attachment); f != nil {
			return a.abortAs(c, f, decision, audit.OutcomeError)
		}
		defer cleanup()
	}
	// Re-verify the signed config before reserving an hourly-cap slot so a kill
	// switch or policy change caught before attempt 1 does not write a spurious
	// OutcomeStarted entry or burn the hourly cap.
	if f, denied := a.recheckConfig(c); f != nil {
		if denied {
			return a.deny(c)
		}
		return a.abortAs(c, f, audit.DecisionCancelled, audit.OutcomeCancelled)
	}
	// C01: Under programs.mode=listed, verify unlisted handle-scoped PublicRead
	// targets (scopes.list, scopes.exclusions, weaknesses.list) are public_mode
	// before executing so private-program scopes/weaknesses cannot bypass the
	// allowlist.
	if c.loaded.Config.Programs.Mode != config.ProgramsAll {
		if f := a.checkPublicHandleAccess(c); f != nil {
			return a.abortAs(c, f, audit.DecisionDeny, audit.OutcomeBlocked)
		}
	}
	// Re-verify the signed config right before every HTTP attempt (initial
	// request, 429 retry, and subsequent pagination pages).
	hc.BeforeRequest = func(ctx context.Context) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if f, denied := a.recheckConfig(c); f != nil {
			return &recheckDeniedError{f: f, denied: denied}
		}
		return nil
	}
	// Record the start of the call before anything is sent. The audit log
	// re-checks the hourly cap under its exclusive lock, so parallel
	// invocations cannot all slip past step 8, and a call that cannot be
	// audited is not made.
	start := c.entry
	start.Outcome = audit.OutcomeStarted
	if _, err := a.log.Reserve(start, a.env.Now().Add(-time.Hour), t.HourlyCap()); err != nil {
		if errors.Is(err, audit.ErrLimitReached) {
			c.decision = policy.RateCapDenial(t)
			return a.deny(c)
		}
		return a.abortAs(c, fail(codeAuditUnavailable, "the call was not sent because it could not be recorded in the audit log: %v", err),
			decision, audit.OutcomeError)
	}
	var (
		res h1api.Result
		err error
	)
	// Reuse the already-verified GET response for resource-scoped read tools
	// (reports.get, intents.get) so the allowlist check and returned payload
	// always apply to the exact same response (preventing transfer TOCTOU and
	// avoiding a redundant HTTP round trip).
	if t.ReadOnly() && t.Scope == tools.ScopeResource && c.target != nil && c.target.fetched != nil {
		res = *c.target.fetched
	} else {
		res, err = c.client.Execute(a.ctx, hc)
	}
	if err != nil {
		var rerr *recheckDeniedError
		if errors.As(err, &rerr) {
			if rerr.denied {
				return a.deny(c)
			}
			return a.abortAs(c, rerr.f, audit.DecisionCancelled, audit.OutcomeCancelled)
		}
		f := asFailure(err)
		a.enrichForbiddenHint(c, err, f)
		return a.abortAs(c, f, decision, audit.OutcomeError)
	}
	// C01: When programs.mode != all, protect private (non-public_mode)
	// programs on programs.get and programs.list against allowlist bypass.
	if c.loaded.Config.Programs.Mode != config.ProgramsAll {
		if f := a.enforcePrivateProgramGuard(c, &res); f != nil {
			return a.abortAs(c, f, audit.DecisionDeny, audit.OutcomeBlocked)
		}
	}
	raw := res.Data
	redactedAny := false
	if !c.inv.includeSignedURLs {
		raw, redactedAny = redactSignedURLs(raw, t.MayHaveSignedURLs)
	}
	opts := a.sanitizeOpts(c.loaded.Config)
	opts.FieldOffset = c.inv.fieldOffset
	data := sanitize.Value(raw, opts)
	data = h1api.Project(h1api.Flatten(data), c.inv.fields)
	var page *h1api.PageInfo
	if t.Paginated {
		page = res.Page
	}
	m := newMeta(t.Untrusted, sanitize.HasTruncated(data))
	if redactedAny && hasRedactedSignedURL(data, t.MayHaveSignedURLs) {
		m.SignedURLsRedacted = true
	}
	out := a.ok(string(t.ID), data, page, m)
	c.entry.Outcome, c.entry.ExitCode = audit.OutcomeOK, ExitOK
	a.record(c.entry, out)
	return ExitOK
}

func privateProgramDenial(handle string) *failure {
	return fail(string(policy.CodeProgramNotAllowed),
		"program %q is not publicly accessible and is not on the h1ctl program allowlist", handle).
		withHint("Only the user can change this, in `h1ctl config`. Do not try to work around it.")
}

// checkPublicHandleAccess ensures that under programs.mode=listed, handle-scoped
// PublicRead sibling tools (scopes.list, scopes.exclusions, weaknesses.list)
// targeting an unlisted handle only run if programs.get confirms state ==
// "public_mode"; any error, missing state, or non-public state fails closed
// with a generic denial so neither existence nor private state leaks.
func (a *app) checkPublicHandleAccess(c *call) *failure {
	switch c.inv.tool.ID {
	case "scopes.list", "scopes.exclusions", "weaknesses.list":
	default:
		return nil
	}
	handle := c.inv.program
	if handle == "" || c.loaded.Config.Allows(handle) {
		return nil
	}
	programsGet, _ := tools.Lookup("programs.get")
	if c.loaded.Config.Permission(programsGet) != tools.Allow {
		return privateProgramDenial(handle)
	}
	res, err := a.lookup(c.client, h1api.Call{Tool: programsGet, Path: map[string]string{"handle": handle}})
	if err != nil {
		return privateProgramDenial(handle)
	}
	flat, _ := h1api.Flatten(res.Data).(map[string]any)
	if flat == nil || rawString(flat["state"]) != "public_mode" {
		return privateProgramDenial(handle)
	}
	return nil
}

// enforcePrivateProgramGuard ensures that under programs.mode=listed, private
// or unknown-state programs (anything other than state == "public_mode") cannot
// leak through PublicRead program endpoints when they are not on the allowlist.
// It fails closed on missing/empty state or unexpected payloads and avoids
// revealing remote handle/state values in denial messages.
func (a *app) enforcePrivateProgramGuard(c *call, res *h1api.Result) *failure {
	switch c.inv.tool.ID {
	case "programs.get":
		if c.loaded.Config.Allows(c.inv.program) {
			return nil
		}
		flat, _ := h1api.Flatten(res.Data).(map[string]any)
		if flat == nil || rawString(flat["state"]) != "public_mode" {
			return privateProgramDenial(c.inv.program)
		}
	case "programs.list":
		items, ok := res.Data.([]any)
		if !ok {
			return nil
		}
		filtered := make([]any, 0, len(items))
		for _, item := range items {
			flat, _ := h1api.Flatten(item).(map[string]any)
			if flat == nil {
				continue
			}
			state := rawString(flat["state"])
			handle := rawString(flat["handle"])
			if state != "public_mode" && !c.loaded.Config.Allows(handle) {
				continue
			}
			filtered = append(filtered, item)
		}
		res.Data = filtered
		if res.Page != nil && res.Page.Items > 0 {
			res.Page.Items = len(filtered)
		}
	}
	return nil
}

// enrichForbiddenHint checks a program's submission_state on write-tool 403
// responses when programs.get is allowed, replacing a generic permission hint
// with a trusted plain-ASCII hint for known closed states ("disabled", "paused").
// Raw remote text is never interpolated into error.hint.
func (a *app) enrichForbiddenHint(c *call, err error, f *failure) {
	if c.inv.tool.ReadOnly() || c.client == nil {
		return
	}
	var apiErr *h1api.APIError
	if !errors.As(err, &apiErr) || apiErr.Kind != h1api.KindForbidden {
		return
	}
	handle := c.entry.Program
	if handle == "" {
		handle = c.inv.program
	}
	if handle == "" {
		return
	}
	if c.loaded.Config.Programs.Mode != config.ProgramsAll && !c.loaded.Config.Allows(handle) {
		return
	}
	programsGet, _ := tools.Lookup("programs.get")
	if c.loaded.Config.Permission(programsGet) != tools.Allow {
		return
	}
	state, lerr := a.programSubmissionState(c.client, handle)
	if lerr != nil {
		return
	}
	closed, ok := closedSubmissionState(state)
	if !ok {
		return
	}
	f.hint = fmt.Sprintf("Program %q is not currently accepting submissions (submission_state: %s).", handle, closed)
}

// request assembles the API call. An upload the policy did not deny is
// described by the name and size gathered for step 7 but carries no content,
// which is all a dry-run preview shows; execute adds the content. A denied
// or missing file is left out, so a preview shows only the method and URL.
func (c *call) request() h1api.Call {
	inv := c.inv
	hc := h1api.Call{Tool: inv.tool, Path: inv.path, Query: inv.query, Body: inv.body, Page: inv.page}
	if att := c.in.Attachment; att != nil && att.File() != nil && !c.decision.Denied() {
		hc.Upload = &h1api.Upload{FileName: filepath.Base(att.Path), Size: att.Size,
			ContentType: mime.TypeByExtension(filepath.Ext(att.Path))}
	}
	return hc
}

// uploadContent copies the file opened inside its pinned allowed directory
// into an immutable private snapshot while verifying its size and SHA-256
// match what the policy check (and approval prompt) saw. Returning the
// snapshot ensures that subsequent 429 retries or concurrent overwrites of the
// original inode can never alter the uploaded bytes.
func uploadContent(att *policy.AttachmentFact) (io.ReadSeeker, int64, func(), *failure) {
	reject := func(format string, args ...any) (io.ReadSeeker, int64, func(), *failure) {
		return nil, 0, nil, fail(string(policy.CodePathNotAllowed), "attachment rejected: "+format, args...)
	}
	f := att.File()
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return reject("%v", err)
	}
	fi, err := f.Stat()
	switch {
	case err != nil:
		return reject("%v", err)
	case !fi.Mode().IsRegular():
		return reject("%s is not a regular file", att.Path)
	case fi.Size() != att.Size:
		return reject("%s changed after it was checked (%d bytes, now %d)", att.Path, att.Size, fi.Size())
	case fi.Size() > maxAttachmentBytes:
		return reject("%s is larger than %d MiB", att.Path, maxAttachmentBytes>>20)
	}
	snap, cleanup, err := newPrivateSnapshot()
	if err != nil {
		return reject("creating upload snapshot: %v", err)
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(snap, h), io.LimitReader(f, maxAttachmentBytes+1))
	if err != nil {
		cleanup()
		return reject("%v", err)
	}
	if n != att.Size {
		cleanup()
		return reject("%s changed after it was checked (%d bytes, now %d)", att.Path, att.Size, n)
	}
	if att.SHA256 != "" && hex.EncodeToString(h.Sum(nil)) != att.SHA256 {
		cleanup()
		return reject("%s content changed after it was checked", att.Path)
	}
	if _, err := snap.Seek(0, io.SeekStart); err != nil {
		cleanup()
		return reject("%v", err)
	}
	return snap, n, cleanup, nil
}

func (a *app) sanitizeOpts(cfg config.Config) sanitize.Options {
	level := sanitize.Strict
	if cfg.Output.Sanitization == config.SanitizeStandard {
		level = sanitize.Standard
	}
	return sanitize.Options{Level: level, MaxFieldLength: cfg.Output.MaxFieldLength}
}

// inputDigest is the audit input_hash: a SHA-256 over the tool, its flags,
// the request body and any attachment digest, so identical calls can be
// correlated without storing what they contained.
func inputDigest(inv *invocation, attachSHA256 string) string {
	canonical, _ := json.Marshal(struct {
		Tool       string       `json:"tool"`
		Args       []policy.Arg `json:"args"`
		Body       string       `json:"body_sha256,omitempty"`
		Attachment string       `json:"attachment_sha256,omitempty"`
	}{Tool: string(inv.tool.ID), Args: inv.args, Body: digestOrEmpty(inv.body), Attachment: attachSHA256})
	return audit.Digest(canonical)
}

func digestOrEmpty(b []byte) string {
	if b == nil {
		return ""
	}
	return audit.Digest(b)
}

// detail renders the complete sanitized input for the prompt's paginated "v"
// view so the human can inspect every character of long bodies and fetched
// intents up to the very end before approving.
func (c *call) detail() string {
	inv := c.inv
	flags := map[string]any{}
	for _, a := range inv.args {
		if a.Bool {
			flags[a.Name] = true
		} else {
			flags[a.Name] = a.Value
		}
	}
	fieldOpts := sanitize.Options{Level: sanitize.Strict}
	v := map[string]any{"tool": string(inv.tool.ID), "flags": flags}
	if inv.attrs != nil {
		v["body"] = sanitize.Value(inv.attrs, fieldOpts)
	}
	if c.target != nil && c.target.detail != nil {
		v["fetched_intent"] = sanitize.Value(c.target.detail, fieldOpts)
	}
	out, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return ""
	}
	return string(out)
}
