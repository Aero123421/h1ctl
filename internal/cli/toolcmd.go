package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"path/filepath"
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
	out := a.ok(string(t.ID), data, nil, newMeta(false, sanitize.HasTruncated(sanitizedReq)))
	c.entry.Decision, c.entry.Reason, c.entry.Outcome, c.entry.ExitCode = decision, string(c.decision.Code), audit.OutcomeDryRun, ExitOK
	a.record(c.entry, out)
	return ExitOK
}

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
		var f *failure
		if hc.Upload.Content, hc.Upload.Size, f = uploadContent(c.in.Attachment); f != nil {
			return a.abortAs(c, f, decision, audit.OutcomeError)
		}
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
	res, err := c.client.Execute(a.ctx, hc)
	if err != nil {
		return a.abortAs(c, asFailure(err), decision, audit.OutcomeError)
	}
	data := sanitize.Value(res.Data, a.sanitizeOpts(c.loaded.Config))
	data = h1api.Project(h1api.Flatten(data), c.inv.fields)
	var page *h1api.PageInfo
	if t.Paginated {
		page = res.Page
	}
	out := a.ok(string(t.ID), data, page, newMeta(t.Untrusted, sanitize.HasTruncated(data)))
	c.entry.Outcome, c.entry.ExitCode = audit.OutcomeOK, ExitOK
	a.record(c.entry, out)
	return ExitOK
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

// uploadContent returns the file the policy check opened inside its pinned
// allowed directory, rewound, once it is still a regular file of the size the
// check saw (and the prompt showed) and within the size limit. The upload
// never re-opens the file by path, so a directory or link swapped in since
// the check cannot change what is sent, and a file that grew or shrank since
// is refused.
func uploadContent(att *policy.AttachmentFact) (io.ReadSeeker, int64, *failure) {
	reject := func(format string, args ...any) (io.ReadSeeker, int64, *failure) {
		return nil, 0, fail(string(policy.CodePathNotAllowed), "attachment rejected: "+format, args...)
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
	if att.SHA256 != "" {
		h := sha256.New()
		n, err := io.Copy(h, io.LimitReader(f, maxAttachmentBytes+1))
		if err != nil {
			return reject("%v", err)
		}
		if n != att.Size || hex.EncodeToString(h.Sum(nil)) != att.SHA256 {
			return reject("%s content changed after it was checked", att.Path)
		}
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return reject("%v", err)
		}
	}
	return f, fi.Size(), nil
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

// detail renders the full input for the prompt's "v" view, bounding individual
// string fields so one large field (e.g. "impact") cannot starve later keys
// (e.g. "vulnerability_information") before tty.Approve truncates the block.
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
	fieldOpts := sanitize.Options{Level: sanitize.Strict, MaxFieldLength: 4000}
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
