package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/Aero123421/h1ctl/internal/audit"
	"github.com/Aero123421/h1ctl/internal/h1api"
	"github.com/Aero123421/h1ctl/internal/policy"
	"github.com/Aero123421/h1ctl/internal/sanitize"
	"github.com/Aero123421/h1ctl/internal/tools"
)

// target is what a call acts on, as far as policy and prompts care.
type target struct {
	program string // normalized handle; "" when unknown
	// programID is the numeric ID of a program that HackerOne named only by
	// ID and that no program on the account's list has. Only the human-only
	// prompt shows it, as "program_id:<id>": it is never a handle, never
	// compared with the allowlist and never shown to the agent.
	programID string
	problem   string // why program is unknown
	title     string // sanitized, for human-only prompts
	severity  string
}

// lookupTool names internal lookups in the audit log. Each entry's reason is
// the tool the lookup called.
const lookupTool = "internal.lookup"

// lookupBudget caps internal lookups per rolling hour. Dry runs and calls the
// policy then denies look their target up too, so without a budget of their
// own they could query HackerOne without limit.
const lookupBudget = 120

// programListPages bounds the program list read that maps a program ID to
// its handle: 10 pages of 100, the account's first 1000 programs.
const programListPages = 10

// lookupError reports that HackerOne could not be asked about a target, or
// answered with an error. The allowlist then treats the program as unknown;
// a human-only call stops before its prompt.
type lookupError struct {
	problem string // what failed, fit to show the agent
	err     error
}

func (e *lookupError) Error() string { return e.problem }
func (e *lookupError) Unwrap() error { return e.err }

var displayOpts = sanitize.Options{Level: sanitize.Strict, MaxFieldLength: 300}

// resolveTarget determines the program (and display details) for inv. For
// resource-scoped tools it reads the report or intent and, when HackerOne
// names the program only by ID, the program list. These read-only lookups
// never output what they read, and each one is budgeted (see lookup).
//
// A failed lookup is a *lookupError. Authentication failures, an exhausted
// lookup budget and an audit log that cannot record the lookup are returned
// as they are. A target that names no usable program has problem set.
func (a *app) resolveTarget(cl *h1api.Client, inv *invocation) (target, error) {
	t := inv.tool
	if t.Scope != tools.ScopeResource {
		tg := target{program: inv.program}
		if inv.attrs != nil {
			tg.title = displayString(inv.attrs["title"])
			tg.severity = displayString(inv.attrs["severity_rating"])
		}
		if t.Scope == tools.ScopeHandle && tg.program == "" {
			tg.problem = "the call names no program"
		}
		return tg, nil
	}

	what := resourceName(t) + " " + inv.path["id"]
	getID := tools.ID("intents.get")
	if t.Resource == tools.ResourceReport {
		getID = "reports.get"
	}
	getTool, _ := tools.Lookup(getID)
	res, err := a.lookup(cl, h1api.Call{Tool: getTool, Path: map[string]string{"id": inv.path["id"]}})
	if err != nil {
		return target{}, lookupFailed(err, what)
	}
	flat, _ := h1api.Flatten(res.Data).(map[string]any)
	tg := target{program: handleOf(flat), title: displayString(flat["title"]), severity: severityOf(flat)}
	if tg.program != "" {
		return tg, nil
	}
	prog, _ := flat["program"].(map[string]any)
	id := idString(prog["id"])
	if !tools.ValidID(id) {
		tg.problem = fmt.Sprintf("HackerOne did not say which program %s belongs to", what)
		return tg, nil
	}
	handle, complete, err := a.programHandle(cl, id)
	if err != nil {
		return target{}, lookupFailed(err, "the program list")
	}
	if tg.program = handle; tg.program == "" {
		tg.programID = id
		searched := "the programs this account can list"
		if !complete {
			searched = fmt.Sprintf("the first %d programs this account can list", programListPages*tools.MaxPageSize)
		}
		tg.problem = fmt.Sprintf("HackerOne did not name the program of %s and its program ID is not among %s", what, searched)
	}
	return tg, nil
}

// programHandle maps a program ID to the normalized handle of the program
// with that ID on the account's program list, or "" when none has it. It
// reads the list one page at a time, each page a budgeted lookup of its own,
// and stops at the page that has the program. complete is false when the
// list goes on past the pages it may read.
func (a *app) programHandle(cl *h1api.Client, id string) (handle string, complete bool, err error) {
	listTool, _ := tools.Lookup("programs.list")
	for page := 1; page <= programListPages; page++ {
		res, err := a.lookup(cl, h1api.Call{Tool: listTool, Page: h1api.Paging{Number: page, Size: tools.MaxPageSize}})
		if err != nil {
			return "", false, err
		}
		items, _ := h1api.Flatten(res.Data).([]any)
		for _, item := range items {
			p, _ := item.(map[string]any)
			if h, ok := p["handle"].(string); ok && idString(p["id"]) == id && tools.ValidHandle(h) {
				return tools.NormalizeHandle(h), true, nil
			}
		}
		if res.Page == nil || !res.Page.HasNext {
			return "", true, nil
		}
	}
	return "", false, nil
}

// lookup sends one internal lookup: a single request (one page for a
// paginated tool). Like a tool call, it first reserves a slot in its hourly
// budget by recording a started internal.lookup entry, and records the
// outcome after the request. An exhausted budget is a
// rate_limited failure that says so.
func (a *app) lookup(cl *h1api.Client, call h1api.Call) (h1api.Result, error) {
	entry := audit.Entry{Tool: lookupTool, Decision: audit.DecisionAllow, Outcome: audit.OutcomeStarted, Reason: string(call.Tool.ID)}
	if _, err := a.log.Reserve(entry, a.env.Now().Add(-time.Hour), lookupBudget); err != nil {
		if errors.Is(err, audit.ErrLimitReached) {
			return h1api.Result{}, fail(string(policy.CodeRateLimited),
				"h1ctl's internal lookup budget of %d lookups per hour is exhausted, so it cannot look up the program this call targets; try again later",
				lookupBudget).withHint(rateLimitHint)
		}
		return h1api.Result{}, fail(codeAuditUnavailable, "the lookup was not sent because it could not be recorded in the audit log: %v", err)
	}
	res, err := cl.Execute(a.ctx, call)
	entry.Outcome = audit.OutcomeOK
	if err != nil {
		entry.Outcome = audit.OutcomeError
	}
	a.record(entry, nil)
	return res, err
}

// lookupFailed wraps the failed lookup of what as a *lookupError, except
// failures that must stop the call whatever needed the lookup:
// authentication, the lookup budget, the audit log and cancellation.
func lookupFailed(err error, what string) error {
	var apiErr *h1api.APIError
	if errors.As(err, &apiErr) && apiErr.Kind != h1api.KindAuth {
		return &lookupError{problem: fmt.Sprintf("looking up %s failed: %v", what, err), err: err}
	}
	return err
}

// handleOf returns the normalized program handle a flattened report or
// intent names in program.handle, team_handle or program_handle, or "".
func handleOf(flat map[string]any) string {
	prog, _ := flat["program"].(map[string]any)
	for _, v := range []any{prog["handle"], flat["team_handle"], flat["program_handle"]} {
		if h, ok := v.(string); ok && tools.ValidHandle(h) {
			return tools.NormalizeHandle(h)
		}
	}
	return ""
}

// severityOf returns the severity rating of a flattened report or intent,
// from its severity relationship or a top-level severity_rating.
func severityOf(flat map[string]any) string {
	if sev, ok := flat["severity"].(map[string]any); ok {
		if s := displayString(sev["rating"]); s != "" {
			return s
		}
	}
	return displayString(flat["severity_rating"])
}

// idString returns a JSON:API id that HackerOne sent as a string or a number.
func idString(v any) string {
	switch id := v.(type) {
	case string:
		return id
	case json.Number:
		return id.String()
	}
	return ""
}

func resourceName(t tools.Tool) string {
	if t.Resource == tools.ResourceReport {
		return "report"
	}
	return "report intent"
}

func displayString(v any) string {
	s, ok := v.(string)
	if !ok {
		return ""
	}
	out, _ := sanitize.String(s, displayOpts)
	return out
}
