package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Aero123421/h1ctl/internal/audit"
	"github.com/Aero123421/h1ctl/internal/config"
	"github.com/Aero123421/h1ctl/internal/h1api"
	"github.com/Aero123421/h1ctl/internal/policy"
	"github.com/Aero123421/h1ctl/internal/tools"
)

// target is what a call acts on, as far as policy and prompts care.
type target struct {
	program string // normalized handle; "" when unknown
	// programID is the numeric ID of a program that HackerOne named only by
	// ID and that no program on the account's list has. Only the human-only
	// prompt shows it, as "program_id:<id>": it is never a handle, never
	// compared with the allowlist and never shown to the agent.
	programID      string
	problem        string // why program is unknown
	title          string // raw; sanitized once by tty.Approve
	state          string // intent/report state when fetched
	severity       string // raw; sanitized once by tty.Approve
	verified       bool   // lookup returned 200 OK with a matching resource
	hasFailingJobs bool
	failedJobs     []string
	// fetched holds the exact h1api.Result returned by the resource lookup so
	// read-only GET tools output the verified response instead of re-fetching.
	fetched *h1api.Result
	// detail carries sanitized-at-render fetched fields (title, state,
	// metadata, description) for the approval prompt's "v" view on intents.submit.
	detail map[string]any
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

func (a *app) resolveTarget(cl *h1api.Client, inv *invocation) (target, error) {
	t := inv.tool
	if t.Scope != tools.ScopeResource {
		tg := target{program: inv.program, verified: inv.program != ""}
		if inv.attrs != nil {
			tg.title = rawString(inv.attrs["title"])
			tg.severity = rawString(inv.attrs["severity_rating"])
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
	if flat == nil || idString(flat["id"]) != inv.path["id"] {
		return target{problem: fmt.Sprintf("HackerOne returned an empty or mismatched response for %s", what)}, nil
	}
	hasFailing, failedJobs := intentJobFailures(flat)
	fetched := res
	tg := target{
		program:        handleOf(flat),
		title:          rawString(flat["title"]),
		state:          rawString(flat["state"]),
		severity:       severityOf(flat),
		verified:       rawString(flat["title"]) != "" || rawString(flat["state"]) != "",
		hasFailingJobs: hasFailing,
		failedJobs:     failedJobs,
		fetched:        &fetched,
		detail:         intentDetail(flat),
	}
	if tg.program != "" {
		return tg, nil
	}
	id := programIDOf(flat)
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
	if call.BeforeRequest == nil {
		call.BeforeRequest = func(ctx context.Context) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			fresh := a.store.Load()
			if fresh.State.FailsClosed() {
				code := policy.CodeConfigTampered
				if fresh.State == config.StateUnverifiable {
					code = policy.CodeConfigUnverifiable
				}
				return fail(string(code), "config %s during lookup: %s", fresh.State, fresh.Problem)
			}
			if fresh.Config.Mode != config.ModeNormal && fresh.Config.Mode != config.ModeReadOnly {
				return fail(string(policy.CodeKillSwitch), "h1ctl is stopped (kill switch)")
			}
			return nil
		}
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
// intent names in canonical program/team relationships or top-level handle
// attributes. It deliberately ignores LLM-extracted attributes.metadata.* to
// prevent agent-written descriptions from spoofing program identity.
func handleOf(flat map[string]any) string {
	candidates := make([]any, 0, 6)
	for _, key := range []string{"program", "team", "rel_program", "rel_team"} {
		if m, ok := flat[key].(map[string]any); ok && isProgramRef(m) {
			candidates = append(candidates, m["handle"])
		}
	}
	candidates = append(candidates, flat["team_handle"], flat["program_handle"])
	for _, v := range candidates {
		if h, ok := v.(string); ok && tools.ValidHandle(h) {
			return tools.NormalizeHandle(h)
		}
	}
	return ""
}

// programIDOf returns a canonical numeric program/team ID from flat, or "".
func programIDOf(flat map[string]any) string {
	for _, key := range []string{"program", "team", "rel_program", "rel_team"} {
		if m, ok := flat[key].(map[string]any); ok && isProgramRef(m) {
			if id := idString(m["id"]); tools.ValidID(id) {
				return id
			}
		}
	}
	for _, key := range []string{"program_id", "team_id"} {
		if id := idString(flat[key]); tools.ValidID(id) {
			return id
		}
	}
	return ""
}

func isProgramRef(m map[string]any) bool {
	typ, _ := m["type"].(string)
	return typ == "" || typ == "program" || typ == "team"
}

// intentDetail extracts the human-reviewable fields of a fetched report intent
// for the approval prompt's "v" view.
func intentDetail(flat map[string]any) map[string]any {
	out := map[string]any{}
	for _, k := range []string{"title", "state", "description", "metadata", "job_status_by_type"} {
		if v, ok := flat[k]; ok && v != nil {
			out[k] = v
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// severityOf returns the severity rating of a flattened report or intent,
// from its severity relationship or a top-level severity_rating.
func severityOf(flat map[string]any) string {
	if sev, ok := flat["severity"].(map[string]any); ok {
		if s := rawString(sev["rating"]); s != "" {
			return s
		}
	}
	return rawString(flat["severity_rating"])
}

// idString returns a JSON:API id that HackerOne sent as a string or a number.
func idString(v any) string {
	switch id := v.(type) {
	case string:
		return strings.TrimSpace(id)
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

func rawString(v any) string {
	s, _ := v.(string)
	return s
}

// intentJobFailures extracts has_failing_jobs and sorted failed job names from
// a flattened report intent.
func intentJobFailures(flat map[string]any) (bool, []string) {
	hasFailing, _ := flat["has_failing_jobs"].(bool)
	var failed []string
	if jobs, ok := flat["job_status_by_type"].(map[string]any); ok {
		for k, v := range jobs {
			if s, ok := v.(string); ok && strings.EqualFold(s, "failed") {
				failed = append(failed, k)
			}
		}
		slices.Sort(failed)
	}
	return hasFailing || len(failed) > 0, failed
}

// programSubmissionState fetches a program via GET /v1/hackers/programs/{handle}
// under the internal lookup budget and returns its submission_state attribute.
func (a *app) programSubmissionState(cl *h1api.Client, handle string) (string, error) {
	getTool, _ := tools.Lookup("programs.get")
	res, err := a.lookup(cl, h1api.Call{Tool: getTool, Path: map[string]string{"handle": tools.NormalizeHandle(handle)}})
	if err != nil {
		return "", err
	}
	flat, _ := h1api.Flatten(res.Data).(map[string]any)
	if flat == nil {
		return "", nil
	}
	return rawString(flat["submission_state"]), nil
}
