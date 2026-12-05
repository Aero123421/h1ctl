package cli

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Aero123421/h1ctl/internal/audit"
	"github.com/Aero123421/h1ctl/internal/config"
	"github.com/Aero123421/h1ctl/internal/tools"
)

// fillAudit records n started calls of tool half an hour ago.
func (h *harness) fillAudit(tool string, n int) {
	h.t.Helper()
	log := audit.Open(h.store().AuditPath())
	log.Now = func() time.Time { return h.now.Add(-30 * time.Minute) }
	for range n {
		if _, err := log.Append(audit.Entry{Tool: tool, Decision: audit.DecisionAllow, Outcome: audit.OutcomeStarted}); err != nil {
			h.t.Fatal(err)
		}
	}
}

// intentRoute serves a report intent with the given attributes and, unless
// program is nil, a program relationship holding it.
func intentRoute(id string, attrs, program map[string]any) http.HandlerFunc {
	data := map[string]any{"id": id, "type": "report-intent", "attributes": attrs}
	if program != nil {
		data["relationships"] = map[string]any{"program": map[string]any{"data": program}}
	}
	body, _ := json.Marshal(map[string]any{"data": data})
	return jsonRoute(200, string(body))
}

// programsRoute serves programs.list over programs the way HackerOne pages
// it: page[number] and page[size], with links.next while pages remain.
func programsRoute(programs []map[string]any) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		number, _ := strconv.Atoi(r.URL.Query().Get("page[number]"))
		size, _ := strconv.Atoi(r.URL.Query().Get("page[size]"))
		number, size = max(number, 1), max(size, 1)
		start := min((number-1)*size, len(programs))
		end := min(start+size, len(programs))
		links := map[string]any{"self": fmt.Sprintf("https://api.hackerone.com/v1/hackers/programs?page[number]=%d", number)}
		if end < len(programs) {
			links["next"] = fmt.Sprintf("https://api.hackerone.com/v1/hackers/programs?page[number]=%d", number+1)
		}
		body, _ := json.Marshal(map[string]any{"data": programs[start:end], "links": links})
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	}
}

// manyPrograms returns n programs: handle progNNN with id 7654300+NNN.
func manyPrograms(n int) []map[string]any {
	out := make([]map[string]any, n)
	for i := range out {
		out[i] = map[string]any{"id": strconv.Itoa(7654301 + i), "type": "program",
			"attributes": map[string]any{"handle": fmt.Sprintf("prog%03d", i+1)}}
	}
	return out
}

// promptRow returns the value of the approval prompt row labelled label.
func promptRow(prompt, label string) string {
	for _, line := range strings.Split(prompt, "\n") {
		if rest, ok := strings.CutPrefix(strings.TrimRight(line, "\r"), "  "+label+" "); ok {
			return strings.TrimSpace(rest)
		}
	}
	return ""
}

// Review finding H5: a human-only submission is never put to the human on
// unverified details. Any failure to verify the target stops the call before
// the prompt.
func TestHumanOnlySubmitNeedsAVerifiedTarget(t *testing.T) {
	cases := []struct {
		name    string
		setup   func(*harness)
		exit    int
		code    string
		outcome audit.Outcome
	}{
		{"lookup fails", func(h *harness) {
			h.route("GET", "/v1/hackers/report_intents/55", jsonRoute(500, `{"errors":[{"status":500,"detail":"boom"}]}`))
		}, ExitAPI, codeServer, audit.OutcomeError},
		{"no program relationship with allowlist", func(h *harness) {
			h.configure(func(c *config.Config) {
				c.Programs = config.Programs{Mode: config.ProgramsListed, Allowlist: []string{"acme"}}
			})
			h.route("GET", "/v1/hackers/report_intents/55", intentRoute("55", map[string]any{"title": "Orphan"}, nil))
		}, ExitPolicy, "program_unresolved", audit.OutcomeBlocked},
		{"unverified empty intent", func(h *harness) {
			h.route("GET", "/v1/hackers/report_intents/55", intentRoute("55", map[string]any{}, nil))
		}, ExitPolicy, "program_unresolved", audit.OutcomeBlocked},
		{"mismatched intent id", func(h *harness) {
			h.route("GET", "/v1/hackers/report_intents/55", intentRoute("99", map[string]any{"title": "Wrong"}, nil))
		}, ExitPolicy, "program_unresolved", audit.OutcomeBlocked},
		{"lookup budget exhausted", func(h *harness) { h.fillAudit("internal.lookup", 120) }, ExitRateLimit, "rate_limited", audit.OutcomeBlocked},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t)
			h.login()
			c.setup(h)
			h.interactive, h.keys = true, "y"
			r := h.run("intents", "submit", "--id", "55")
			wantCode(t, r, c.exit, c.code)
			if len(h.prompts) != 0 {
				t.Errorf("the human was asked to approve an unverified submission:\n%s", h.prompts[0])
			}
			for _, q := range h.reqs() {
				if q.Method != "GET" {
					t.Errorf("sent %s %s", q.Method, q.Path)
				}
			}
			if e := h.auditEntries()[0]; e.Tool != "intents.submit" || e.Outcome != c.outcome {
				t.Errorf("audit entry = %+v, want outcome %q", e, c.outcome)
			}
		})
	}

	// Under ProgramsAll, HackerOne's live GET /v1/hackers/report_intents/{id}
	// omits the program relationship; a verified intent (matching id + title/state)
	// still proceeds to the human approval prompt with an explicit warning.
	t.Run("no program relationship under ProgramsAll warns in prompt", func(t *testing.T) {
		h := newHarness(t)
		h.login()
		h.route("GET", "/v1/hackers/report_intents/55", intentRoute("55", map[string]any{"title": "Live Draft", "state": "draft"}, nil))
		h.interactive, h.keys = true, "\r"
		r := h.run("intents", "submit", "--id", "55")
		wantCode(t, r, ExitPolicy, codeCancelled)
		if len(h.prompts) != 1 {
			t.Fatalf("prompts = %d, want 1", len(h.prompts))
		}
		p := h.prompts[0]
		if !strings.Contains(p, "not returned by HackerOne") || promptRow(p, "title") != "Live Draft" || promptRow(p, "state") != "draft" {
			t.Errorf("prompt missing warning or verified details:\n%s", p)
		}
	})

	// Never trust attributes.metadata.* for program identity (untrusted payload).
	t.Run("ignores attributes.metadata.team_handle", func(t *testing.T) {
		h := newHarness(t)
		h.login()
		h.configure(func(c *config.Config) {
			c.Programs = config.Programs{Mode: config.ProgramsListed, Allowlist: []string{"acme"}}
		})
		h.route("GET", "/v1/hackers/report_intents/55", intentRoute("55", map[string]any{
			"title":    "Spoofed",
			"metadata": map[string]any{"team_handle": "acme"},
		}, nil))
		h.interactive, h.keys = true, "y"
		r := h.run("intents", "submit", "--id", "55")
		wantCode(t, r, ExitPolicy, "program_unresolved")
	})

	// Without a terminal nothing is looked up: the call needs a human anyway.
	h := newHarness(t)
	h.login()
	wantCode(t, h.run("intents", "submit", "--id", "55"), ExitPolicy, codeApprovalRequired)
	if n := len(h.reqs()); n != 0 {
		t.Errorf("approval_required made %d requests", n)
	}
}

// Review finding H5: the human-only prompt shows the program, title and
// severity HackerOne reports for the target, in each shape it uses.
func TestHumanOnlyPromptShowsTheVerifiedTarget(t *testing.T) {
	h := newHarness(t)
	h.login()
	h.interactive, h.keys = true, "\r"
	h.route("GET", "/v1/hackers/report_intents/58", intentRoute("58", map[string]any{"title": "Unlisted"},
		map[string]any{"id": "7654999", "type": "program"}))
	h.route("GET", "/v1/hackers/report_intents/59", intentRoute("59",
		map[string]any{"title": "IDOR", "severity_rating": "critical", "team_handle": "Acme"}, nil))
	h.route("GET", "/v1/hackers/report_intents/60", jsonRoute(200, `{"data":{"id":"60","type":"report-intent",
		"attributes":{"title":"CSRF","program_handle":"other"},
		"relationships":{"severity":{"data":{"id":"8","type":"severity","attributes":{"rating":"low"}}}}}}`))
	cases := []struct{ id, program, title, severity string }{
		{"55", "acme", "SSRF draft", "(unknown)"}, // only the program ID: mapped through programs.list
		{"58", "program_id:7654999", "Unlisted", "(unknown)"},
		{"59", "acme", "IDOR", "critical"},
		{"60", "other", "CSRF", "low"},
	}
	for _, c := range cases {
		before := len(h.prompts)
		r := h.run("intents", "submit", "--id", c.id)
		wantCode(t, r, ExitPolicy, codeCancelled)
		if len(h.prompts) != before+1 {
			t.Fatalf("intent %s: %d prompts shown, want 1", c.id, len(h.prompts)-before)
		}
		p := h.prompts[before]
		if promptRow(p, "program") != c.program || promptRow(p, "title") != c.title || promptRow(p, "severity") != c.severity {
			t.Errorf("intent %s: program %q title %q severity %q, want %q %q %q\n%s", c.id,
				promptRow(p, "program"), promptRow(p, "title"), promptRow(p, "severity"), c.program, c.title, c.severity, p)
		}
	}
}

// Review finding M8: a tool at its hourly cap is denied before anything is
// looked up, as a real call and as a dry run.
func TestHourlyCapIsCheckedBeforeAnyLookup(t *testing.T) {
	h := newHarness(t)
	h.login()
	h.configure(func(c *config.Config) {
		c.Programs = config.Programs{Mode: config.ProgramsListed, Allowlist: []string{"acme"}}
	})
	h.fillAudit("reports.get", tools.PrivateRead.HourlyCap())

	r := h.run("reports", "get", "--id", "123")
	wantCode(t, r, ExitRateLimit, "rate_limited")
	r = h.run("reports", "get", "--id", "123", "--dry-run")
	wantCode(t, r, ExitOK, "")
	if d := r.data(); d["decision"] != "deny" || d["reason"] != "rate_limited" || d["step"] != float64(7) {
		t.Errorf("dry run = %v", d)
	}
	if n := len(h.reqs()); n != 0 {
		t.Errorf("a capped tool made %d requests", n)
	}
}

// Review finding M8: internal lookups have their own hourly budget, so
// repeated dry runs or denied calls cannot query HackerOne without limit.
func TestLookupBudgetIsEnforced(t *testing.T) {
	h := newHarness(t)
	h.login()
	h.configure(func(c *config.Config) {
		c.Programs = config.Programs{Mode: config.ProgramsListed, Allowlist: []string{"acme"}}
	})
	h.fillAudit("internal.lookup", 120)
	r := h.run("reports", "get", "--id", "123", "--dry-run")
	wantCode(t, r, ExitRateLimit, "rate_limited")
	if !strings.Contains(r.errField("message"), "lookup budget") {
		t.Errorf("message = %q, want it to name the internal lookup budget", r.errField("message"))
	}
	if n := len(h.reqs()); n != 0 {
		t.Errorf("an exhausted lookup budget still made %d requests", n)
	}
}

// Review finding M8: each lookup is recorded like a tool call, a started
// entry before the request and its outcome after it.
func TestLookupsAreAudited(t *testing.T) {
	h := newHarness(t)
	h.login()
	h.configure(func(c *config.Config) {
		c.Programs = config.Programs{Mode: config.ProgramsListed, Allowlist: []string{"acme"}}
	})
	wantCode(t, h.run("reports", "get", "--id", "123"), ExitPolicy, codeApprovalRequired)
	wantCode(t, h.run("reports", "get", "--id", "404"), ExitPolicy, "program_unresolved")
	var got []string
	for _, e := range h.auditEntries() {
		if e.Tool == "internal.lookup" {
			if e.Program != "" || e.Decision != audit.DecisionAllow {
				t.Errorf("lookup entry = %+v", e)
			}
			got = append(got, e.Reason+"/"+string(e.Outcome))
		}
	}
	want := "reports.get/error,reports.get/started,reports.get/ok,reports.get/started" // newest first
	if strings.Join(got, ",") != want {
		t.Errorf("lookup entries = %v, want %s", got, want)
	}
}

// Review finding M11: an allowlist of any length works, because a program ID
// is mapped to its handle through the paginated program list; no message
// reveals the numeric ID; and an exhausted lookup budget is not reported as
// non-membership.
func TestAllowlistMapsProgramIDsThroughTheProgramList(t *testing.T) {
	h := newHarness(t)
	h.login()
	var allow []string
	for i := 5; i <= 150; i += 5 {
		allow = append(allow, fmt.Sprintf("prog%03d", i))
	}
	h.configure(func(c *config.Config) {
		c.Programs = config.Programs{Mode: config.ProgramsListed, Allowlist: allow}
		c.Tools["intents.get"] = tools.Allow
	})
	h.route("GET", "/v1/hackers/programs", programsRoute(manyPrograms(150)))
	for id, program := range map[string]string{"61": "7654450", "62": "7654307", "63": "9876543"} {
		h.route("GET", "/v1/hackers/report_intents/"+id, intentRoute(id, map[string]any{"title": "t"},
			map[string]any{"id": program, "type": "program"}))
	}

	// prog150 (ID 7654450) is the 30th allowlisted handle, on page 2.
	r := h.run("intents", "get", "--id", "61", "--fields", "id")
	wantCode(t, r, ExitOK, "")

	notAllowed := h.run("intents", "get", "--id", "62")
	wantCode(t, notAllowed, ExitPolicy, "program_not_allowed")
	unmapped := h.run("intents", "get", "--id", "63")
	wantCode(t, unmapped, ExitPolicy, "program_unresolved")
	for _, leak := range []string{"7654307", "prog007", "9876543"} {
		if strings.Contains(notAllowed.stdout+unmapped.stdout, leak) {
			t.Errorf("%s reached the agent:\n%s\n%s", leak, notAllowed.stdout, unmapped.stdout)
		}
	}

	h.fillAudit("internal.lookup", 120)
	exhausted := h.run("intents", "get", "--id", "62")
	wantCode(t, exhausted, ExitRateLimit, "rate_limited")
	if exhausted.errField("message") == notAllowed.errField("message") {
		t.Errorf("budget exhaustion and non-membership share a message: %q", exhausted.errField("message"))
	}
}

// Review finding M8, per request: every HTTP request a lookup sends counts
// against the budget. Mapping a program ID reads the program list a page at
// a time and stops at the page that has the program; past the page cap the
// message says the list was cut short instead of claiming non-membership.
func TestLookupBudgetCountsEveryRequest(t *testing.T) {
	h := newHarness(t)
	h.login()
	h.configure(func(c *config.Config) {
		c.Programs = config.Programs{Mode: config.ProgramsListed, Allowlist: []string{"prog1001", "prog150"}}
		c.Tools["intents.get"] = tools.Allow
	})
	h.route("GET", "/v1/hackers/programs", programsRoute(manyPrograms(1001)))
	h.route("GET", "/v1/hackers/report_intents/71", intentRoute("71", map[string]any{"title": "t"},
		map[string]any{"id": "7654305", "type": "program"})) // prog005, on the first page
	h.route("GET", "/v1/hackers/report_intents/72", intentRoute("72", map[string]any{"title": "t"},
		map[string]any{"id": "7655301", "type": "program"})) // prog1001, past the first 1000

	lookups := func() int {
		n := 0
		for _, e := range h.auditEntries() {
			if e.Tool == "internal.lookup" && e.Outcome == audit.OutcomeStarted {
				n++
			}
		}
		return n
	}
	for _, c := range []struct {
		id, code string
		requests int
	}{{"71", "program_not_allowed", 2}, {"72", "program_unresolved", 11}} {
		h.reset()
		before := lookups()
		r := h.run("intents", "get", "--id", c.id)
		wantCode(t, r, ExitPolicy, c.code)
		if got, budgeted := len(h.reqs()), lookups()-before; got != c.requests || budgeted != got {
			t.Errorf("intent %s: %d requests sent, %d budgeted; want %d, each budgeted", c.id, got, budgeted, c.requests)
		}
		if c.id == "72" && !strings.Contains(r.errField("message"), "first 1000 programs") {
			t.Errorf("intent 72: message %q must say only the first 1000 programs were searched", r.errField("message"))
		}
		if strings.Contains(r.stdout, "765") {
			t.Errorf("intent %s: a program ID reached the agent: %s", c.id, r.stdout)
		}
	}
}
