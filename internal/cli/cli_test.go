package cli

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Aero123421/h1ctl/internal/audit"
	"github.com/Aero123421/h1ctl/internal/config"
	"github.com/Aero123421/h1ctl/internal/tools"
)

func TestPublicReadIsSanitizedFlattenedAndAudited(t *testing.T) {
	h := newHarness(t)
	h.login()
	r := h.run("scopes", "list", "--program", "acme", "--fields", "asset_identifier,instruction,eligible_for_bounty")
	wantCode(t, r, ExitOK, "")
	items := r.list()
	if len(items) != 1 {
		t.Fatalf("data = %v", r.env["data"])
	}
	scope := items[0].(map[string]any)
	if scope["asset_identifier"] != "*.acme.com" || scope["eligible_for_bounty"] != true {
		t.Errorf("flattened/projected scope = %v", scope)
	}
	if _, ok := scope["id"]; ok {
		t.Error("--fields must drop keys that were not requested")
	}
	instr := scope["instruction"].(string)
	for _, bad := range []string{"\x1b", "\x07", "\u202e", "\U000E0041"} {
		if strings.Contains(instr, bad) {
			t.Errorf("raw %q reached the output: %q", bad, instr)
		}
	}
	for _, want := range []string{`\u{001B}`, `\u{202E}`, `\u{E0041}`} {
		if !strings.Contains(instr, want) {
			t.Errorf("instruction should contain the visible escape %s: %q", want, instr)
		}
	}
	meta := r.env["meta"].(map[string]any)
	if meta["untrusted"] != true || meta["notice"] != untrustedNotice || meta["truncated"] != false {
		t.Errorf("meta = %v", meta)
	}
	page := r.env["page"].(map[string]any)
	if page["number"] != float64(1) || page["size"] != float64(25) {
		t.Errorf("page = %v (defaults are page 1, size 25)", page)
	}
	reqs := h.reqs()
	if len(reqs) != 1 || reqs[0].Query != "page%5Bnumber%5D=1&page%5Bsize%5D=25" {
		t.Errorf("requests = %+v", reqs)
	}
	// An executed call leaves two entries: "started" (written before the
	// request, counted by the hourly cap) and the outcome (newest first).
	entries := h.auditEntries()
	if len(entries) != 2 {
		t.Fatalf("audit entries = %d, want 2", len(entries))
	}
	e, started := entries[0], entries[1]
	if e.Tool != "scopes.list" || e.Program != "acme" || e.Decision != audit.DecisionAllow ||
		e.Outcome != audit.OutcomeOK || e.ExitCode != 0 || e.InputHash == "" || e.OutputHash != audit.Digest([]byte(r.stdout)) {
		t.Errorf("outcome entry = %+v", e)
	}
	if !started.Executed() || started.Outcome != audit.OutcomeStarted || started.InputHash != e.InputHash {
		t.Errorf("started entry = %+v", started)
	}
}

func TestApprovalRequiredWithoutATerminalSendsNothing(t *testing.T) {
	h := newHarness(t)
	h.login()
	r := h.run("reports", "get", "--id", "123")
	wantCode(t, r, ExitPolicy, codeApprovalRequired)
	if got := r.errField("hint"); got != "Ask the user to run: h1ctl reports get --id 123" {
		t.Errorf("hint = %q", got)
	}
	if n := len(h.reqs()); n != 0 {
		t.Errorf("%d HTTP requests made for an unapproved call", n)
	}
	e := h.auditEntries()[0]
	if e.Decision != audit.DecisionApprovalRequired || e.Outcome != audit.OutcomeBlocked || !e.Blocked() {
		t.Errorf("audit entry = %+v", e)
	}
	// SPEC §5 error example.
	r = h.run("intents", "submit", "--id", "4567")
	wantCode(t, r, ExitPolicy, codeApprovalRequired)
	if r.errField("hint") != "Ask the user to run: h1ctl intents submit --id 4567" {
		t.Errorf("hint = %q", r.errField("hint"))
	}
}

func TestStepsOneToFiveDenyWithoutAnyRequest(t *testing.T) {
	cases := []struct {
		name   string
		setup  func(*harness)
		args   []string
		exit   int
		code   string
		stderr bool
	}{
		{"kill switch", func(h *harness) { h.configure(func(c *config.Config) { c.Mode = config.ModeStopped }) },
			[]string{"programs", "list"}, ExitPolicy, "kill_switch", false},
		{"read-only mode", func(h *harness) { h.configure(func(c *config.Config) { c.Mode = config.ModeReadOnly }) },
			[]string{"intents", "submit", "--id", "55"}, ExitPolicy, "read_only_mode", false},
		{"per-tool deny", func(h *harness) {}, []string{"intents", "delete", "--id", "55"}, ExitPolicy, "policy_deny", false},
		{"tampered config", func(h *harness) {
			h.configure(func(c *config.Config) {})
			data, _ := os.ReadFile(h.store().ConfigPath())
			_ = os.WriteFile(h.store().ConfigPath(), []byte(strings.Replace(string(data), `"deny"`, `"allow"`, 1)), 0o600)
		}, []string{"programs", "list"}, ExitTamper, "config_tampered", false},
		{"deleted config", func(h *harness) {
			h.configure(func(c *config.Config) {})
			_ = os.Remove(h.store().ConfigPath())
		}, []string{"programs", "list"}, ExitTamper, "config_tampered", false},
		{"env credentials force read-only", func(h *harness) {
			h.env[config.EnvUsername], h.env[config.EnvToken] = testUser, testToken
		}, []string{"intents", "create", "--program", "acme", "--file", "-"}, ExitPolicy, "read_only_forced", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t)
			h.login()
			h.stdin = `{"description":"x"}`
			c.setup(h)
			h.reset()
			r := h.run(c.args...)
			wantCode(t, r, c.exit, c.code)
			if n := len(h.reqs()); n != 0 {
				t.Errorf("%d HTTP requests made for a call denied in steps 1-5", n)
			}
			if e := h.auditEntries(); len(e) == 0 || e[0].Decision != audit.DecisionDeny || e[0].Reason != c.code {
				t.Errorf("audit = %+v", e)
			}
		})
	}
}

func TestInteractiveApproval(t *testing.T) {
	h := newHarness(t)
	h.login()
	h.interactive = true

	h.keys = "\r"
	r := h.run("reports", "get", "--id", "123")
	wantCode(t, r, ExitPolicy, codeCancelled)
	if n := len(h.reqs()); n != 0 {
		t.Errorf("a declined call made %d requests", n)
	}
	if len(h.prompts) != 1 || !strings.Contains(h.prompts[0], "h1ctl needs your OK") {
		t.Fatalf("prompts = %q", h.prompts)
	}

	h.keys = "y"
	r = h.run("reports", "get", "--id", "123", "--fields", "title,program.handle,severity.rating")
	wantCode(t, r, ExitOK, "")
	d := r.data()
	if d["title"] != "XSS in search" || d["program"].(map[string]any)["handle"] != "acme" ||
		d["severity"].(map[string]any)["rating"] != "high" {
		t.Errorf("data = %v", d)
	}
	if len(h.slept) != 0 {
		t.Error("ordinary approvals must not delay")
	}
	entries := h.auditEntries()
	if len(entries) != 3 || entries[0].Decision != audit.DecisionApproved || entries[0].Outcome != audit.OutcomeOK ||
		entries[1].Outcome != audit.OutcomeStarted || entries[2].Decision != audit.DecisionCancelled {
		t.Errorf("audit entries = %+v", entries)
	}
}

func TestSubmissionSubmitShowsDetailsAndDelays(t *testing.T) {
	h := newHarness(t)
	h.login()
	h.interactive = true
	h.keys = "y"
	r := h.run("intents", "submit", "--id", "55")
	wantCode(t, r, ExitOK, "")
	if len(h.slept) != 1 || h.slept[0] != time.Second {
		t.Errorf("submission delay = %v, want [1s]", h.slept)
	}
	if !strings.Contains(h.prompts[0], "SSRF draft") || !strings.Contains(h.prompts[0], "REPORT SUBMISSION") {
		t.Errorf("prompt lacks the intent title:\n%s", h.prompts[0])
	}
	var submitted bool
	for _, q := range h.reqs() {
		if q.Method == "POST" && q.Path == "/v1/hackers/report_intents/55/submit" {
			submitted = true
		}
	}
	if !submitted {
		t.Error("approved submit was not sent")
	}
}

func TestSubmissionToolsConfiguredAllow(t *testing.T) {
	t.Run("intents.submit allow runs without prompt and respects allowlist", func(t *testing.T) {
		h := newHarness(t)
		h.login()
		h.routes["GET /v1/hackers/report_intents/88"] = jsonRoute(200, `{"data":{"id":"88","type":"report-intent",
			"attributes":{"title":"Other draft"},
			"relationships":{"program":{"data":{"id":"2","type":"program","attributes":{"handle":"other"}}}}}}`)
		h.configure(func(c *config.Config) {
			c.Tools["intents.submit"] = tools.Allow
			c.Programs = config.Programs{Mode: config.ProgramsListed, Allowlist: []string{"acme"}}
		})
		// Allowlisted intent 55 (acme) runs without prompt.
		r := h.run("intents", "submit", "--id", "55")
		wantCode(t, r, ExitOK, "")
		if len(h.prompts) != 0 || len(h.slept) != 0 {
			t.Errorf("allowed submit should not prompt or sleep: prompts=%d slept=%v", len(h.prompts), h.slept)
		}
		var submitted bool
		for _, q := range h.reqs() {
			if q.Method == "POST" && q.Path == "/v1/hackers/report_intents/55/submit" {
				submitted = true
			}
		}
		if !submitted {
			t.Error("allowed submit was not sent")
		}
		// Unlisted intent 88 (other) is denied with zero POSTs.
		h.reset()
		r = h.run("intents", "submit", "--id", "88")
		wantCode(t, r, ExitPolicy, "program_not_allowed")
		for _, q := range h.reqs() {
			if q.Method == "POST" {
				t.Errorf("unlisted submit must not POST: %+v", q)
			}
		}
	})

	t.Run("reports.create allow respects allowlist, dry-run, read-only, tamper and hourly cap", func(t *testing.T) {
		h := newHarness(t)
		h.login()
		h.routes["POST /v1/hackers/reports"] = jsonRoute(201,
			`{"data":{"id":"900","type":"report","attributes":{"title":"SQLi"}}}`)
		h.configure(func(c *config.Config) {
			c.Tools["reports.create"] = tools.Allow
			c.Programs = config.Programs{Mode: config.ProgramsListed, Allowlist: []string{"acme"}}
		})
		goodBody := `{"team_handle":"acme","title":"SQLi","vulnerability_information":"steps","impact":"high"}`
		badBody := `{"team_handle":"other","title":"SQLi","vulnerability_information":"steps","impact":"high"}`

		// Dry-run reports allow verdict without sending any mutating request
		// (only read-only programs.get preflight when allowed).
		h.stdin = goodBody
		r := h.run("reports", "create", "--file", "-", "--dry-run")
		wantCode(t, r, ExitOK, "")
		if d := r.data(); d["decision"] != "allow" || d["submission"] != true {
			t.Errorf("dry run = %v", d)
		}
		for _, q := range h.reqs() {
			if q.Method != "GET" {
				t.Errorf("dry run sent mutating request %s %s", q.Method, q.Path)
			}
		}

		// Allowlisted program submits without prompting.
		h.stdin = goodBody
		r = h.run("reports", "create", "--file", "-")
		wantCode(t, r, ExitOK, "")
		if len(h.prompts) != 0 || len(h.slept) != 0 {
			t.Errorf("allowed reports.create should not prompt: prompts=%d slept=%v", len(h.prompts), h.slept)
		}

		// Unlisted program is blocked before any POST.
		h.reset()
		h.stdin = badBody
		r = h.run("reports", "create", "--file", "-")
		wantCode(t, r, ExitPolicy, "program_not_allowed")
		if len(h.reqs()) != 0 {
			t.Errorf("unlisted reports.create sent %d requests", len(h.reqs()))
		}

		// Read-only mode still blocks allowed submissions.
		h.configure(func(c *config.Config) {
			c.Mode = config.ModeReadOnly
			c.Tools["reports.create"] = tools.Allow
		})
		h.stdin = goodBody
		r = h.run("reports", "create", "--file", "-")
		wantCode(t, r, ExitPolicy, "read_only_mode")

		// Hourly cap (10) still blocks allowed submissions.
		h.configure(func(c *config.Config) {
			c.Mode = config.ModeNormal
			c.Tools["reports.create"] = tools.Allow
		})
		h.fillAudit("reports.create", tools.Submissions.HourlyCap())
		h.reset()
		h.stdin = goodBody
		r = h.run("reports", "create", "--file", "-")
		wantCode(t, r, ExitRateLimit, "rate_limited")
		if len(h.reqs()) != 0 {
			t.Errorf("capped reports.create sent %d requests", len(h.reqs()))
		}

		// Tampered config still fails closed (exit 7).
		_ = os.WriteFile(filepath.Join(h.dir, "config.json"), []byte(`{"bad":true}`), 0o600)
		h.stdin = goodBody
		r = h.run("reports", "create", "--file", "-")
		wantCode(t, r, ExitTamper, "config_tampered")
	})
}

func TestProgramAllowlist(t *testing.T) {
	h := newHarness(t)
	h.login()
	h.configure(func(c *config.Config) {
		c.Programs = config.Programs{Mode: config.ProgramsListed, Allowlist: []string{"acme"}}
		c.Tools["reports.get"] = tools.Allow
		c.Tools["intents.get"] = tools.Allow
		c.Tools["intents.create"] = tools.Allow
	})
	r := h.run("reports", "get", "--id", "123", "--fields", "id")
	wantCode(t, r, ExitOK, "")

	h.reset()
	r = h.run("reports", "get", "--id", "999")
	wantCode(t, r, ExitPolicy, "program_not_allowed")
	for _, q := range h.reqs() {
		if q.Method != "GET" {
			t.Errorf("resolution must only read: %s %s", q.Method, q.Path)
		}
	}
	if strings.Contains(r.stdout, "Other report") || strings.Contains(r.stdout, "other") {
		t.Error("a denied resource, or the program it belongs to, must not be printed")
	}
	if e := h.auditEntries()[0]; e.Tool != "reports.get" || e.Program != "" {
		t.Errorf("audit entry %+v reveals the looked-up program to `h1ctl audit`", e)
	}

	// Intent 55 only carries program id 1: mapped through programs.list.
	r = h.run("intents", "get", "--id", "55", "--fields", "title")
	wantCode(t, r, ExitOK, "")

	r = h.run("intents", "get", "--id", "404")
	wantCode(t, r, ExitPolicy, "program_unresolved")

	h.stdin = `{"description":"x","team_handle":"other"}`
	h.reset()
	r = h.run("intents", "create", "--file", "-")
	wantCode(t, r, ExitPolicy, "program_not_allowed")
	if len(h.reqs()) != 0 {
		t.Error("a handle-scoped denial needs no lookup")
	}

	// Public reads ignore the allowlist.
	r = h.run("scopes", "list", "--program", "acme")
	wantCode(t, r, ExitOK, "")
}

func TestAttachmentConfinement(t *testing.T) {
	h := newHarness(t)
	h.login()
	h.configure(func(c *config.Config) { c.Tools["intents.attach"] = tools.Allow })
	secret := filepath.Join(filepath.Dir(h.cwd), "secret.txt")
	_ = os.WriteFile(secret, []byte("TOP SECRET"), 0o600)
	_ = os.WriteFile(filepath.Join(h.cwd, "evidence", "poc.png"), []byte("png"), 0o600)

	for _, path := range []string{"../secret.txt", secret, "evidence/../../secret.txt"} {
		h.reset()
		r := h.run("intents", "attach", "--id", "55", "--file", path)
		wantCode(t, r, ExitPolicy, "path_not_allowed")
		if len(h.reqs()) != 0 {
			t.Errorf("%s: rejected attachment still sent requests", path)
		}
	}
	if err := os.Symlink(secret, filepath.Join(h.cwd, "evidence", "link.png")); err == nil {
		r := h.run("intents", "attach", "--id", "55", "--file", "evidence/link.png")
		wantCode(t, r, ExitPolicy, "path_not_allowed")
	}

	h.reset()
	r := h.run("intents", "attach", "--id", "55", "--file", "evidence/poc.png")
	wantCode(t, r, ExitOK, "")
	reqs := h.reqs()
	if len(reqs) != 1 || !strings.HasPrefix(reqs[0].ContentType, "multipart/form-data") ||
		!strings.Contains(string(reqs[0].Body), `name="files[]"; filename="poc.png"`) {
		t.Fatalf("upload request = %+v", reqs)
	}
}

func TestDryRunReportsVerdictWithoutSending(t *testing.T) {
	h := newHarness(t)
	h.login()
	r := h.run("intents", "submit", "--id", "55", "--dry-run")
	wantCode(t, r, ExitOK, "")
	d := r.data()
	if d["dry_run"] != true || d["decision"] != "ask" || d["submission"] != true || d["reason"] != "ask_policy" {
		t.Errorf("dry run = %v", d)
	}
	req := d["request"].(map[string]any)
	if req["method"] != "POST" || req["url"] != "https://api.hackerone.com/v1/hackers/report_intents/55/submit" {
		t.Errorf("preview = %v", req)
	}
	if d["hint"] != "Ask the user to run: h1ctl intents submit --id 55" {
		t.Errorf("hint = %v", d["hint"])
	}
	r = h.run("intents", "delete", "--id", "55", "--dry-run")
	wantCode(t, r, ExitOK, "")
	if r.data()["decision"] != "deny" || r.data()["reason"] != "policy_deny" {
		t.Errorf("denied dry run = %v", r.data())
	}
	h.stdin = `{"data":{"type":"report-intent","attributes":{"team_handle":"ACME","description":"<b>hi</b>"}}}`
	r = h.run("intents", "create", "--file", "-", "--dry-run")
	wantCode(t, r, ExitOK, "")
	body := r.data()["request"].(map[string]any)["body"].(map[string]any)
	attrs := body["data"].(map[string]any)["attributes"].(map[string]any)
	if attrs["team_handle"] != "acme" || attrs["description"] != "<b>hi</b>" {
		t.Errorf("previewed body = %v", body)
	}
	for _, q := range h.reqs() {
		if q.Method != "GET" {
			t.Errorf("dry runs sent mutating request %s %s", q.Method, q.Path)
		}
	}
	for _, e := range h.auditEntries() {
		if e.Tool == lookupTool {
			continue
		}
		if e.Outcome != audit.OutcomeDryRun || e.Executed() {
			t.Errorf("dry run audit entry = %+v", e)
		}
	}
}

func TestHourlyRateCap(t *testing.T) {
	h := newHarness(t)
	h.login()
	log := audit.Open(h.store().AuditPath())
	log.Now = func() time.Time { return h.now.Add(-30 * time.Minute) }
	for i := 0; i < tools.PublicRead.HourlyCap(); i++ {
		if _, err := log.Append(audit.Entry{Tool: "programs.list", Decision: audit.DecisionAllow, Outcome: audit.OutcomeStarted}); err != nil {
			t.Fatal(err)
		}
	}
	r := h.run("programs", "list")
	wantCode(t, r, ExitRateLimit, "rate_limited")
	if len(h.reqs()) != 0 {
		t.Error("a capped call must not be sent")
	}
	// Other tools have their own budget.
	r = h.run("programs", "get", "--program", "acme")
	wantCode(t, r, ExitOK, "")
}

func TestCredentialStates(t *testing.T) {
	h := newHarness(t)
	r := h.run("programs", "list")
	wantCode(t, r, ExitAuth, codeAuthRequired)

	h.kr.Unavailable = fmt.Errorf("org.freedesktop.secrets was not provided")
	r = h.run("programs", "list")
	wantCode(t, r, ExitAuth, codeAuthRequired)

	h.env[config.EnvUsername], h.env[config.EnvToken] = testUser, testToken
	r = h.run("programs", "list", "--fields", "handle")
	wantCode(t, r, ExitOK, "")
	r = h.run("intents", "submit", "--id", "55")
	wantCode(t, r, ExitPolicy, "read_only_forced")

	h.env[config.EnvToken] = ""
	r = h.run("programs", "list")
	wantCode(t, r, ExitAuth, codeAuthRequired)
}

func TestAPIErrorsMapToExitCodes(t *testing.T) {
	h := newHarness(t)
	h.login()
	h.configure(func(c *config.Config) { c.Tools["reports.get"] = tools.Allow })

	r := h.run("programs", "get", "--program", "missing")
	wantCode(t, r, ExitAPI, codeNotFound)
	if d, _ := r.env["error"].(map[string]any)["details"].([]any); len(d) == 0 || d[0] != "Not found" {
		t.Errorf("details = %v", r.env["error"])
	}

	h.route("GET", "/v1/hackers/programs", jsonRoute(429, `{"errors":[{"status":429,"detail":"slow down"}]}`))
	r = h.run("programs", "list")
	wantCode(t, r, ExitRateLimit, codeAPIRateLimited)

	h.route("GET", "/v1/hackers/programs", jsonRoute(500, `{"errors":[{"status":500,"detail":"\u001b[2Joops"}]}`))
	r = h.run("programs", "list")
	wantCode(t, r, ExitAPI, codeServer)
	if strings.Contains(r.stdout, "\\u001b") || strings.Contains(r.stdout, "\x1b") {
		t.Errorf("API error details must be sanitized: %s", r.stdout)
	}

	_ = config.SaveCredentials(h.kr, config.Credentials{Username: testUser, Token: "wrong-token"})
	r = h.run("programs", "list")
	wantCode(t, r, ExitAuth, codeAuthFailed)
	if !strings.Contains(r.errField("hint"), "Customer API") {
		t.Errorf("401 hint must mention the Customer API token pitfall: %q", r.errField("hint"))
	}
}

func TestUsageErrors(t *testing.T) {
	h := newHarness(t)
	h.login()
	cases := []struct {
		args  []string
		stdin string
		want  string
	}{
		{[]string{"frobnicate"}, "", "unknown command"},
		{[]string{"programs", "destroy"}, "", "unknown command"},
		{[]string{"programs", "get"}, "", "missing required flag --program"},
		{[]string{"programs", "get", "acme"}, "", "unexpected argument"},
		{[]string{"programs", "get", "--program", "../reports/1"}, "", "invalid value"},
		{[]string{"reports", "get", "--id", "12a"}, "", "invalid value"},
		{[]string{"programs", "list", "--token", "x"}, "", "flag provided but not defined"},
		{[]string{"hacktivity", "search", "--query", "a\x1b[2Jb"}, "", "control or invisible"},
		{[]string{"hacktivity", "search", "--query", "a\u202eb"}, "", "control or invisible"},
		{[]string{"programs", "list", "--all", "--page", "2"}, "", "cannot be combined"},
		{[]string{"programs", "list", "--page-size", "101"}, "", "--page-size must be"},
		{[]string{"programs", "list", "--max-items", "5"}, "", "only applies with --all"},
		{[]string{"programs", "list", "--fields", "a;b"}, "", "--fields"},
		{[]string{"scopes", "exclusions", "--program", "acme", "--page", "2"}, "", "flag provided but not defined"},
		{[]string{"intents", "create", "--file", "-"}, `{"description":"x"}`, `missing required attribute "team_handle"`},
		{[]string{"intents", "create", "--file", "-"}, `{"team_handle":"acme","description":"x","extra":1}`, `unknown attribute "extra"`},
		{[]string{"intents", "create", "--file", "-", "--program", "other"}, `{"team_handle":"acme","description":"x"}`, "does not match"},
		{[]string{"intents", "create", "--file", "-"}, `[1,2]`, "not a JSON object"},
		{[]string{"intents", "create", "--program", "acme", "--file", "-"}, `null`, "not a JSON object"},
		{[]string{"reports", "create", "--file", "-"}, `null`, "not a JSON object"},
		{[]string{"intents", "create", "--file", "-"}, `{"team_handle":"acme","description":"x"}}`, "trailing data"},
		{[]string{"intents", "create", "--file", "-"}, `{"team_handle":"acme","description":"x"}]`, "trailing data"},
		{[]string{"intents", "create", "--file", "-"}, `{"team_handle":"acme","description":"x"} {}`, "trailing data"},
		{[]string{"reports", "create", "--file", "-"}, `{"data":{"attributes":null}}`, `"data.attributes" must be an object`},
		{[]string{"reports", "create", "--file", "-"}, `{"team_handle":"acme","title":"t","vulnerability_information":"v","impact":"i","severity_rating":"apocalyptic"}`, "must be one of"},
		{[]string{"reports", "create", "--file", "-"}, `{"team_handle":"acme","title":"t","vulnerability_information":"v","impact":"i","weakness_id":"x"}`, "must be a number"},
		{[]string{"intents", "update", "--id", "55", "--file", "nope.json"}, "", "--file"},
		{[]string{"audit", "--limit", "0"}, "", "--limit"},
		{[]string{"tools", "--lang", "fr"}, "", "--lang"},
	}
	for _, c := range cases {
		h.stdin = c.stdin
		h.reset()
		r := h.run(c.args...)
		if r.code != ExitUsage || r.errCode() != codeUsage || !strings.Contains(r.errField("message"), c.want) {
			t.Errorf("%q: exit %d %s %q, want usage error containing %q", c.args, r.code, r.errCode(), r.errField("message"), c.want)
		}
		if len(h.reqs()) != 0 {
			t.Errorf("%q: usage error still made requests", c.args)
		}
	}
}

func TestBodyFromFileAndJSONAPIWrapper(t *testing.T) {
	h := newHarness(t)
	h.login()
	h.configure(func(c *config.Config) { c.Tools["intents.create"] = tools.Allow })
	_ = os.WriteFile(filepath.Join(h.cwd, "intent.json"), []byte(`{"description":"SSRF in /fetch"}`), 0o600)
	r := h.run("intents", "create", "--program", "acme", "--file", "intent.json")
	wantCode(t, r, ExitOK, "")
	reqs := h.reqs()
	want := `{"data":{"attributes":{"description":"SSRF in /fetch","team_handle":"acme"},"type":"report-intent"}}`
	if len(reqs) != 1 || string(reqs[0].Body) != want || reqs[0].ContentType != "application/json" {
		t.Fatalf("request = %+v", reqs)
	}
}

func TestAuthLoginLogoutStatus(t *testing.T) {
	h := newHarness(t)
	h.interactive, h.keys = true, "y" // the human confirms each credential change

	h.stdin = "wrong_user\nbad_token\n"
	r := h.run("auth", "login", "--stdin")
	wantCode(t, r, ExitAuth, codeAuthFailed)
	if _, err := config.LoadCredentials(h.kr); err == nil {
		t.Fatal("rejected credentials must not be stored")
	}
	if !strings.Contains(r.errField("hint"), "Customer API") {
		t.Errorf("hint = %q", r.errField("hint"))
	}

	h.stdin = "  " + testUser + "  \r\n" + testToken + "\r\n"
	r = h.run("auth", "login", "--stdin")
	wantCode(t, r, ExitOK, "")
	if c, err := config.LoadCredentials(h.kr); err != nil || c.Username != testUser || c.Token != testToken {
		t.Fatalf("stored = %+v %v", c, err)
	}
	if strings.Contains(r.stdout, testToken) {
		t.Fatal("the token must never be printed")
	}
	if !strings.Contains(h.prompts[len(h.prompts)-1], "Store the HackerOne credentials for @"+testUser+" in the OS keychain?") {
		t.Errorf("confirmation = %q", h.prompts[len(h.prompts)-1])
	}

	h.stdin = testToken + "\n"
	r = h.run("auth", "login", "--stdin", "--username", testUser)
	wantCode(t, r, ExitOK, "")

	r = h.run("auth", "status")
	wantCode(t, r, ExitOK, "")
	if d := r.data(); d["logged_in"] != true || d["username"] != testUser || d["source"] != "keychain" {
		t.Errorf("status = %v", d)
	}
	if strings.Contains(r.stdout, testToken) {
		t.Fatal("status leaked the token")
	}

	h.interactive = false
	r = h.run("auth", "login")
	wantCode(t, r, ExitUsage, codeUsage) // no terminal and no --stdin

	h.interactive = true
	r = h.run("auth", "logout")
	wantCode(t, r, ExitOK, "")
	if _, err := config.LoadCredentials(h.kr); err == nil {
		t.Error("logout must delete the credentials")
	}
	r = h.run("auth", "logout")
	wantCode(t, r, ExitOK, "") // nothing left to remove
	var events []string
	for _, e := range h.auditEntries() {
		events = append(events, e.Tool+"/"+string(e.Outcome))
	}
	// Newest first: two logouts, the refused terminal-less login, two
	// successful logins, the 401.
	want := "auth.logout/ok,auth.logout/ok,auth.login/error,auth.login/ok,auth.login/ok,auth.login/error"
	if strings.Join(events, ",") != want {
		t.Errorf("audit events = %v", events)
	}
}

func TestToolsCatalog(t *testing.T) {
	h := newHarness(t)
	r := h.run("tools")
	wantCode(t, r, ExitOK, "")
	d := r.data()
	list := d["tools"].([]any)
	if len(list) != 20 {
		t.Fatalf("%d tools", len(list))
	}
	byID := map[string]map[string]any{}
	for _, it := range list {
		m := it.(map[string]any)
		byID[m["id"].(string)] = m
	}
	submit := byID["intents.submit"]
	if submit["submission"] != true || submit["effective_permission"] != "ask" || submit["cli"] != "h1ctl intents submit" {
		t.Errorf("intents.submit = %v", submit)
	}
	if byID["programs.list"]["effective_permission"] != "allow" || byID["intents.delete"]["effective_permission"] != "deny" {
		t.Error("effective permissions do not follow the defaults")
	}
	if _, ok := byID["reports.create"]["body_schema"].(map[string]any); !ok {
		t.Error("write tools must publish their body schema")
	}

	h.configure(func(c *config.Config) { c.Mode = config.ModeStopped })
	r = h.run("tools", "--lang", "ja")
	for _, it := range r.data()["tools"].([]any) {
		m := it.(map[string]any)
		if m["effective_permission"] != "deny" || m["effective_reason"] != "kill_switch" {
			t.Errorf("%s with the kill switch = %v/%v", m["id"], m["effective_permission"], m["effective_reason"])
		}
	}
	if !strings.Contains(r.stdout, "プログラム") {
		t.Error("--lang ja must translate descriptions")
	}
}

func TestGuideVersionHelp(t *testing.T) {
	h := newHarness(t)
	r := h.run("guide")
	if r.code != 0 || !strings.Contains(r.stdout, "approval_required") || !strings.Contains(r.stdout, "untrusted") {
		t.Errorf("guide = %d %q", r.code, r.stdout)
	}
	r = h.run("version")
	if r.code != 0 || !strings.HasPrefix(r.stdout, "h1ctl 1.2.3\n") || !strings.Contains(r.stdout, "commit:   abc1234") {
		t.Errorf("version = %q", r.stdout)
	}
	r = h.run("version", "--json")
	if r.data()["version"] != "1.2.3" {
		t.Errorf("version --json = %v", r.env)
	}
	for _, args := range [][]string{{}, {"--help"}, {"help"}} {
		r = h.run(args...)
		if r.code != 0 || !strings.Contains(r.stdout, "Unofficial") || !strings.Contains(r.stdout, "intents") {
			t.Errorf("help %v = %d %q", args, r.code, r.stdout)
		}
	}
	r = h.run("intents", "--help")
	if r.code != 0 || !strings.Contains(r.stdout, "submit") || !strings.Contains(r.stdout, "[ask]") {
		t.Errorf("group help = %q", r.stdout)
	}
	r = h.run("reports", "create", "--help")
	if r.code != 0 || !strings.Contains(r.stdout, "vulnerability_information") || !strings.Contains(r.stdout, "--file <path>") {
		t.Errorf("tool help = %q", r.stdout)
	}
}

func TestAuditCommands(t *testing.T) {
	h := newHarness(t)
	h.login()
	h.run("programs", "list")
	h.run("reports", "get", "--id", "123")
	r := h.run("audit")
	wantCode(t, r, ExitOK, "")
	if n := len(r.list()); n != 3 { // started + ok for programs.list, blocked reports.get
		t.Fatalf("audit = %d entries", n)
	}
	r = h.run("audit", "--blocked")
	if l := r.list(); len(l) != 1 || l[0].(map[string]any)["tool"] != "reports.get" {
		t.Errorf("blocked = %v", l)
	}
	r = h.run("audit", "verify")
	wantCode(t, r, ExitOK, "")
	if r.data()["ok"] != true || r.data()["entries"] != float64(3) {
		t.Errorf("verify = %v", r.data())
	}
	data, _ := os.ReadFile(h.store().AuditPath())
	_ = os.WriteFile(h.store().AuditPath(), []byte(strings.Replace(string(data), `"programs.list"`, `"programs.get"`, 1)), 0o600)
	r = h.run("audit", "verify")
	wantCode(t, r, ExitTamper, codeAuditBroken)
}

func TestDoctor(t *testing.T) {
	h := newHarness(t)
	r := h.run("doctor")
	wantCode(t, r, ExitOK, "")
	statuses := map[string]string{}
	for _, c := range r.data()["checks"].([]any) {
		m := c.(map[string]any)
		statuses[m["name"].(string)] = m["status"].(string)
	}
	if statuses["keychain"] != "ok" || statuses["config"] != "warn" || statuses["credentials"] != "warn" || statuses["audit"] != "ok" {
		t.Errorf("first-run doctor = %v", statuses)
	}
	h.login()
	h.configure(func(*config.Config) {})
	r = h.run("doctor")
	wantCode(t, r, ExitOK, "")
	if !strings.Contains(r.stdout, "signature verified") || !strings.Contains(r.stdout, "authenticated request") {
		t.Errorf("healthy doctor = %s", r.stdout)
	}
	_ = os.WriteFile(h.store().ConfigPath(), []byte("{}"), 0o600)
	r = h.run("doctor")
	wantCode(t, r, ExitTamper, "config_tampered")
	if _, ok := r.env["data"].(map[string]any)["checks"]; !ok {
		t.Error("a failing doctor still reports every check")
	}
}

func TestConfigCommandNeedsATerminal(t *testing.T) {
	h := newHarness(t)
	r := h.run("config")
	wantCode(t, r, ExitPolicy, codeInteractiveRequired)
	if len(h.tuiRuns) != 0 {
		t.Fatal("the TUI must not start without a terminal")
	}
	h.tuiTerminal, h.interactive = true, true
	h.tuiSummary = "Saved 1 change: mode normal->read-only"
	r = h.run("config")
	if r.code != 0 || r.stdout != h.tuiSummary+"\n" || len(h.tuiRuns) != 1 || h.tuiRuns[0].Backend == nil {
		t.Errorf("config = %d %q runs=%d", r.code, r.stdout, len(h.tuiRuns))
	}
	r = h.run()
	if r.code != 0 || len(h.tuiRuns) != 2 {
		t.Error("bare h1ctl on a terminal opens the TUI")
	}
}

func TestBackend(t *testing.T) {
	h := newHarness(t)
	var stdout, stderr bytes.Buffer
	b := &backend{a: &app{ctx: t.Context(), env: h.environment(nil, &stdout, &stderr), start: h.now,
		store: h.store(), log: audit.Open(h.store().AuditPath())}}

	if _, err := b.Login(t.Context(), config.Credentials{Username: testUser, Token: "nope"}); err == nil ||
		!strings.Contains(err.Error(), "401") {
		t.Fatalf("Login with a bad token = %v", err)
	}
	acct, err := b.Login(t.Context(), config.Credentials{Username: " " + testUser, Token: testToken + "\n"})
	if err != nil || !acct.LoggedIn || acct.Username != testUser {
		t.Fatalf("Login = %+v %v", acct, err)
	}
	if err := b.TestConnection(t.Context()); err != nil {
		t.Fatal(err)
	}
	progs, err := b.Programs(t.Context())
	if err != nil || len(progs) != 2 || progs[0].Handle != "acme" || strings.ContainsRune(progs[0].Name, 0x1b) {
		t.Fatalf("Programs = %+v %v", progs, err)
	}
	c := config.Default()
	c.Mode = config.ModeReadOnly
	saved, err := b.Save(c, 0)
	if err != nil || saved.Revision != 1 || b.Load().State != config.StateVerified {
		t.Fatalf("Save = %+v %v", saved, err)
	}
	if _, err := b.Save(c, 0); err == nil {
		t.Error("stale revision must conflict")
	}
	entries, _ := b.AuditEntries(10)
	if len(entries) == 0 || entries[0].Tool != "config.save" {
		t.Errorf("config saves must be audited: %+v", entries)
	}
	if res, err := b.VerifyAudit(); err != nil || !res.OK {
		t.Errorf("VerifyAudit = %+v %v", res, err)
	}
	if err := b.Logout(); err != nil {
		t.Fatal(err)
	}
	if acct, _ := b.Account(); acct.LoggedIn {
		t.Error("still logged in after Logout")
	}
}

// Review finding: "evidence -> ~/.aws" shipped in a cloned repository must
// not turn the secrets directory into an upload source.
func TestSymlinkedEvidenceDirectoryIsRefused(t *testing.T) {
	h := newHarness(t)
	h.login()
	h.configure(func(c *config.Config) { c.Tools["intents.attach"] = tools.Allow })
	secrets := filepath.Join(filepath.Dir(h.cwd), "aws")
	_ = os.MkdirAll(secrets, 0o700)
	_ = os.WriteFile(filepath.Join(secrets, "credentials"), []byte("aws_secret_access_key=x"), 0o600)
	_ = os.RemoveAll(filepath.Join(h.cwd, "evidence"))
	if err := os.Symlink(secrets, filepath.Join(h.cwd, "evidence")); err != nil {
		t.Skip("symlinks unavailable:", err)
	}
	r := h.run("intents", "attach", "--id", "55", "--file", "evidence/credentials")
	wantCode(t, r, ExitPolicy, "path_not_allowed")
	if len(h.reqs()) != 0 {
		t.Fatal("a file reached through a symlinked evidence directory was uploaded")
	}
}

func TestPromptShowsAccountAndRealUpload(t *testing.T) {
	h := newHarness(t)
	h.login()
	h.interactive = true
	h.keys = "\r"
	_ = os.WriteFile(filepath.Join(h.cwd, "evidence", "poc.png"), []byte("12345"), 0o600)
	r := h.run("intents", "attach", "--id", "55", "--file", "./evidence/../evidence/poc.png")
	wantCode(t, r, ExitPolicy, codeCancelled)
	real, _ := filepath.EvalSymlinks(filepath.Join(h.cwd, "evidence", "poc.png"))
	p := h.prompts[0]
	if !strings.Contains(p, "@"+testUser) || !strings.Contains(p, real+" (5 bytes)") {
		t.Errorf("prompt must name the account and the real file:\n%s", p)
	}
}

// Review finding: parallel invocations used to pass the hourly cap together.
func TestHourlyCapHoldsUnderParallelInvocations(t *testing.T) {
	h := newHarness(t)
	h.login()
	h.configure(func(c *config.Config) { c.Tools["intents.delete"] = tools.Allow })
	h.route("DELETE", "/v1/hackers/report_intents/55", jsonRoute(200, `{"data":{"id":"55","type":"report-intent"}}`))
	const parallel = 3 * 20 // the destructive cap is 20 per hour
	codes := make(chan int, parallel)
	start := make(chan struct{})
	for range parallel {
		go func() {
			<-start
			var stdout, stderr bytes.Buffer
			codes <- Run(t.Context(), h.environment([]string{"intents", "delete", "--id", "55"}, &stdout, &stderr))
		}()
	}
	close(start)
	ok, limited := 0, 0
	for range parallel {
		switch <-codes {
		case ExitOK:
			ok++
		case ExitRateLimit:
			limited++
		}
	}
	deletes := 0
	for _, q := range h.reqs() {
		if q.Method == "DELETE" {
			deletes++
		}
	}
	if ok != tools.Destructive.HourlyCap() || deletes != ok || limited != parallel-ok {
		t.Fatalf("%d succeeded, %d rate-limited, %d DELETEs sent; want exactly %d sent", ok, limited, deletes,
			tools.Destructive.HourlyCap())
	}
	if res, err := audit.Open(h.store().AuditPath()).Verify(); err != nil || !res.OK {
		t.Fatalf("audit chain after the burst: %+v %v", res, err)
	}
}

// Review finding: XDG_CONFIG_HOME (or HOME) pointed at a copy must not give
// an agent a fresh audit log and policy.
func TestRelocatedConfigDirectoryIsRefused(t *testing.T) {
	h := newHarness(t)
	h.login()
	r := h.run("programs", "list") // first use binds the directory
	wantCode(t, r, ExitOK, "")
	h.dir = filepath.Join(t.TempDir(), "fresh", "h1ctl")
	h.reset()
	r = h.run("programs", "list")
	wantCode(t, r, ExitTamper, "config_tampered")
	if !strings.Contains(r.errField("message"), "config directory changed") || len(h.reqs()) != 0 {
		t.Errorf("relocated run = %s / %d requests", r.stdout, len(h.reqs()))
	}
}

// Review finding: an agent could replace the stored credentials with its
// own account through `auth login --stdin`, directly or after `auth logout`.
func TestCredentialChangesNeedAHuman(t *testing.T) {
	h := newHarness(t)
	h.login()
	h.stdin = "mallory_api\n" + testToken + "\n"
	r := h.run("auth", "login", "--stdin")
	wantCode(t, r, ExitPolicy, codeApprovalRequired)
	if r.errField("hint") != "Ask the user to run: h1ctl auth login" {
		t.Errorf("hint = %q", r.errField("hint"))
	}
	r = h.run("auth", "logout")
	wantCode(t, r, ExitPolicy, codeApprovalRequired)
	if r.errField("hint") != "Ask the user to run: h1ctl auth logout" {
		t.Errorf("hint = %q", r.errField("hint"))
	}
	if c, _ := config.LoadCredentials(h.kr); c.Username != testUser {
		t.Fatalf("stored account = %q: an agent changed the credentials", c.Username)
	}

	h.interactive, h.keys = true, "\r"
	r = h.run("auth", "login", "--stdin")
	wantCode(t, r, ExitPolicy, codeCancelled)
	if !strings.Contains(h.prompts[len(h.prompts)-1], "Replace the stored HackerOne credentials for @"+testUser+" with @mallory_api?") {
		t.Errorf("confirmation = %q", h.prompts[len(h.prompts)-1])
	}
	r = h.run("auth", "logout")
	wantCode(t, r, ExitPolicy, codeCancelled)
	if c, _ := config.LoadCredentials(h.kr); c.Username != testUser {
		t.Fatalf("a declined change still changed the credentials to %q", c.Username)
	}
}

// Flag values may start with a dash (README: --sort -disclosed_at).
func TestFlagValuesMayStartWithADash(t *testing.T) {
	h := newHarness(t)
	r := h.run("hacktivity", "search", "--query", "severity_rating:critical", "--sort", "-disclosed_at",
		"--page-size", "5", "--dry-run")
	wantCode(t, r, ExitOK, "")
	url, _ := r.data()["request"].(map[string]any)["url"].(string)
	want := "https://api.hackerone.com/v1/hackers/hacktivity?page%5Bnumber%5D=1&page%5Bsize%5D=5&queryString=severity_rating%3Acritical&sort=-disclosed_at"
	if url != want {
		t.Errorf("preview url = %q, want %q", url, want)
	}
}
