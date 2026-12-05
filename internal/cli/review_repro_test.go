package cli

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Aero123421/h1ctl/internal/config"
	"github.com/Aero123421/h1ctl/internal/tools"
)

// R01 / Issue #4: reports.get under programs.mode=listed must output the exact
// response whose program membership was verified against the allowlist (1 GET).
func TestReviewProgramCheckMustApplyToReturnedResource(t *testing.T) {
	h := newHarness(t)
	h.login()
	h.configure(func(c *config.Config) {
		c.Tools["reports.get"] = tools.Allow
		c.Programs = config.Programs{Mode: config.ProgramsListed, Allowlist: []string{"acme"}}
	})
	lookups := 0
	h.route("GET", "/v1/hackers/reports/123", func(w http.ResponseWriter, r *http.Request) {
		lookups++
		handle := "acme"
		if lookups > 1 {
			handle = "other"
		}
		jsonRoute(200, `{"data":{"id":"123","type":"report","attributes":{"title":"Report","vulnerability_information":"secret from `+handle+`"},"relationships":{"program":{"data":{"id":"1","type":"program","attributes":{"handle":"`+handle+`"}}}}}}`)(w, r)
	})
	r := h.run("reports", "get", "--id", "123")
	wantCode(t, r, ExitOK, "")
	if lookups != 1 {
		t.Errorf("expected 1 GET (reusing verified response), got %d", lookups)
	}
	if strings.Contains(r.stdout, "secret from other") || !strings.Contains(r.stdout, "secret from acme") {
		t.Fatalf("output did not match verified response: %s", r.stdout)
	}
	if e := h.auditEntries()[0]; e.Program != "acme" {
		t.Errorf("audit program = %q, want acme", e.Program)
	}
}

// R02: dry-run preflight warnings/notes must pass through sanitize.Value so
// bidi/control characters are escaped, length is bounded, and meta.truncated
// reflects truncation.
func TestReviewPreflightWarningsAreSanitizedAndBounded(t *testing.T) {
	h := newHarness(t)
	h.login()
	h.configure(func(c *config.Config) {
		c.Tools["intents.get"] = tools.Allow
	})
	evilJob := "job_\u202e_" + strings.Repeat("x", 3000)
	h.route("GET", "/v1/hackers/report_intents/55", jsonRoute(200, `{"data":{"id":"55","type":"report-intent","attributes":{
		"title":"Draft","state":"ready_to_submit","has_failing_jobs":true,
		"job_status_by_type":{`+mustJSON(t, evilJob)+`:"failed"}
	}}}`))

	r := h.run("intents", "submit", "--id", "55", "--dry-run")
	wantCode(t, r, ExitOK, "")
	pf := r.data()["preflight"].(map[string]any)
	warnings := pf["warnings"].([]any)
	w0 := warnings[0].(string)
	if strings.Contains(w0, "\u202e") {
		t.Errorf("raw bidi U+202E leaked into preflight warning: %q", w0[:min(len(w0), 120)])
	}
	if !strings.Contains(w0, `\u{202E}`) {
		t.Errorf("expected visible \\u{202E} escape in preflight warning: %q", w0[:min(len(w0), 120)])
	}
	if len([]rune(w0)) > 2100 {
		t.Errorf("preflight warning exceeded bound: %d runes", len([]rune(w0)))
	}
	if meta := r.env["meta"].(map[string]any); meta["truncated"] != true {
		t.Errorf("meta.truncated = %v, want true", meta["truncated"])
	}
}

// R03: saving mode=stopped (kill switch) while waiting for human approval must
// abort the command before any HTTP write is sent.
func TestReviewKillSwitchWhileApprovalIsPending(t *testing.T) {
	h := newHarness(t)
	h.login()
	h.configure(func(*config.Config) {})
	h.interactive, h.keys = true, "y"
	h.onPromptRead = func() {
		s := h.store()
		l := s.Load()
		c := l.Config.Clone()
		c.Mode = config.ModeStopped
		if _, err := s.Save(c, l.Config.Revision); err != nil {
			t.Errorf("saving kill switch: %v", err)
		}
	}
	h.stdin = `{"team_handle":"acme","description":"draft body"}`
	r := h.run("intents", "create", "--file", "-")
	wantCode(t, r, ExitPolicy, "kill_switch")
	for _, q := range h.reqs() {
		if q.Method == "POST" {
			t.Fatalf("POST sent after kill switch was saved during approval: %+v", q)
		}
	}
}

// R04: an upload retry after HTTP 429 must resend the approved immutable
// snapshot even if the original file inode is overwritten in place.
func TestReviewUploadRetryUsesApprovedSnapshot(t *testing.T) {
	h := newHarness(t)
	h.login()
	h.maxRetries = 2
	dir := filepath.Join(h.cwd, "evidence")
	att := filepath.Join(dir, "proof.txt")
	writeFile(t, att, "original-content")
	h.configure(func(c *config.Config) {
		c.Tools["intents.attach"] = tools.Allow
	})

	var attempts atomic.Int32
	var received []string
	h.route("POST", "/v1/hackers/report_intents/55/attachments", func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		var body []byte
		if reqs := h.reqs(); len(reqs) > 0 {
			body = reqs[len(reqs)-1].Body
		}
		received = append(received, string(body))
		if n == 1 {
			// Overwrite the same inode in place with same length before retry.
			f, err := os.OpenFile(att, os.O_WRONLY, 0)
			if err == nil {
				_, _ = f.Write([]byte("updated--content"))
				_ = f.Close()
			}
			w.Header().Set("Retry-After", "0")
			jsonRoute(429, `{"errors":[{"status":429,"detail":"slow down"}]}`)(w, r)
			return
		}
		jsonRoute(200, `{"data":{"id":"77","type":"attachment","attributes":{"file_name":"proof.txt","file_size":16}}}`)(w, r)
	})

	r := h.run("intents", "attach", "--id", "55", "--file", "evidence/proof.txt")
	wantCode(t, r, ExitOK, "")
	if attempts.Load() != 2 {
		t.Fatalf("attempts = %d, want 2", attempts.Load())
	}
	for i, body := range received {
		if strings.Contains(body, "updated--content") || !strings.Contains(body, "original-content") {
			t.Fatalf("attempt %d uploaded mutated bytes: %q", i+1, body)
		}
	}
}

// R06: approval detail view keeps the full body without 4000-rune field cutoff
// so the human can page to the very end before approving.
func TestReviewFullInputIncludesTail(t *testing.T) {
	h := newHarness(t)
	h.login()
	tail := "UNIQUE_TAIL_MARKER_98765"
	longBody := strings.Repeat("A", 5000) + "\n" + tail
	doc, _ := json.Marshal(map[string]any{
		"team_handle":               "acme",
		"title":                     "Long report",
		"vulnerability_information": longBody,
		"impact":                    "high",
	})
	h.stdin = string(doc)
	h.interactive = true
	// Press v several times to page through all detail pages, then cancel.
	h.keys = "vvvv\r"
	r := h.run("reports", "create", "--file", "-")
	wantCode(t, r, ExitPolicy, codeCancelled)
	if len(h.prompts) != 1 {
		t.Fatalf("prompts = %d, want 1", len(h.prompts))
	}
	if !strings.Contains(h.prompts[0], tail) {
		t.Errorf("full input view never showed tail marker %q", tail)
	}
}

// Issue #5: write 502 must not advise blind retry ("Try again later.").
func TestWrite502HintDoesNotSuggestBlindRetry(t *testing.T) {
	h := newHarness(t)
	h.login()
	h.configure(func(c *config.Config) {
		c.Tools["intents.create"] = tools.Allow
	})
	h.route("POST", "/v1/hackers/report_intents", jsonRoute(502, `{"errors":[{"status":502,"detail":"Bad Gateway"}]}`))
	h.stdin = `{"team_handle":"acme","description":"draft"}`
	r := h.run("intents", "create", "--file", "-")
	wantCode(t, r, ExitAPI, codeServer)
	hint := r.errField("hint")
	if strings.Contains(hint, "Try again later") {
		t.Errorf("write 502 hint suggests blind retry: %q", hint)
	}
	if !strings.Contains(hint, "may have already processed") {
		t.Errorf("write 502 hint should warn about uncertain write state: %q", hint)
	}
}

// C01: under programs.mode=listed, private or unknown-state programs not in
// the allowlist are blocked on programs.get, scopes.list/exclusions, and
// weaknesses.list (without leaking state), and filtered from programs.list
// with page.items adjusted.
func TestReviewPrivateProgramPolicyBlockedUnderListedMode(t *testing.T) {
	h := newHarness(t)
	h.login()
	h.configure(func(c *config.Config) {
		c.Programs = config.Programs{Mode: config.ProgramsListed, Allowlist: []string{"acme"}}
	})
	h.route("GET", "/v1/hackers/programs/secretcorp", jsonRoute(200,
		`{"id":"99","type":"program","attributes":{"handle":"secretcorp","state":"private_mode","policy":"CONFIDENTIAL_NDA"}}`))
	r := h.run("programs", "get", "--program", "secretcorp")
	wantCode(t, r, ExitPolicy, "program_not_allowed")
	if strings.Contains(r.stdout, "CONFIDENTIAL_NDA") || strings.Contains(r.stdout, "private_mode") {
		t.Fatalf("private program policy or state leaked: %s", r.stdout)
	}

	// Missing state also fails closed under listed mode.
	h.route("GET", "/v1/hackers/programs/unknownprog", jsonRoute(200,
		`{"id":"100","type":"program","attributes":{"handle":"unknownprog","policy":"NDA"}}`))
	rMissing := h.run("programs", "get", "--program", "unknownprog")
	wantCode(t, rMissing, ExitPolicy, "program_not_allowed")

	// Sibling PublicRead handle-scoped tools (scopes.list) also block private programs.
	h.route("GET", "/v1/hackers/programs/secretcorp/structured_scopes", jsonRoute(200,
		`{"data":[{"id":"1","type":"structured-scope","attributes":{"asset_identifier":"internal.secretcorp.local"}}]}`))
	rScopes := h.run("scopes", "list", "--program", "secretcorp")
	wantCode(t, rScopes, ExitPolicy, "program_not_allowed")
	if strings.Contains(rScopes.stdout, "internal.secretcorp.local") {
		t.Fatalf("private program scope leaked via scopes.list: %s", rScopes.stdout)
	}

	// programs.list filters unlisted private/unknown-state programs and adjusts page.items.
	h.route("GET", "/v1/hackers/programs", jsonRoute(200, `{"data":[
		{"id":"1","type":"program","attributes":{"handle":"pub","state":"public_mode"}},
		{"id":"2","type":"program","attributes":{"handle":"acme","state":"soft_launched"}},
		{"id":"3","type":"program","attributes":{"handle":"secretcorp","state":"private_mode","policy":"NDA"}},
		{"id":"4","type":"program","attributes":{"handle":"nostate"}}
	],"links":{}}`))
	rList := h.run("programs", "list", "--all")
	wantCode(t, rList, ExitOK, "")
	if strings.Contains(rList.stdout, "secretcorp") || strings.Contains(rList.stdout, "nostate") ||
		!strings.Contains(rList.stdout, "pub") || !strings.Contains(rList.stdout, "acme") {
		t.Errorf("programs.list did not filter unlisted private/unknown programs: %s", rList.stdout)
	}
	if pg, ok := rList.env["page"].(map[string]any); ok {
		if items, ok := pg["items"].(float64); ok && items != 2 {
			t.Errorf("programs.list --all page.items = %v, want 2 (no hidden count leak)", items)
		}
	}
}
