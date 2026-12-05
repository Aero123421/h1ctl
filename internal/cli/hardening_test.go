package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Aero123421/h1ctl/internal/audit"
	"github.com/Aero123421/h1ctl/internal/config"
	"github.com/Aero123421/h1ctl/internal/tools"
)

func TestProgramsGetBareResourceReturnsPolicy(t *testing.T) {
	h := newHarness(t)
	h.login()
	h.route("GET", "/v1/hackers/programs/gitlab", jsonRoute(200, `{
		"id": "13011",
		"type": "program",
		"attributes": {
			"handle": "gitlab",
			"name": "GitLab",
			"policy": "# Scope & Rules\nDo not run automated scanners."
		}
	}`))
	r := h.run("programs", "get", "--program", "GitLab")
	wantCode(t, r, ExitOK, "")
	d := r.data()
	if d["handle"] != "gitlab" || !strings.Contains(d["policy"].(string), "Do not run automated scanners.") {
		t.Fatalf("programs get bare resource = %v", d)
	}
	if reqs := h.reqs(); len(reqs) != 1 || reqs[0].Path != "/v1/hackers/programs/gitlab" {
		t.Fatalf("requests = %+v, want lowercase /v1/hackers/programs/gitlab", reqs)
	}
}

func TestHacktivityPageSizeCapAndEmptyFileRejected(t *testing.T) {
	h := newHarness(t)
	h.login()
	r := h.run("hacktivity", "search", "--page-size", "51")
	wantCode(t, r, ExitUsage, codeUsage)
	if n := len(h.reqs()); n != 0 {
		t.Errorf("page-size 51 sent %d requests", n)
	}

	r = h.run("intents", "create", "--program", "acme", "--file", "")
	wantCode(t, r, ExitUsage, codeUsage)
}

func TestNonToolHelpAndVersionFlags(t *testing.T) {
	h := newHarness(t)
	for _, args := range [][]string{
		{"auth", "--help"},
		{"auth", "login", "--help"},
		{"auth", "logout", "--help"},
		{"auth", "status", "--help"},
		{"config", "--help"},
		{"doctor", "--help"},
		{"audit", "--help"},
		{"audit", "verify", "--help"},
		{"tools", "--help"},
		{"guide", "--help"},
		{"version", "--help"},
		{"help", "auth"},
		{"help", "config"},
		{"help", "doctor"},
		{"help", "audit"},
		{"help", "tools"},
		{"help", "guide"},
		{"help", "version"},
	} {
		r := h.run(args...)
		if r.code != ExitOK || !strings.Contains(r.stdout, "Usage:") {
			t.Errorf("%v = exit %d stdout=%q stderr=%q", args, r.code, r.stdout, r.stderr)
		}
	}

	// Extra arguments to help are rejected.
	r := h.run("help", "auth", "extra")
	wantCode(t, r, ExitUsage, codeUsage)

	// --version --json forwards flags to runVersion.
	r = h.run("--version", "--json")
	wantCode(t, r, ExitOK, "")
	if r.data()["version"] != "1.2.3" {
		t.Errorf("--version --json = %v", r.env)
	}
}

func TestAuditOutputIsSanitized(t *testing.T) {
	h := newHarness(t)
	log := audit.Open(h.store().AuditPath())
	if _, err := log.Append(audit.Entry{
		Tool:     "programs.get",
		Program:  "evil\x1b[31mprog",
		Decision: audit.DecisionAllow,
		Reason:   "ok\u202ereason",
		Outcome:  audit.OutcomeOK,
	}); err != nil {
		t.Fatal(err)
	}
	r := h.run("audit")
	wantCode(t, r, ExitOK, "")
	if strings.Contains(r.stdout, "\x1b") || strings.Contains(r.stdout, "\u202e") {
		t.Errorf("audit output contained raw control/bidi bytes: %q", r.stdout)
	}
}

func TestDoctorSkipsAPIPingWhenConfigTampered(t *testing.T) {
	h := newHarness(t)
	h.login()
	h.configure(func(*config.Config) {})
	data, _ := os.ReadFile(h.store().ConfigPath())
	_ = os.WriteFile(h.store().ConfigPath(), []byte(strings.Replace(string(data), `"deny"`, `"allow"`, 1)), 0o600)

	r := h.run("doctor")
	if r.code != ExitTamper {
		t.Fatalf("doctor exit = %d, want ExitTamper", r.code)
	}
	if n := len(h.reqs()); n != 0 {
		t.Errorf("tampered doctor sent %d HTTP requests, want 0", n)
	}
}

func TestAuthLogoutReportsEnvOverride(t *testing.T) {
	h := newHarness(t)
	h.env[config.EnvUsername] = testUser
	h.env[config.EnvToken] = testToken
	r := h.run("auth", "logout")
	wantCode(t, r, ExitOK, "")
	if r.data()["logged_in"] != true || r.data()["source"] != "env" {
		t.Errorf("auth logout with env vars = %v, want logged_in: true, source: env", r.data())
	}
}

func TestAttachmentTOCTOUContentSwapRejected(t *testing.T) {
	h := newHarness(t)
	h.login()
	dir := filepath.Join(t.TempDir(), "poc")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	att := filepath.Join(dir, "proof.txt")
	if err := os.WriteFile(att, []byte("original-content"), 0o600); err != nil {
		t.Fatal(err)
	}
	h.configure(func(c *config.Config) {
		c.Constraints.AllowedAttachDirs = []string{dir}
		c.Tools["intents.attach"] = tools.Ask
	})
	h.interactive, h.keys = true, "y"
	// Overwrite file with same-length different content while prompt is open
	// (would defeat a size-only check, caught by SHA-256 verification).
	h.onPromptRead = func() {
		_ = os.WriteFile(att, []byte("EVIL-NEW-content"), 0o600)
	}
	r := h.run("intents", "attach", "--id", "55", "--file", att)
	wantCode(t, r, ExitPolicy, "path_not_allowed")
	for _, q := range h.reqs() {
		if q.Method == "POST" {
			t.Errorf("swapped attachment was uploaded: %+v", q)
		}
	}
}
