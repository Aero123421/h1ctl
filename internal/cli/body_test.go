package cli

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Aero123421/h1ctl/internal/audit"
	"github.com/Aero123421/h1ctl/internal/config"
	"github.com/Aero123421/h1ctl/internal/tools"
)

// tattleReader fails the test if anything reads it.
type tattleReader struct{ t *testing.T }

func (r tattleReader) Read([]byte) (int, error) {
	r.t.Error("a denied call read the request body from stdin")
	return 0, io.EOF
}

// TestDeniedCallsNeverReadTheBody checks that a call stopped by steps 1-5
// never opens --file, so it cannot reveal which files exist or the JSON key
// names inside them.
func TestDeniedCallsNeverReadTheBody(t *testing.T) {
	h := newHarness(t)
	h.login()
	_ = os.WriteFile(filepath.Join(h.cwd, "creds.json"), []byte(`{"aws_secret_access_key":"AKIAEXAMPLE"}`), 0o600)
	denials := []struct {
		name   string
		mutate func(*config.Config)
		code   string
	}{
		{"kill switch", func(c *config.Config) { c.Mode = config.ModeStopped }, "kill_switch"},
		{"read-only", func(c *config.Config) { c.Mode = config.ModeReadOnly }, "read_only_mode"},
		{"policy deny", func(c *config.Config) { c.Mode = config.ModeNormal; c.Tools["intents.create"] = tools.Deny }, "policy_deny"},
	}
	for _, d := range denials {
		h.configure(d.mutate)
		for _, file := range []string{"creds.json", "does-not-exist.json"} {
			r := h.run("intents", "create", "--program", "acme", "--file", file)
			if r.code != ExitPolicy || r.errCode() != d.code {
				t.Errorf("%s, --file %s: exit %d %q, want the policy denial %q", d.name, file, r.code, r.errCode(), d.code)
			}
			if strings.Contains(r.stdout, "aws_secret_access_key") || strings.Contains(r.stdout, "no such file") {
				t.Errorf("%s: a denied call revealed the file: %s", d.name, r.stdout)
			}
		}
		var stdout, stderr bytes.Buffer
		env := h.environment([]string{"intents", "create", "--program", "acme", "--file", "-"}, &stdout, &stderr)
		env.Stdin = tattleReader{t}
		if code := Run(context.Background(), env); code != ExitPolicy {
			t.Errorf("%s with --file -: exit %d, want %d", d.name, code, ExitPolicy)
		}
	}
	if n := len(h.reqs()); n != 0 {
		t.Errorf("denied calls sent %d requests", n)
	}
}

// TestBodyDerivedAuditFields checks that the audit entry of a call whose
// body is read after the precheck still carries the program from
// team_handle and a digest that covers the body.
func TestBodyDerivedAuditFields(t *testing.T) {
	h := newHarness(t)
	h.login()
	h.configure(func(c *config.Config) { c.Tools["intents.create"] = tools.Allow })
	h.stdin = `{"description":"one","team_handle":"Acme"}`
	wantCode(t, h.run("intents", "create", "--file", "-"), ExitOK, "")
	h.stdin = `{"description":"two","team_handle":"Acme"}`
	wantCode(t, h.run("intents", "create", "--file", "-"), ExitOK, "")
	var done []audit.Entry
	for _, e := range h.auditEntries() {
		if e.Tool == "intents.create" && e.Outcome == audit.OutcomeOK {
			done = append(done, e)
		}
	}
	if len(done) != 2 || done[0].Program != "acme" || done[1].Program != "acme" {
		t.Fatalf("audit entries must carry the program from team_handle: %+v", done)
	}
	if done[0].InputHash == done[1].InputHash {
		t.Error("the input hash must cover the request body: two different bodies hashed the same")
	}
}

// TestDeniedDryRunNeverReadsTheBody checks that a --dry-run of a body tool
// that steps 1-5 deny still reports the verdict (exit 0) without opening
// --file, so its preview shows the method and URL but no body.
func TestDeniedDryRunNeverReadsTheBody(t *testing.T) {
	h := newHarness(t)
	h.login()
	h.configure(func(c *config.Config) { c.Mode = config.ModeStopped })
	_ = os.WriteFile(filepath.Join(h.cwd, "creds.json"), []byte(`{"aws_secret_access_key":"AKIAEXAMPLE"}`), 0o600)
	for _, file := range []string{"creds.json", "does-not-exist.json"} {
		r := h.run("intents", "create", "--program", "acme", "--file", file, "--dry-run")
		wantCode(t, r, ExitOK, "")
		d := r.data()
		req, _ := d["request"].(map[string]any)
		if d["decision"] != "deny" || d["reason"] != "kill_switch" || req["method"] != "POST" ||
			req["url"] != "https://api.hackerone.com/v1/hackers/report_intents" {
			t.Errorf("--file %s: dry run = %s", file, r.stdout)
		}
		if _, ok := req["body"]; ok {
			t.Errorf("--file %s: the preview of a denied call shows a body: %v", file, req)
		}
		if strings.Contains(r.stdout, "aws_secret_access_key") || strings.Contains(r.stdout, "no such file") {
			t.Errorf("--file %s: a denied dry run revealed the file: %s", file, r.stdout)
		}
	}
	var stdout, stderr bytes.Buffer
	env := h.environment([]string{"intents", "create", "--program", "acme", "--file", "-", "--dry-run"}, &stdout, &stderr)
	env.Stdin = tattleReader{t}
	if code := Run(context.Background(), env); code != ExitOK {
		t.Errorf("--file - --dry-run: exit %d, want %d", code, ExitOK)
	}
	if n := len(h.reqs()); n != 0 {
		t.Errorf("denied dry runs sent %d requests", n)
	}
}

// A tool at its hourly cap is denied before --file is read, like a call
// that steps 1-5 deny: the cap needs only the audit log.
func TestCappedToolNeverReadsTheBody(t *testing.T) {
	h := newHarness(t)
	h.login()
	h.configure(func(c *config.Config) { c.Tools["intents.create"] = tools.Allow })
	h.fillAudit("intents.create", tools.Drafts.HourlyCap())
	r := h.run("intents", "create", "--program", "acme", "--file", "does-not-exist.json")
	wantCode(t, r, ExitRateLimit, "rate_limited")
	var stdout, stderr bytes.Buffer
	env := h.environment([]string{"intents", "create", "--program", "acme", "--file", "-"}, &stdout, &stderr)
	env.Stdin = tattleReader{t}
	if code := Run(context.Background(), env); code != ExitRateLimit {
		t.Errorf("capped call with --file -: exit %d, want %d", code, ExitRateLimit)
	}
}
