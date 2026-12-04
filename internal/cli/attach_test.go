package cli

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Aero123421/h1ctl/internal/config"
	"github.com/Aero123421/h1ctl/internal/tools"
)

// writeFile creates path, and its parent directories, holding content.
func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// symlinkOrSkip creates link -> target, skipping the test where the OS does
// not let this user create symlinks.
func symlinkOrSkip(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Skip("symlinks unavailable:", err)
	}
}

// Review finding M1: the upload re-opened the allowed directory by path, so
// replacing an ancestor of it with a symlink while the human read the prompt
// made h1ctl upload a file from outside the boundary.
func TestAncestorSwapDuringApprovalCannotRedirectTheUpload(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows refuses to rename a directory while h1ctl holds it open")
	}
	h := newHarness(t)
	h.login()
	h.configure(func(c *config.Config) { c.Constraints.AllowedAttachDirs = []string{"evidence/sub"} })
	evidence := filepath.Join(h.cwd, "evidence")
	writeFile(t, filepath.Join(evidence, "sub", "poc.png"), "checked file A")
	outside := filepath.Join(filepath.Dir(h.cwd), "outside")
	writeFile(t, filepath.Join(outside, "sub", "poc.png"), "outside file B")
	symlinkOrSkip(t, outside, filepath.Join(t.TempDir(), "probe"))

	h.interactive, h.keys = true, "y"
	h.onPromptRead = func() {
		if err := os.Rename(evidence, evidence+".orig"); err != nil {
			t.Errorf("moving evidence away: %v", err)
		}
		if err := os.Symlink(outside, evidence); err != nil {
			t.Errorf("linking evidence to the outside directory: %v", err)
		}
	}
	r := h.run("intents", "attach", "--id", "55", "--file", "evidence/sub/poc.png")
	var uploads []string
	for _, q := range h.reqs() {
		if q.Method == "POST" {
			uploads = append(uploads, string(q.Body))
		}
	}
	if len(uploads) != 1 || strings.Contains(uploads[0], "outside file B") || !strings.Contains(uploads[0], "checked file A") {
		t.Fatalf("uploads = %q, want exactly the checked file A", uploads)
	}
	wantCode(t, r, ExitOK, "")
}

// Review finding M12: a dry run describes the file it would upload only when
// the policy accepts it, and never stats a path it rejected.
func TestAttachDryRunDescribesOnlyAcceptedFiles(t *testing.T) {
	h := newHarness(t)
	h.login()
	writeFile(t, filepath.Join(h.cwd, "evidence", "poc.png"), "12345")
	secret := filepath.Join(filepath.Dir(h.cwd), "secret.png")
	writeFile(t, secret, "TOP SECRET")
	const url = "https://api.hackerone.com/v1/hackers/report_intents/55/attachments"

	r := h.run("intents", "attach", "--id", "55", "--file", "evidence/poc.png", "--dry-run")
	wantCode(t, r, ExitOK, "")
	d := r.data()
	req, _ := d["request"].(map[string]any)
	body, _ := req["body"].(map[string]any)
	part, _ := body["multipart"].(map[string]any)
	if d["decision"] != "ask" || req["method"] != "POST" || req["url"] != url ||
		part["file_name"] != "poc.png" || part["size"] != float64(5) {
		t.Errorf("dry run of an allowed file = %s", r.stdout)
	}

	for name, path := range map[string]string{"outside": secret, "missing": "evidence/nope.png"} {
		r := h.run("intents", "attach", "--id", "55", "--file", path, "--dry-run")
		wantCode(t, r, ExitOK, "")
		d := r.data()
		req, _ := d["request"].(map[string]any)
		if d["decision"] != "deny" || d["reason"] != "path_not_allowed" || req["method"] != "POST" || req["url"] != url {
			t.Errorf("%s: dry run = %s", name, r.stdout)
		}
		if _, ok := req["body"]; ok {
			t.Errorf("%s: a rejected attachment must not be described: %v", name, req)
		}
	}
	if n := len(h.reqs()); n != 0 {
		t.Errorf("dry runs sent %d requests", n)
	}
}

// Review finding M1: each component of a relative allowed directory must be
// a real directory, so no link in it can move the boundary after the check.
func TestAllowedDirectoryReachedThroughASymlinkIsRefused(t *testing.T) {
	h := newHarness(t)
	h.login()
	h.configure(func(c *config.Config) {
		c.Tools["intents.attach"] = tools.Allow
		c.Constraints.AllowedAttachDirs = []string{"link/evidence"}
	})
	writeFile(t, filepath.Join(h.cwd, "real", "evidence", "poc.png"), "png")
	symlinkOrSkip(t, filepath.Join(h.cwd, "real"), filepath.Join(h.cwd, "link"))

	r := h.run("intents", "attach", "--id", "55", "--file", "link/evidence/poc.png")
	wantCode(t, r, ExitPolicy, "path_not_allowed")
	if n := len(h.reqs()); n != 0 {
		t.Errorf("a file under a symlinked allowed directory was uploaded (%d requests)", n)
	}
}

// Review finding M1: the attachment and its allowed directories stay open
// from the policy check to the upload, so every way a call ends must close
// them.
func TestAttachmentHandlesAreReleasedOnEveryPath(t *testing.T) {
	if _, err := os.Stat("/proc/self/fd"); err != nil {
		t.Skip("needs /proc/self/fd to list open descriptors")
	}
	h := newHarness(t)
	h.login()
	writeFile(t, filepath.Join(h.cwd, "evidence", "poc.png"), "png")
	attach := []string{"intents", "attach", "--id", "55", "--file", "evidence/poc.png"}

	wantCode(t, h.run(attach...), ExitPolicy, codeApprovalRequired)
	wantCode(t, h.run(append(attach, "--dry-run")...), ExitOK, "")
	h.interactive, h.keys = true, "\r"
	wantCode(t, h.run(attach...), ExitPolicy, codeCancelled)
	h.keys = "y"
	wantCode(t, h.run(attach...), ExitOK, "")
	h.configure(func(c *config.Config) {
		c.Programs = config.Programs{Mode: config.ProgramsListed, Allowlist: []string{"acme"}}
	})
	h.route("GET", "/v1/hackers/report_intents/66", jsonRoute(200, `{"data":{"id":"66","type":"report-intent",
		"attributes":{"title":"t"},"relationships":{"program":{"data":{"id":"2","type":"program","attributes":{"handle":"other"}}}}}}`))
	wantCode(t, h.run("intents", "attach", "--id", "66", "--file", "evidence/poc.png"), ExitPolicy, "program_not_allowed")

	project, err := filepath.EvalSymlinks(h.cwd)
	if err != nil {
		t.Fatal(err)
	}
	fds, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	for _, fd := range fds {
		target, err := os.Readlink(filepath.Join("/proc/self/fd", fd.Name()))
		if err == nil && strings.HasPrefix(target, project) {
			t.Errorf("descriptor %s is still open on %s", fd.Name(), target)
		}
	}
}

// The prompt shows the size of the file the policy checked. A file that
// grows or shrinks while the human reads the prompt is not sent: what goes
// out must be what was approved.
func TestAttachmentChangedDuringApprovalIsNotSent(t *testing.T) {
	h := newHarness(t)
	h.login()
	poc := filepath.Join(h.cwd, "evidence", "poc.png")
	writeFile(t, poc, "approved")
	h.interactive, h.keys = true, "y"
	h.onPromptRead = func() {
		f, err := os.OpenFile(poc, os.O_APPEND|os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = f.WriteString(" plus text nobody approved")
		_ = f.Close()
	}
	r := h.run("intents", "attach", "--id", "55", "--file", "evidence/poc.png")
	wantCode(t, r, ExitPolicy, "path_not_allowed")
	if !strings.Contains(r.errField("message"), "changed") {
		t.Errorf("message = %q, want it to say the file changed after the check", r.errField("message"))
	}
	for _, q := range h.reqs() {
		if q.Method == "POST" {
			t.Fatalf("a file changed after approval was uploaded: %q", q.Body)
		}
	}
}
