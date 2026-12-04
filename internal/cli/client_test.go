package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Aero123421/h1ctl/internal/config"
	"github.com/Aero123421/h1ctl/internal/h1api"
)

// Review finding H3: programs list and get return public program data only.
// Fields about the calling account never reach the agent, at any depth and
// even when --fields names them.
func TestProgramReadsNeverShowAccountFields(t *testing.T) {
	h := newHarness(t)
	h.login()
	program := func(id, handle string) string {
		return `{"id":"` + id + `","type":"program","attributes":{"handle":"` + handle + `","submission_state":"open",
			"bounty_earned_for_user":4242.5,"number_of_reports_for_user":1717,"bookmarked":true,
			"invited_at":"2026-01-02T03:04:05Z","accepted_at":"2026-01-03T03:04:05Z","user_role":"role-xyz"},
			"relationships":{"stats":{"data":{"id":"9","type":"stats","attributes":{"public_reports":5,
			"reports_count_for_user":2323,"user_notes":"note-xyz"}}}}}`
	}
	h.route("GET", "/v1/hackers/programs", jsonRoute(200, `{"data":[`+program("1", "acme")+`,`+program("2", "other")+`],"links":{}}`))
	h.route("GET", "/v1/hackers/programs/acme", jsonRoute(200, `{"data":`+program("1", "acme")+`}`))
	private := []string{"bounty_earned_for_user", "number_of_reports_for_user", "bookmarked", "invited_at", "accepted_at",
		"user_role", "reports_count_for_user", "user_notes", "4242.5", "1717", "2323", "2026-01-02", "2026-01-03",
		"role-xyz", "note-xyz"}
	const fields = "handle,bounty_earned_for_user,number_of_reports_for_user,bookmarked"
	for _, args := range [][]string{
		{"programs", "list"},
		{"programs", "list", "--all"},
		{"programs", "get", "--program", "acme"},
		{"programs", "list", "--fields", fields},
		{"programs", "get", "--program", "acme", "--fields", fields},
	} {
		r := h.run(args...)
		wantCode(t, r, ExitOK, "")
		if !strings.Contains(r.stdout, `"handle":"acme"`) {
			t.Errorf("%v: the public handle is missing: %s", args, r.stdout)
		}
		for _, p := range private {
			if strings.Contains(r.stdout, p) {
				t.Errorf("%v: account-specific %q reached the agent: %s", args, p, r.stdout)
			}
		}
	}
	if r := h.run("programs", "get", "--program", "acme"); !strings.Contains(r.stdout, `"public_reports":5`) {
		t.Errorf("public fields next to the removed ones must stay: %s", r.stdout)
	}
}

// Review finding M9: every h1ctl process shares HackerOne's rate windows
// through one owner-only state file in the config directory.
func TestRateLimitStateLivesInTheConfigDir(t *testing.T) {
	h := newHarness(t)
	h.login()
	for range 2 {
		wantCode(t, h.run("programs", "list"), ExitOK, "")
	}
	states, err := filepath.Glob(filepath.Join(h.dir, "ratelimit-*.json"))
	if err != nil || len(states) != 1 {
		t.Fatalf("rate-limit state files in the config dir = %v %v, want one for the account", states, err)
	}
	fi, err := os.Stat(states[0])
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Errorf("%s has mode %v, want 0600", states[0], fi.Mode().Perm())
	}
}

// Review finding M10: a 429 whose Retry-After is longer than h1ctl waits on
// its own fails at once, naming the wait, instead of retrying early. The
// client keeps h1ctl's own retry settings here, and the deadline would end
// any retry wait.
func TestLongRetryAfterFailsAtOnceAndNamesTheWait(t *testing.T) {
	h := newHarness(t)
	h.login()
	h.route("GET", "/v1/hackers/programs", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Retry-After", "3600")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = io.WriteString(w, `{"errors":[{"status":429,"detail":"slow down"}]}`)
	})
	var stdout, stderr bytes.Buffer
	env := h.environment([]string{"programs", "list"}, &stdout, &stderr)
	env.NewClient = func(c config.Credentials, o h1api.Options) (*h1api.Client, error) {
		return h1api.NewForTesting(h.srv.URL, c, o)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	r := result{code: Run(ctx, env), stdout: stdout.String(), stderr: stderr.String()}
	if err := json.Unmarshal(stdout.Bytes(), &r.env); err != nil {
		t.Fatalf("stdout is not JSON: %v\n%s", err, r.stdout)
	}
	wantCode(t, r, ExitRateLimit, codeAPIRateLimited)
	if !strings.Contains(r.errField("message"), "1h0m0s") || !strings.Contains(r.errField("hint"), "1h0m0s") {
		t.Errorf("message %q / hint %q must name the 1h wait", r.errField("message"), r.errField("hint"))
	}
	if n := len(h.reqs()); n != 1 {
		t.Errorf("%d requests sent, want 1: a long Retry-After is not retried early", n)
	}
}
