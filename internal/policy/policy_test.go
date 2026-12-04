package policy

import (
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Aero123421/h1ctl/internal/config"
	"github.com/Aero123421/h1ctl/internal/tools"
)

func mustTool(t testing.TB, id tools.ID) tools.Tool {
	t.Helper()
	tl, ok := tools.Lookup(id)
	if !ok {
		t.Fatalf("unknown tool %s", id)
	}
	return tl
}

// input returns a verified, default-config input that passes every step
// for a public read.
func input(t testing.TB, id tools.ID) Input {
	return Input{Tool: mustTool(t, id), State: config.StateVerified, Config: config.Default()}
}

func TestEvaluationOrderAndCodes(t *testing.T) {
	type tc struct {
		name    string
		tool    tools.ID
		mutate  func(*Input)
		verdict Verdict
		code    Code
		step    Step
	}
	cases := []tc{
		{"public read allowed", "programs.list", nil, Allow, CodeAllowed, StepRateLimit},
		{"private read asks", "reports.get", nil, Ask, CodeAskPolicy, StepRateLimit},
		{"destructive denied by default", "intents.delete", nil, Deny, CodePolicyDeny, StepToolPolicy},
		{"human-only asks with the human gate", "intents.submit", nil, Ask, CodeHumanOnly, StepRateLimit},
		{"tamper beats everything", "programs.list", func(in *Input) {
			in.State, in.StateProblem = config.StateTampered, "signature does not match"
			in.Config.Mode = config.ModeStopped
		}, Deny, CodeConfigTampered, StepTamper},
		{"unverifiable fails closed", "programs.list", func(in *Input) { in.State = config.StateUnverifiable },
			Deny, CodeConfigUnverifiable, StepTamper},
		{"kill switch beats read-only", "programs.list", func(in *Input) {
			in.Config.Mode = config.ModeStopped
			in.ForceReadOnly = true
		}, Deny, CodeKillSwitch, StepKillSwitch},
		{"read-only mode blocks writes", "intents.create", func(in *Input) { in.Config.Mode = config.ModeReadOnly },
			Deny, CodeReadOnlyMode, StepReadOnly},
		{"read-only mode keeps reads", "reports.get", func(in *Input) { in.Config.Mode = config.ModeReadOnly },
			Ask, CodeAskPolicy, StepRateLimit},
		{"forced read-only blocks writes even when allowed", "intents.create", func(in *Input) {
			in.Config.Tools["intents.create"] = tools.Allow
			in.ForceReadOnly, in.ForceReason = true, "credentials came from H1_USERNAME/H1_API_TOKEN"
		}, Deny, CodeReadOnlyForced, StepReadOnly},
		{"forced read-only blocks human-only", "reports.create", func(in *Input) { in.ForceReadOnly = true },
			Deny, CodeReadOnlyForced, StepReadOnly},
		{"human-only can be denied", "intents.submit", func(in *Input) { in.Config.Tools["intents.submit"] = tools.Deny },
			Deny, CodePolicyDeny, StepToolPolicy},
		{"human-only allow in config is still ask", "intents.submit", func(in *Input) { in.Config.Tools["intents.submit"] = tools.Allow },
			Ask, CodeHumanOnly, StepRateLimit},
		{"tool missing from config is denied", "programs.list", func(in *Input) { delete(in.Config.Tools, "programs.list") },
			Deny, CodePolicyDeny, StepToolPolicy},
		{"allowlist ignores public reads", "scopes.list", func(in *Input) {
			in.Config.Programs.Mode = config.ProgramsListed
		}, Allow, CodeAllowed, StepRateLimit},
		{"allowlist ignores cross-program tools", "reports.list", func(in *Input) {
			in.Config.Programs.Mode = config.ProgramsListed
		}, Ask, CodeAskPolicy, StepRateLimit},
		{"allowlist rejects unlisted program", "reports.get", func(in *Input) {
			in.Config.Programs = config.Programs{Mode: config.ProgramsListed, Allowlist: []string{"acme"}}
			in.Program = ProgramFact{Handle: "evilcorp"}
		}, Deny, CodeProgramNotAllowed, StepProgramAllowlist},
		{"allowlist matches case-insensitively", "reports.get", func(in *Input) {
			in.Config.Programs = config.Programs{Mode: config.ProgramsListed, Allowlist: []string{"acme"}}
			in.Program = ProgramFact{Handle: "ACME"}
		}, Ask, CodeAskPolicy, StepRateLimit},
		{"unresolved program fails closed", "intents.update", func(in *Input) {
			in.Config.Programs = config.Programs{Mode: config.ProgramsListed, Allowlist: []string{"acme"}}
			in.Program = ProgramFact{Problem: "HackerOne returned 404"}
		}, Deny, CodeProgramUnresolved, StepProgramAllowlist},
		{"rate cap reached", "programs.list", func(in *Input) { in.CallsLastHour = 300 },
			Deny, CodeRateLimited, StepRateLimit},
		{"one below the cap passes", "programs.list", func(in *Input) { in.CallsLastHour = 299 },
			Allow, CodeAllowed, StepRateLimit},
		{"policy deny beats rate cap", "intents.delete", func(in *Input) { in.CallsLastHour = 1000 },
			Deny, CodePolicyDeny, StepToolPolicy},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := input(t, c.tool)
			in.Config = in.Config.Clone()
			if c.mutate != nil {
				c.mutate(&in)
			}
			d := Evaluate(in)
			if d.Verdict != c.verdict || d.Code != c.code || d.Step != c.step {
				t.Fatalf("got %s/%s/step %d (%s), want %s/%s/step %d", d.Verdict, d.Code, d.Step, d.Message, c.verdict, c.code, c.step)
			}
			if d.Message == "" {
				t.Error("every decision needs a message")
			}
			if d.HumanOnly != in.Tool.HumanOnly() {
				t.Error("HumanOnly flag must follow the tool")
			}
		})
	}
}

func TestPrecheckNeedsNoFacts(t *testing.T) {
	// A call that will be denied in steps 1-5 must be decided by Precheck
	// alone, so the caller never performs I/O for it.
	in := input(t, "intents.update")
	in.Config.Mode = config.ModeStopped
	if d := Precheck(in); !d.Denied() || d.Code != CodeKillSwitch {
		t.Fatalf("Precheck = %+v, want kill switch denial", d)
	}
	// A passing Precheck is provisional: the allowlist can still deny.
	in = input(t, "intents.update")
	in.Config.Programs = config.Programs{Mode: config.ProgramsListed, Allowlist: []string{"acme"}}
	if d := Precheck(in); d.Denied() {
		t.Fatalf("Precheck denied before facts were gathered: %+v", d)
	}
	if !NeedsProgram(in.Tool, in.Config) {
		t.Fatal("listed mode + resource-scoped tool must need the program")
	}
	if d := Evaluate(in); d.Code != CodeProgramUnresolved {
		t.Fatalf("Evaluate without the program fact = %s, want program_unresolved", d.Code)
	}
}

func TestNeedsProgram(t *testing.T) {
	listed := config.Default()
	listed.Programs.Mode = config.ProgramsListed
	cases := map[tools.ID]bool{
		"programs.get":      false, // public read
		"hacktivity.search": false,
		"reports.list":      false, // not program-scoped
		"payments.balance":  false,
		"reports.get":       true,
		"intents.create":    true,
		"intents.attach":    true,
		"intents.delete":    true,
		"intents.submit":    true,
		"reports.create":    true,
	}
	for id, want := range cases {
		if got := NeedsProgram(mustTool(t, id), listed); got != want {
			t.Errorf("NeedsProgram(%s) = %v, want %v", id, got, want)
		}
		if NeedsProgram(mustTool(t, id), config.Default()) {
			t.Errorf("NeedsProgram(%s) must be false when all programs are allowed", id)
		}
	}
}

func attachInput(t *testing.T, fact *AttachmentFact) Input {
	in := input(t, "intents.attach")
	in.Attachment = fact
	return in
}

func TestAttachmentConfinement(t *testing.T) {
	root := t.TempDir()
	evidence := filepath.Join(root, "evidence")
	outside := filepath.Join(root, "secrets")
	for _, d := range []string{evidence, outside, filepath.Join(evidence, "nested")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	write := func(p string) {
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(evidence, "poc.png"))
	write(filepath.Join(evidence, "nested", "trace.har"))
	write(filepath.Join(outside, "id_rsa"))
	write(filepath.Join(root, "evidence-sibling.txt"))

	dirs := []string{"./evidence", "./missing-dir"}
	cases := []struct {
		name string
		path string
		ok   bool
	}{
		{"file in allowed dir", "evidence/poc.png", true},
		{"nested file", "evidence/nested/trace.har", true},
		{"absolute path inside", filepath.Join(evidence, "poc.png"), true},
		{"dot-dot escape", "evidence/../secrets/id_rsa", false},
		{"outside file", "secrets/id_rsa", false},
		{"prefix sibling is not inside", "evidence-sibling.txt", false},
		{"the directory itself", "evidence", false},
		{"missing file", "evidence/nope.png", false},
	}
	if runtime.GOOS != "windows" {
		if err := os.Symlink(filepath.Join(outside, "id_rsa"), filepath.Join(evidence, "innocent.png")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(evidence, "linkdir")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(evidence, filepath.Join(root, "evlink")); err != nil {
			t.Fatal(err)
		}
		cases = append(cases,
			struct {
				name string
				path string
				ok   bool
			}{"symlink escaping the dir", "evidence/innocent.png", false},
			struct {
				name string
				path string
				ok   bool
			}{"symlinked subdir escaping", "evidence/linkdir/id_rsa", false},
			struct {
				name string
				path string
				ok   bool
			}{"a path through a link outside the dirs is not followed", "evlink/poc.png", false},
		)
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fact := GatherAttachment(c.path, dirs, root)
			defer fact.Close()
			if len(fact.AllowedDirs) != 1 {
				t.Fatalf("allowed dirs = %v, want only the existing ./evidence", fact.AllowedDirs)
			}
			d := Evaluate(attachInput(t, fact))
			if c.ok && d.Denied() {
				t.Fatalf("denied: %s", d.Message)
			}
			if !c.ok && (d.Code != CodePathNotAllowed || d.Step != StepArgumentConstraints) {
				t.Fatalf("got %s/%s, want path_not_allowed", d.Verdict, d.Code)
			}
		})
	}
	if d := Evaluate(input(t, "intents.attach")); d.Code != CodePathNotAllowed {
		t.Errorf("attach without a gathered fact = %s, want path_not_allowed", d.Code)
	}
}

func TestApprovalHint(t *testing.T) {
	submit := mustTool(t, "intents.submit")
	if got := ApprovalHint(submit, []Arg{{Name: "id", Value: "4567"}}); got != "Ask the user to run: h1ctl intents submit --id 4567" {
		t.Errorf("hint = %q (SPEC §5 example)", got)
	}
	search := mustTool(t, "hacktivity.search")
	got := Command(search, []Arg{
		{Name: "query", Value: "title:it's $(rm -rf ~)"},
		{Name: "all", Bool: true},
		{Name: "dry-run", Bool: true},
	})
	want := `h1ctl hacktivity search --query 'title:it'\''s $(rm -rf ~)' --all`
	if got != want {
		t.Errorf("Command = %q, want %q", got, want)
	}
	create := mustTool(t, "intents.create")
	if got := Command(create, []Arg{{Name: "file", Value: "-"}}); !strings.Contains(got, "--file "+StdinPlaceholder) {
		t.Errorf("stdin body must become a placeholder: %q", got)
	}
	if ShellQuote("") != "''" || ShellQuote("a b") != "'a b'" || ShellQuote("evidence/poc.png") != "evidence/poc.png" {
		t.Error("ShellQuote basics")
	}
}

// Review finding: an allowed directory that is itself a symlink (or that a
// relative entry reaches through one) must not move the boundary.
func TestSymlinkedAllowedDirectoriesAreNotTrusted(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privileges on Windows; junctions are covered by ModeIrregular")
	}
	root := t.TempDir()
	cwd := filepath.Join(root, "project")
	secrets := filepath.Join(root, "home", ".aws")
	for _, d := range []string{cwd, secrets, filepath.Join(root, "elsewhere", "evidence")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(secrets, "credentials"), []byte("aws_secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secrets, filepath.Join(cwd, "evidence")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "elsewhere"), filepath.Join(cwd, "a")); err != nil {
		t.Fatal(err)
	}

	fact := GatherAttachment("evidence/credentials", []string{"./evidence", "./a/evidence"}, cwd)
	defer fact.Close()
	if len(fact.AllowedDirs) != 0 {
		t.Fatalf("symlinked or escaping allowed dirs were trusted: %v", fact.AllowedDirs)
	}
	d := Evaluate(attachInput(t, fact))
	if d.Code != CodePathNotAllowed {
		t.Fatalf("upload through a symlinked evidence dir = %s, want path_not_allowed", d.Code)
	}

	// An absolute directory the user configured is trusted as given.
	abs := filepath.Join(root, "elsewhere", "evidence")
	if err := os.WriteFile(filepath.Join(abs, "poc.png"), []byte("png"), 0o600); err != nil {
		t.Fatal(err)
	}
	fact = GatherAttachment(filepath.Join(abs, "poc.png"), []string{abs}, cwd)
	defer fact.Close()
	if d := Evaluate(attachInput(t, fact)); d.Denied() || fact.Size != 3 {
		t.Fatalf("file in an absolute allowed dir: %+v / %+v", d, fact)
	}
	if got, err := io.ReadAll(fact.File()); err != nil || string(got) != "png" {
		t.Errorf("the fact must hand over the file it checked: %q %v", got, err)
	}
}

func TestLookedUpProgramIsNotRevealed(t *testing.T) {
	in := input(t, "reports.get")
	in.Config.Programs = config.Programs{Mode: config.ProgramsListed, Allowlist: []string{"acme"}}
	in.Program = ProgramFact{Handle: "secretcorp", Looked: true}
	d := Evaluate(in)
	if d.Code != CodeProgramNotAllowed || strings.Contains(d.Message, "secretcorp") {
		t.Fatalf("decision = %s %q: a looked-up handle must not be echoed", d.Code, d.Message)
	}
	in.Program.Looked = false
	if d := Evaluate(in); !strings.Contains(d.Message, "secretcorp") {
		t.Errorf("a caller-supplied handle may be echoed: %q", d.Message)
	}
}
