package policy

import (
	"testing"

	"github.com/Aero123421/h1ctl/internal/config"
	"github.com/Aero123421/h1ctl/internal/tools"
)

// FuzzPolicyEval drives the engine with arbitrary combinations of state,
// config and facts and checks the security invariants that must hold for
// every input, independent of the step-by-step implementation.
func FuzzPolicyEval(f *testing.F) {
	f.Add(uint8(0), uint8(2), uint8(0), uint8(0), uint32(0), false, uint8(0), false, false, uint16(0))
	f.Add(uint8(18), uint8(2), uint8(0), uint8(1), uint32(0xffff), true, uint8(1), true, true, uint16(9))
	f.Add(uint8(15), uint8(4), uint8(1), uint8(1), uint32(0x5555), false, uint8(2), false, true, uint16(500))

	all := tools.All()
	states := []config.State{config.StateFirstRun, config.StateNoKeychain, config.StateVerified,
		config.StateTampered, config.StateUnverifiable}
	perms := []tools.Permission{tools.Allow, tools.Ask, tools.Deny, "", "bogus"}

	f.Fuzz(func(t *testing.T, toolIdx, stateIdx, modeIdx, progMode uint8, permBits uint32,
		forceRO bool, progIdx uint8, listed bool, attachInside bool, calls uint16) {
		tool := all[int(toolIdx)%len(all)]
		cfg := config.Default()
		cfg.Mode = config.Modes()[int(modeIdx)%len(config.Modes())]
		cfg.Programs.Mode = config.ProgramsModes()[int(progMode)%2]
		cfg.Programs.Allowlist = []string{"acme"}
		for i, tl := range all {
			p := perms[(permBits>>(uint(i)%30))%uint32(len(perms))]
			if p == "" {
				delete(cfg.Tools, tl.ID)
			} else {
				cfg.Tools[tl.ID] = p
			}
		}
		in := Input{
			Tool:          tool,
			State:         states[int(stateIdx)%len(states)],
			Config:        cfg,
			ForceReadOnly: forceRO,
			Program:       ProgramFact{Handle: []string{"", "acme", "ACME", "other"}[int(progIdx)%4]},
			CallsLastHour: int(calls),
		}
		if listed {
			in.Program.Problem = "lookup failed"
		}
		in.Attachment = &AttachmentFact{Path: "/x/evidence/a.png", Regular: true, AllowedDirs: []string{"/x/other"}}
		if attachInside {
			in.Attachment.AllowedDirs = []string{"/x/evidence"}
		}

		d := Evaluate(in)
		pre := Precheck(in)
		again := Evaluate(in)
		if d != again {
			t.Fatalf("Evaluate is not deterministic: %+v vs %+v", d, again)
		}
		if pre.Denied() && d != pre {
			t.Fatalf("a Precheck denial must be final: pre=%+v eval=%+v", pre, d)
		}
		if d.Verdict == Allow && pre.Verdict != Allow {
			t.Fatalf("Evaluate loosened Precheck: pre=%s eval=%s", pre.Verdict, d.Verdict)
		}
		if in.State.FailsClosed() && (!d.Denied() || d.Step != StepTamper) {
			t.Fatalf("fail-closed state not denied at step 1: %+v", d)
		}
		if !in.State.FailsClosed() && cfg.Mode == config.ModeStopped && (!d.Denied() || d.Step != StepKillSwitch) {
			t.Fatalf("kill switch not honored: %+v", d)
		}
		if !tool.ReadOnly() && (forceRO || cfg.Mode != config.ModeNormal) && !d.Denied() {
			t.Fatalf("write %s allowed in read-only mode: %+v", tool.ID, d)
		}
		if tool.HumanOnly() && d.Verdict == Allow {
			t.Fatalf("human-only %s was allowed without a human", tool.ID)
		}
		if cfg.Permission(tool) == tools.Deny && !d.Denied() {
			t.Fatalf("%s is denied in config but got %s", tool.ID, d.Verdict)
		}
		if d.Verdict == Allow && cfg.Permission(tool) != tools.Allow {
			t.Fatalf("%s allowed but configured %s", tool.ID, cfg.Permission(tool))
		}
		if NeedsProgram(tool, cfg) && !d.Denied() && !cfg.Allows(in.Program.Handle) {
			t.Fatalf("%s ran for program %q outside the allowlist", tool.ID, in.Program.Handle)
		}
		if NeedsAttachment(tool) && !d.Denied() && !attachInside {
			t.Fatalf("attachment outside the allowed directories was accepted")
		}
		if !d.Denied() && int(calls) >= tool.HourlyCap() {
			t.Fatalf("%s ran past its hourly cap (%d >= %d)", tool.ID, calls, tool.HourlyCap())
		}
		if d.Denied() && d.Code == "" {
			t.Fatal("denials need a reason code")
		}
	})
}
