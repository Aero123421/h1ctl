// Package policy is h1ctl's permission engine. Evaluation is a pure function
// of its Input: the caller gathers facts that need I/O (the program a report
// belongs to, the attachment opened inside an allowed directory, recent call
// counts) and passes them in, so the engine itself never touches the network
// or the disk.
//
// Steps run in SPEC.md order and short-circuit on the first denial:
//
//  1. tamper check      5. per-tool policy
//  2. kill switch       6. program allowlist
//  3. read-only mode    7. argument constraints
//  4. human-only gate   8. hourly rate cap
//
// Steps 1–5 need no gathered facts. Callers run Precheck first and gather
// facts only when it does not deny, so a blocked call never causes I/O.
package policy

import (
	"fmt"
	"os"
	"strings"

	"github.com/Aero123421/h1ctl/internal/config"
	"github.com/Aero123421/h1ctl/internal/tools"
)

// Verdict is the engine's answer. The zero value is Deny so that an
// uninitialized decision fails closed.
type Verdict int

// Verdicts.
const (
	Deny Verdict = iota
	Ask
	Allow
)

// String returns "deny", "ask" or "allow".
func (v Verdict) String() string {
	switch v {
	case Allow:
		return "allow"
	case Ask:
		return "ask"
	}
	return "deny"
}

// Step identifies the engine step that produced a decision.
type Step int

// Engine steps, numbered as in SPEC.md §4.
const (
	StepTamper Step = iota + 1
	StepKillSwitch
	StepReadOnly
	StepHumanOnly
	StepToolPolicy
	StepProgramAllowlist
	StepArgumentConstraints
	StepRateLimit
)

// Code is a stable, machine-readable reason. Denial codes double as the JSON
// error code the CLI emits.
type Code string

// Reason codes.
const (
	CodeAllowed            Code = "allowed"
	CodeAskPolicy          Code = "ask_policy"
	CodeHumanOnly          Code = "human_only"
	CodeConfigTampered     Code = "config_tampered"
	CodeConfigUnverifiable Code = "config_unverifiable"
	CodeKillSwitch         Code = "kill_switch"
	CodeReadOnlyMode       Code = "read_only_mode"
	CodeReadOnlyForced     Code = "read_only_forced"
	CodePolicyDeny         Code = "policy_deny"
	CodeProgramUnresolved  Code = "program_unresolved"
	CodeProgramNotAllowed  Code = "program_not_allowed"
	CodePathNotAllowed     Code = "path_not_allowed"
	CodeRateLimited        Code = "rate_limited"
)

// Decision is the result of an evaluation.
type Decision struct {
	Verdict Verdict
	Code    Code
	// Step is the step that denied, or StepRateLimit when every step
	// passed (the decision reflects the whole engine).
	Step Step
	// Message explains the decision in plain English for the JSON error
	// and the audit log. It contains no secrets.
	Message string
	// HumanOnly means approval must use the human-only prompt (title,
	// program and severity shown; keys ignored for one second).
	HumanOnly bool
}

// Denied reports whether the call must not run.
func (d Decision) Denied() bool { return d.Verdict == Deny }

// Input is everything the engine needs for one call.
type Input struct {
	Tool tools.Tool
	// State is the config trust state; Config is the config to enforce
	// (config.Loaded.Config — never unverified content).
	State        config.State
	StateProblem string
	Config       config.Config
	// ForceReadOnly is set when credentials come from environment
	// variables or the keychain is unreachable; ForceReason says which.
	ForceReadOnly bool
	ForceReason   string

	// Facts for steps 6–8, gathered after a non-denying Precheck.

	// Program is the program the call targets, when the tool targets one.
	Program ProgramFact
	// Attachment describes the file for tools that upload one.
	Attachment *AttachmentFact
	// CallsLastHour counts executed calls of this tool in the past hour.
	CallsLastHour int
}

// ProgramFact is the resolved target program.
type ProgramFact struct {
	// Handle is the normalized program handle; "" when unknown.
	Handle string
	// Looked is set when Handle came from looking up the targeted report or
	// intent rather than from the caller, so denials must not reveal it.
	Looked bool
	// Problem explains why the program could not be determined.
	Problem string
}

// AttachmentFact is an upload candidate checked and opened by
// GatherAttachment. Evaluate reads only its exported fields; the open file
// and directories are for the upload, and Close releases them.
type AttachmentFact struct {
	// Path is the file's absolute path: inside an allowed directory, under
	// that directory's symlink-free path; otherwise the path as given, made
	// absolute and clean.
	Path string
	// Regular is true when the opened file is a regular file; Size is its
	// size.
	Regular bool
	Size    int64
	// AllowedDirs are the symlink-free paths of the allowed directories
	// that could be pinned.
	AllowedDirs []string
	// Problem explains why the file cannot be used: it is outside every
	// allowed directory, or it cannot be opened inside one.
	Problem string

	roots []*os.Root // the pinned allowed directories
	file  *os.File   // the opened file; nil unless it is a regular file
}

// Precheck runs steps 1–5. A denial is final. Otherwise the verdict is
// provisional: gather the facts steps 6–8 need and call Evaluate.
func Precheck(in Input) Decision {
	t, cfg := in.Tool, in.Config
	deny := func(step Step, code Code, format string, args ...any) Decision {
		return Decision{Verdict: Deny, Step: step, Code: code, Message: fmt.Sprintf(format, args...), HumanOnly: t.HumanOnly()}
	}

	// 1. Tamper check: never trust a config we could not verify.
	switch {
	case in.State == config.StateTampered:
		return deny(StepTamper, CodeConfigTampered,
			"the h1ctl config failed its integrity check (%s); every tool is blocked until the user resets or re-signs it with `h1ctl config`",
			in.StateProblem)
	case in.State.FailsClosed():
		return deny(StepTamper, CodeConfigUnverifiable,
			"the h1ctl config cannot be verified (%s); every tool is blocked until it can be", in.StateProblem)
	}
	// 2. Global kill switch.
	if cfg.Mode == config.ModeStopped {
		return deny(StepKillSwitch, CodeKillSwitch,
			"h1ctl is stopped (kill switch); every tool is blocked until the user changes the mode in `h1ctl config`")
	}
	// 3. Read-only mode, configured or forced.
	if !t.ReadOnly() {
		if in.ForceReadOnly {
			return deny(StepReadOnly, CodeReadOnlyForced,
				"%s writes data, and h1ctl is in forced read-only mode because %s", t.ID, in.ForceReason)
		}
		if cfg.Mode == config.ModeReadOnly {
			return deny(StepReadOnly, CodeReadOnlyMode, "%s writes data, and h1ctl is in read-only mode", t.ID)
		}
	}
	// 4. Human-only gate: these tools can never run without a human, so
	// the best they can get is Ask. Step 5 can still deny them.
	floor := Allow
	if t.HumanOnly() {
		floor = Ask
	}
	// 5. Per-tool policy; tools missing from the config are denied.
	switch p := cfg.Permission(t); {
	case p == tools.Deny:
		return deny(StepToolPolicy, CodePolicyDeny, "%s is set to deny in the h1ctl config", t.ID)
	case p == tools.Ask:
		floor = Ask
	}
	d := Decision{Verdict: floor, Step: StepToolPolicy, Code: CodeAllowed, HumanOnly: t.HumanOnly()}
	switch {
	case t.HumanOnly():
		d.Code = CodeHumanOnly
		d.Message = fmt.Sprintf("%s requires human approval", t.ID)
	case floor == Ask:
		d.Code = CodeAskPolicy
		d.Message = fmt.Sprintf("%s requires human approval", t.ID)
	default:
		d.Message = fmt.Sprintf("%s is allowed", t.ID)
	}
	return d
}

// NeedsProgram reports whether step 6 applies to the call, i.e. whether the
// caller must resolve the target program before Evaluate.
func NeedsProgram(t tools.Tool, cfg config.Config) bool {
	return cfg.Programs.Mode == config.ProgramsListed &&
		t.Category != tools.PublicRead && t.Scope != tools.ScopeNone
}

// NeedsAttachment reports whether step 7 checks an uploaded file for t.
func NeedsAttachment(t tools.Tool) bool {
	for _, p := range t.Params {
		if p.In == tools.InAttachment {
			return true
		}
	}
	return false
}

// Evaluate runs all eight steps and returns the first denial, or the
// verdict from steps 4–5 (Allow or Ask) when nothing denies.
func Evaluate(in Input) Decision {
	d := Precheck(in)
	if d.Denied() {
		return d
	}
	t, cfg := in.Tool, in.Config
	deny := func(step Step, code Code, format string, args ...any) Decision {
		return Decision{Verdict: Deny, Step: step, Code: code, Message: fmt.Sprintf(format, args...), HumanOnly: t.HumanOnly()}
	}

	// 6. Program allowlist.
	if NeedsProgram(t, cfg) {
		h := tools.NormalizeHandle(in.Program.Handle)
		if h == "" {
			why := in.Program.Problem
			if why == "" {
				why = "no program was given"
			}
			return deny(StepProgramAllowlist, CodeProgramUnresolved,
				"the program allowlist is active and the program for %s could not be determined: %s", t.ID, why)
		}
		if !cfg.Allows(h) {
			if in.Program.Looked {
				return deny(StepProgramAllowlist, CodeProgramNotAllowed,
					"the targeted %s belongs to a program that is not on the h1ctl program allowlist", resourceName(t))
			}
			return deny(StepProgramAllowlist, CodeProgramNotAllowed,
				"program %q is not on the h1ctl program allowlist", h)
		}
	}
	// 7. Argument constraints: uploads must come from an allowed directory.
	if NeedsAttachment(t) {
		a := in.Attachment
		switch {
		case a == nil || a.Path == "":
			why := "the file could not be resolved"
			if a != nil && a.Problem != "" {
				why = a.Problem
			}
			return deny(StepArgumentConstraints, CodePathNotAllowed, "attachment rejected: %s", why)
		case !containedIn(a.Path, a.AllowedDirs):
			return deny(StepArgumentConstraints, CodePathNotAllowed,
				"attachment rejected: %s is outside the allowed attachment directories (%s)",
				a.Path, strings.Join(cfg.Constraints.AllowedAttachDirs, ", "))
		case a.Problem != "":
			return deny(StepArgumentConstraints, CodePathNotAllowed, "attachment rejected: %s", a.Problem)
		case !a.Regular:
			return deny(StepArgumentConstraints, CodePathNotAllowed, "attachment rejected: %s is not a regular file", a.Path)
		}
	}
	// 8. Hourly per-tool cap against runaway loops.
	if in.CallsLastHour >= t.HourlyCap() {
		return RateCapDenial(t)
	}
	d.Step = StepRateLimit
	return d
}

// RateCapDenial is the step 8 denial for t once it has made its hourly cap
// of calls. It needs no other fact, so the CLI also uses it to deny a capped
// tool before looking anything up, and when the audit log refuses to record
// one more call.
func RateCapDenial(t tools.Tool) Decision {
	return Decision{Verdict: Deny, Step: StepRateLimit, Code: CodeRateLimited, HumanOnly: t.HumanOnly(),
		Message: fmt.Sprintf("%s reached its limit of %d calls per hour; try again later", t.ID, t.HourlyCap())}
}

// containedIn reports whether path lies strictly inside one of dirs.
func containedIn(path string, dirs []string) bool {
	for _, d := range dirs {
		if _, ok := relativeInside(d, path); ok {
			return true
		}
	}
	return false
}

func resourceName(t tools.Tool) string {
	if t.Resource == tools.ResourceReport {
		return "report"
	}
	return "report intent"
}
