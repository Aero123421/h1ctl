// Package audit implements h1ctl's tamper-evident, hash-chained JSONL audit
// log: appending entries under a cross-process lock, reading them back with
// filters, verifying the chain and counting recent calls for the hourly cap.
//
// Entries never contain tokens, report bodies or other payload text, only
// SHA-256 digests of inputs and outputs.
package audit

import "time"

// Decision is the policy verdict recorded for an invocation.
type Decision string

// Decisions.
const (
	// DecisionAllow: the policy allowed the call without asking.
	DecisionAllow Decision = "allow"
	// DecisionApproved: the policy asked and the human approved in a terminal.
	DecisionApproved Decision = "approved"
	// DecisionDeny: the policy denied the call (any engine step).
	DecisionDeny Decision = "deny"
	// DecisionApprovalRequired: the policy asked but no interactive
	// terminal was available, so the call was not run.
	DecisionApprovalRequired Decision = "approval_required"
	// DecisionCancelled: the human declined at the approval prompt.
	DecisionCancelled Decision = "cancelled"
	// DecisionNone: the entry records an administrative event that is not
	// policy-evaluated (auth.login, auth.logout, config.save, ...).
	DecisionNone Decision = "none"
)

// Outcome says what happened after the decision.
type Outcome string

// Outcomes.
const (
	// OutcomeStarted marks a call that was let through and is about to be
	// sent. It is written under the lock that enforces the hourly cap,
	// before the request leaves, so even a process killed mid-call leaves
	// it behind. A second entry records how the call ended.
	OutcomeStarted   Outcome = "started"
	OutcomeOK        Outcome = "ok"        // executed and succeeded
	OutcomeError     Outcome = "error"     // executed (or attempted) and failed
	OutcomeBlocked   Outcome = "blocked"   // not executed: denied or approval required
	OutcomeCancelled Outcome = "cancelled" // not executed: the human said no
	OutcomeDryRun    Outcome = "dry_run"   // evaluated only, nothing sent
)

// Genesis is the prev_hash of the first entry.
const Genesis = "genesis"

// Entry is one audit log line. Field order is the canonical order used for
// hashing; see the package documentation of Log for the exact scheme.
type Entry struct {
	Seq uint64 `json:"seq"`
	// Timestamp is RFC 3339 with nanoseconds, always UTC ("...Z").
	Timestamp string `json:"timestamp"`
	// Tool is a tool ID ("reports.get") or an administrative event
	// ("auth.login", "auth.logout", "config.save", "config.recover").
	Tool string `json:"tool"`
	// Program is the normalized program handle, or "" when none applies.
	Program  string   `json:"program"`
	Decision Decision `json:"decision"`
	// Reason is the policy reason code for blocked calls (e.g.
	// "kill_switch"), or the error code for failed ones; "" otherwise.
	Reason     string  `json:"reason"`
	Outcome    Outcome `json:"outcome"`
	ExitCode   int     `json:"exit_code"`
	DurationMS int64   `json:"duration_ms"`
	// InputHash and OutputHash are lowercase hex SHA-256 digests.
	InputHash  string `json:"input_hash"`
	OutputHash string `json:"output_hash"`
	PrevHash   string `json:"prev_hash"`
	Hash       string `json:"hash"`
}

// Blocked reports whether the policy stopped the call (denied or approval
// required). The TUI's "blocked only" filter and audit --blocked use it.
func (e Entry) Blocked() bool {
	return e.Decision == DecisionDeny || e.Decision == DecisionApprovalRequired
}

// Executed reports whether the entry is the "started" record of a call that
// was let through to the API. Each executed call has exactly one, so these
// are what the hourly per-tool cap counts.
func (e Entry) Executed() bool {
	return (e.Decision == DecisionAllow || e.Decision == DecisionApproved) && e.Outcome == OutcomeStarted
}

// Time parses Timestamp; it returns the zero time if it is malformed.
func (e Entry) Time() time.Time {
	t, err := time.Parse(time.RFC3339Nano, e.Timestamp)
	if err != nil {
		return time.Time{}
	}
	return t
}

// Filter selects entries when reading.
type Filter struct {
	// BlockedOnly keeps only entries for which Blocked() is true.
	BlockedOnly bool
	// Tool keeps only entries for this tool ID when non-empty.
	Tool string
	// Limit caps the number of entries returned (newest first); 0 means
	// no limit.
	Limit int
}

// VerifyResult reports the outcome of a chain verification.
type VerifyResult struct {
	// OK is true when every entry links to its predecessor, every hash
	// recomputes and sequence numbers are contiguous from 1.
	OK bool `json:"ok"`
	// Entries is the number of entries checked.
	Entries int `json:"entries"`
	// Head is the hash of the last valid entry ("genesis" when empty).
	Head string `json:"head"`
	// BrokenAt is the line number (1-based) of the first bad entry; 0 if OK.
	BrokenAt int `json:"broken_at,omitempty"`
	// Problem explains the first failure; "" if OK.
	Problem string `json:"problem,omitempty"`
}
