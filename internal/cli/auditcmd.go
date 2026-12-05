package cli

import (
	"fmt"

	"github.com/Aero123421/h1ctl/internal/audit"
	"github.com/Aero123421/h1ctl/internal/sanitize"
)

// maxAuditLimit bounds `h1ctl audit --limit`.
const maxAuditLimit = 10000

var auditTextOpts = sanitize.Options{Level: sanitize.Strict, MaxFieldLength: 2000, SingleLine: true}

func cleanAuditText(s string) string {
	out, _ := sanitize.String(s, auditTextOpts)
	return out
}

func (a *app) runAudit(args []string) int {
	if len(args) > 0 && args[0] == "verify" {
		return a.runAuditVerify(args[1:])
	}
	fs := newFlagSet("audit")
	blocked := fs.Bool("blocked", false, "only blocked (denied or approval-required) calls")
	limit := fs.Int("limit", 50, "maximum entries, newest first")
	if help, f := parseFlags(fs, args); help {
		a.printCommandHelp(a.env.Stdout, "audit")
		return ExitOK
	} else if f != nil {
		return a.fail("audit", f, nil)
	}
	if *limit < 1 || *limit > maxAuditLimit {
		return a.fail("audit", usage("--limit must be from 1 to %d", maxAuditLimit), nil)
	}
	entries, err := a.log.Read(audit.Filter{BlockedOnly: *blocked, Limit: *limit})
	if err != nil {
		return a.fail("audit", fail(codeAuditUnavailable, "reading the audit log: %v", err), nil)
	}
	if entries == nil {
		entries = []audit.Entry{}
	}
	for i := range entries {
		entries[i].Timestamp = cleanAuditText(entries[i].Timestamp)
		entries[i].Tool = cleanAuditText(entries[i].Tool)
		entries[i].Program = cleanAuditText(entries[i].Program)
		entries[i].Decision = audit.Decision(cleanAuditText(string(entries[i].Decision)))
		entries[i].Reason = cleanAuditText(entries[i].Reason)
		entries[i].Outcome = audit.Outcome(cleanAuditText(string(entries[i].Outcome)))
		entries[i].InputHash = cleanAuditText(entries[i].InputHash)
		entries[i].OutputHash = cleanAuditText(entries[i].OutputHash)
		entries[i].PrevHash = cleanAuditText(entries[i].PrevHash)
		entries[i].Hash = cleanAuditText(entries[i].Hash)
	}
	a.ok("audit", entries, nil, nil)
	return ExitOK
}

func (a *app) runAuditVerify(args []string) int {
	if help, f := parseFlags(newFlagSet("audit verify"), args); help {
		a.printCommandHelp(a.env.Stdout, "audit verify")
		return ExitOK
	} else if f != nil {
		return a.fail("audit.verify", f, nil)
	}
	res, err := a.log.Verify()
	if err != nil {
		return a.fail("audit.verify", fail(codeAuditUnavailable, "reading the audit log: %v", err), nil)
	}
	if !res.OK {
		f := fail(codeAuditBroken, "the audit log hash chain is broken at line %d: %s", res.BrokenAt, res.Problem)
		if res.BrokenAt <= 1 {
			f.hint = fmt.Sprintf("The audit log is broken at line 1. Keep a copy of %s for investigation.", a.store.AuditPath())
		} else {
			f.hint = fmt.Sprintf("Entries before line %d are intact. Keep a copy of %s for investigation.", res.BrokenAt, a.store.AuditPath())
		}
		return a.fail("audit.verify", f, res)
	}
	a.ok("audit.verify", res, nil, nil)
	return ExitOK
}
