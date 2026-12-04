package cli

import (
	"fmt"

	"github.com/Aero123421/h1ctl/internal/audit"
)

// maxAuditLimit bounds `h1ctl audit --limit`.
const maxAuditLimit = 10000

func (a *app) runAudit(args []string) int {
	if len(args) > 0 && args[0] == "verify" {
		return a.runAuditVerify(args[1:])
	}
	fs := newFlagSet("audit")
	blocked := fs.Bool("blocked", false, "only blocked (denied or approval-required) calls")
	limit := fs.Int("limit", 50, "maximum entries, newest first")
	if f := parseFlags(fs, args); f != nil {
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
	a.ok("audit", entries, nil, nil)
	return ExitOK
}

func (a *app) runAuditVerify(args []string) int {
	if f := parseFlags(newFlagSet("audit verify"), args); f != nil {
		return a.fail("audit.verify", f, nil)
	}
	res, err := a.log.Verify()
	if err != nil {
		return a.fail("audit.verify", fail(codeAuditUnavailable, "reading the audit log: %v", err), nil)
	}
	if !res.OK {
		f := fail(codeAuditBroken, "the audit log hash chain is broken at line %d: %s", res.BrokenAt, res.Problem)
		f.hint = fmt.Sprintf("Entries before line %d are intact. Keep a copy of %s for investigation.", res.BrokenAt, a.store.AuditPath())
		return a.fail("audit.verify", f, res)
	}
	a.ok("audit.verify", res, nil, nil)
	return ExitOK
}
