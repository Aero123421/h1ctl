package config

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/Aero123421/h1ctl/internal/tools"
)

// Risk classifies a change by whether it gives agents more or less room.
type Risk int

// Risk levels.
const (
	// Neutral changes do not affect what agents can do (display settings).
	Neutral Risk = iota
	// Stricter changes only remove capabilities.
	Stricter
	// Looser changes grant capabilities and need an explicit "y" to save.
	Looser
)

// String returns "neutral", "stricter" or "looser".
func (r Risk) String() string {
	switch r {
	case Stricter:
		return "stricter"
	case Looser:
		return "looser"
	}
	return "neutral"
}

// ChangeKind distinguishes value changes from list membership changes.
type ChangeKind int

// Change kinds.
const (
	ChangeSet ChangeKind = iota
	ChangeAdd
	ChangeRemove
)

// Change is one difference between two configs.
type Change struct {
	// Key names the setting: a tool ID such as "reports.get", or a path
	// such as "mode", "programs.allowlist" or "display.language".
	Key string
	// Tool is set when the change is a tool permission.
	Tool tools.ID
	Kind ChangeKind
	// From and To hold the old and new values for ChangeSet; ChangeAdd sets
	// To, ChangeRemove sets From.
	From, To string
	Risk     Risk
}

// String renders the change compactly, e.g. "reports.get ask->allow" or
// "programs.allowlist +acme".
func (c Change) String() string {
	switch c.Kind {
	case ChangeAdd:
		return c.Key + " +" + c.To
	case ChangeRemove:
		return c.Key + " -" + c.From
	}
	return c.Key + " " + c.From + "->" + c.To
}

// Diff lists every difference from -> to in a stable order: mode, programs,
// tools (registry order), constraints, output, display, network. Revision and
// version are bookkeeping and never reported.
func Diff(from, to Config) []Change {
	var out []Change
	set := func(key string, a, b string, risk Risk) {
		if a != b {
			out = append(out, Change{Key: key, Kind: ChangeSet, From: a, To: b, Risk: risk})
		}
	}
	rank := func(a, b int) Risk {
		switch {
		case b > a:
			return Stricter
		case b < a:
			return Looser
		}
		return Neutral
	}

	set("mode", string(from.Mode), string(to.Mode),
		rank(slices.Index(Modes(), from.Mode), slices.Index(Modes(), to.Mode)))
	set("programs.mode", string(from.Programs.Mode), string(to.Programs.Mode),
		rank(slices.Index(ProgramsModes(), from.Programs.Mode), slices.Index(ProgramsModes(), to.Programs.Mode)))
	out = append(out, listDiff("programs.allowlist", from.Programs.Allowlist, to.Programs.Allowlist)...)

	for _, t := range tools.All() {
		a, b := from.Permission(t), to.Permission(t)
		if a != b {
			out = append(out, Change{
				Key: string(t.ID), Tool: t.ID, Kind: ChangeSet,
				From: string(a), To: string(b),
				Risk: rank(a.Strictness(), b.Strictness()),
			})
		}
	}

	out = append(out, listDiff("constraints.allowed_attach_dirs",
		from.Constraints.AllowedAttachDirs, to.Constraints.AllowedAttachDirs)...)

	set("output.sanitization", string(from.Output.Sanitization), string(to.Output.Sanitization),
		rank(slices.Index(SanitizationLevels(), from.Output.Sanitization),
			slices.Index(SanitizationLevels(), to.Output.Sanitization)))
	// A longer field limit lets more untrusted text through: looser.
	set("output.max_field_length", strconv.Itoa(from.Output.MaxFieldLength), strconv.Itoa(to.Output.MaxFieldLength),
		rank(to.Output.MaxFieldLength, from.Output.MaxFieldLength))

	set("display.language", string(from.Display.Language), string(to.Display.Language), Neutral)
	set("display.borders", string(from.Display.Borders), string(to.Display.Borders), Neutral)
	set("display.mouse", string(from.Display.Mouse), string(to.Display.Mouse), Neutral)

	proxyRisk := Looser
	if to.Network.ProxyURL == "" {
		proxyRisk = Stricter
	}
	set("network.proxy_url", displayProxyURL(from.Network.ProxyURL), displayProxyURL(to.Network.ProxyURL), proxyRisk)
	return out
}

// listDiff reports additions (looser) and removals (stricter) of a set-like
// list, each sorted.
func listDiff(key string, from, to []string) []Change {
	var out []Change
	removed := slices.Clone(from)
	slices.Sort(removed)
	for _, v := range slices.Compact(removed) {
		if !slices.Contains(to, v) {
			out = append(out, Change{Key: key, Kind: ChangeRemove, From: v, Risk: Stricter})
		}
	}
	added := slices.Clone(to)
	slices.Sort(added)
	for _, v := range slices.Compact(added) {
		if !slices.Contains(from, v) {
			out = append(out, Change{Key: key, Kind: ChangeAdd, To: v, Risk: Looser})
		}
	}
	return out
}

// displayProxyURL renders network.proxy_url for diffs. Validation rejects
// credentials in the URL; a user:password@ part that gets here anyway is
// masked, so a password never reaches the screen or the audit digest.
func displayProxyURL(s string) string {
	if s == "" {
		return "none"
	}
	start := 0
	if i := strings.Index(s, "://"); i >= 0 {
		start = i + len("://")
	}
	end := len(s)
	if i := strings.IndexAny(s[start:], "/?#"); i >= 0 {
		end = start + i
	}
	if at := strings.LastIndex(s[start:end], "@"); at >= 0 {
		return s[:start] + "***" + s[start+at:]
	}
	return s
}

// HasLooser reports whether any change grants more capability.
func HasLooser(changes []Change) bool {
	return slices.ContainsFunc(changes, func(c Change) bool { return c.Risk == Looser })
}

// maxSummaryItems bounds the post-exit summary so it stays on one line.
const maxSummaryItems = 4

// Summary renders the one-line post-save summary, e.g.
// "Saved 2 changes: reports.get ask->allow, mode normal->read-only".
func Summary(changes []Change) string {
	if len(changes) == 0 {
		return "No changes saved"
	}
	return fmt.Sprintf("Saved %s: %s", countChanges(len(changes)), listChanges(changes))
}

// BaselineSummary renders the post-save line for a config written where no
// trusted config existed before (first run, tamper recovery). There is no
// previous state to diff against, so it reports how the written config
// differs from the defaults, e.g. "Created config with the default settings"
// or "Re-signed config: 1 change from the defaults: mode normal->stopped".
func BaselineSummary(verb string, fromDefaults []Change) string {
	if len(fromDefaults) == 0 {
		return verb + " config with the default settings"
	}
	return fmt.Sprintf("%s config: %s from the defaults: %s", verb, countChanges(len(fromDefaults)), listChanges(fromDefaults))
}

func countChanges(n int) string {
	if n == 1 {
		return "1 change"
	}
	return fmt.Sprintf("%d changes", n)
}

// listChanges joins at most maxSummaryItems changes so the line stays short.
func listChanges(changes []Change) string {
	parts := make([]string, 0, maxSummaryItems+1)
	for i, c := range changes {
		if i == maxSummaryItems {
			parts = append(parts, fmt.Sprintf("and %d more", len(changes)-maxSummaryItems))
			break
		}
		parts = append(parts, c.String())
	}
	return strings.Join(parts, ", ")
}
