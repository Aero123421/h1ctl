// Package config owns h1ctl's policy configuration: its schema and defaults,
// presets, risk-classified diffs, HMAC signing, tamper detection, atomic
// owner-only persistence and OS keychain access.
package config

import (
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/Aero123421/h1ctl/internal/sanitize"
	"github.com/Aero123421/h1ctl/internal/tools"
)

// SchemaVersion is the config payload schema this build reads and writes.
const SchemaVersion = 1

// Mode is the global operating mode.
type Mode string

// Modes, from loosest to strictest.
const (
	ModeNormal   Mode = "normal"
	ModeReadOnly Mode = "read-only"
	// ModeStopped is the kill switch: every tool is denied.
	ModeStopped Mode = "stopped"
)

// Modes lists every mode from loosest to strictest.
func Modes() []Mode { return []Mode{ModeNormal, ModeReadOnly, ModeStopped} }

// ProgramsMode says whether program-targeting tools are limited to an allowlist.
type ProgramsMode string

// Programs modes, from loosest to strictest.
const (
	ProgramsAll    ProgramsMode = "all"
	ProgramsListed ProgramsMode = "listed"
)

// ProgramsModes lists every programs mode from loosest to strictest.
func ProgramsModes() []ProgramsMode { return []ProgramsMode{ProgramsAll, ProgramsListed} }

// Sanitization selects how aggressively untrusted text is escaped.
type Sanitization string

// Sanitization levels, from loosest to strictest.
const (
	// SanitizeStandard escapes terminal controls and the invisible, tag and
	// bidi characters SPEC.md lists.
	SanitizeStandard Sanitization = "standard"
	// SanitizeStrict additionally escapes every other invisible or
	// format-affecting code point (variation selectors, private use, ...).
	SanitizeStrict Sanitization = "strict"
)

// SanitizationLevels lists the levels from loosest to strictest.
func SanitizationLevels() []Sanitization { return []Sanitization{SanitizeStandard, SanitizeStrict} }

// Field length bounds for output.max_field_length.
const (
	DefaultMaxFieldLength = 8000
	MinMaxFieldLength     = 200
	MaxMaxFieldLength     = 100000
)

// FieldLengthChoices are the values the TUI offers, ascending.
func FieldLengthChoices() []int { return []int{1000, 2000, 4000, 8000, 16000, 32000} }

// Language is the UI language.
type Language string

// Supported languages.
const (
	LangEN Language = "en"
	LangJA Language = "ja"
)

// Languages lists every supported language.
func Languages() []Language { return []Language{LangEN, LangJA} }

// Borders selects the TUI border glyph set.
type Borders string

// Border settings.
const (
	BordersAuto    Borders = "auto"
	BordersUnicode Borders = "unicode"
	BordersASCII   Borders = "ascii"
)

// BorderStyles lists every border setting.
func BorderStyles() []Borders { return []Borders{BordersAuto, BordersUnicode, BordersASCII} }

// Toggle is an off/on setting.
type Toggle string

// Toggle values.
const (
	Off Toggle = "off"
	On  Toggle = "on"
)

// Toggles lists both toggle values.
func Toggles() []Toggle { return []Toggle{Off, On} }

// DefaultAttachDir is the default allowed attachment directory. Relative
// entries resolve against the working directory of each invocation.
const DefaultAttachDir = "./evidence"

// Programs holds the program allowlist settings.
type Programs struct {
	Mode ProgramsMode `json:"mode"`
	// Allowlist holds normalized (lowercase), sorted, unique handles.
	Allowlist []string `json:"allowlist"`
}

// Constraints holds argument constraints.
type Constraints struct {
	AllowedAttachDirs []string `json:"allowed_attach_dirs"`
}

// Output holds output shaping settings.
type Output struct {
	Sanitization   Sanitization `json:"sanitization"`
	MaxFieldLength int          `json:"max_field_length"`
}

// Display holds TUI settings.
type Display struct {
	Language Language `json:"language"`
	Borders  Borders  `json:"borders"`
	Mouse    Toggle   `json:"mouse"`
}

// Network holds connection settings.
type Network struct {
	// ProxyURL is the only proxy h1ctl ever uses; ambient HTTP(S)_PROXY
	// variables are ignored. Empty means a direct connection.
	ProxyURL string `json:"proxy_url"`
}

// Config is the signed policy configuration. Treat it as a value: use Clone
// before mutating a copy that shares maps or slices with another.
type Config struct {
	Version int `json:"version"`
	// Revision increases with every save. The keychain remembers the latest
	// revision so restoring an older signed file is detected as tampering.
	Revision    uint64                        `json:"revision"`
	Mode        Mode                          `json:"mode"`
	Programs    Programs                      `json:"programs"`
	Tools       map[tools.ID]tools.Permission `json:"tools"`
	Constraints Constraints                   `json:"constraints"`
	Output      Output                        `json:"output"`
	Display     Display                       `json:"display"`
	Network     Network                       `json:"network"`
}

// Default returns the configuration a fresh install starts with: every
// registry default (the "drafts" preset), normal mode, all programs.
func Default() Config {
	c := Config{
		Version:     SchemaVersion,
		Mode:        ModeNormal,
		Programs:    Programs{Mode: ProgramsAll, Allowlist: []string{}},
		Tools:       map[tools.ID]tools.Permission{},
		Constraints: Constraints{AllowedAttachDirs: []string{DefaultAttachDir}},
		Output:      Output{Sanitization: SanitizeStrict, MaxFieldLength: DefaultMaxFieldLength},
		Display:     Display{Language: LangEN, Borders: BordersAuto, Mouse: Off},
	}
	for _, t := range tools.All() {
		c.Tools[t.ID] = t.Default
	}
	return c
}

// Clone returns a deep copy.
func (c Config) Clone() Config {
	out := c
	out.Programs.Allowlist = slices.Clone(c.Programs.Allowlist)
	out.Constraints.AllowedAttachDirs = slices.Clone(c.Constraints.AllowedAttachDirs)
	out.Tools = make(map[tools.ID]tools.Permission, len(c.Tools))
	for k, v := range c.Tools {
		out.Tools[k] = v
	}
	return out
}

// Permission returns the configured permission for t. Tools missing from the
// config (for example tools added by a newer h1ctl) are denied, and a
// human-only tool can never be allow.
func (c Config) Permission(t tools.Tool) tools.Permission {
	p, ok := c.Tools[t.ID]
	if !ok {
		return tools.Deny
	}
	if _, err := tools.ParsePermission(string(p)); err != nil {
		return tools.Deny
	}
	if t.HumanOnly() && p == tools.Allow {
		return tools.Ask
	}
	return p
}

// SetPermission sets t's permission in place, clamping human-only tools so
// they can never become allow. It reports whether the value was accepted.
func (c *Config) SetPermission(t tools.Tool, p tools.Permission) bool {
	if t.HumanOnly() && p == tools.Allow {
		return false
	}
	if c.Tools == nil {
		c.Tools = map[tools.ID]tools.Permission{}
	}
	c.Tools[t.ID] = p
	return true
}

// Allows reports whether handle is on the program allowlist (case-insensitive).
func (c Config) Allows(handle string) bool {
	return slices.Contains(c.Programs.Allowlist, tools.NormalizeHandle(handle))
}

// Normalize canonicalizes list fields in place: allowlist handles are
// lowercased, sorted and deduplicated.
func (c *Config) Normalize() {
	list := make([]string, 0, len(c.Programs.Allowlist))
	for _, h := range c.Programs.Allowlist {
		list = append(list, tools.NormalizeHandle(h))
	}
	slices.Sort(list)
	c.Programs.Allowlist = slices.Compact(list)
	if c.Constraints.AllowedAttachDirs == nil {
		c.Constraints.AllowedAttachDirs = []string{}
	}
	if c.Tools == nil {
		c.Tools = map[tools.ID]tools.Permission{}
	}
}

// Validate reports every problem with c. A config that fails validation is
// never used to make policy decisions.
func (c Config) Validate() error {
	var errs []error
	bad := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }
	if c.Version != SchemaVersion {
		bad("unsupported config version %d (this h1ctl reads version %d)", c.Version, SchemaVersion)
	}
	if !slices.Contains(Modes(), c.Mode) {
		bad("invalid mode %q", c.Mode)
	}
	if !slices.Contains(ProgramsModes(), c.Programs.Mode) {
		bad("invalid programs.mode %q", c.Programs.Mode)
	}
	for i, h := range c.Programs.Allowlist {
		if !tools.ValidHandle(h) || h != tools.NormalizeHandle(h) {
			bad("invalid program handle %q in allowlist", h)
		}
		if i > 0 && c.Programs.Allowlist[i-1] >= h {
			bad("program allowlist must be sorted and unique")
		}
	}
	for id, p := range c.Tools {
		if _, err := tools.ParsePermission(string(p)); err != nil {
			bad("tools.%s: %v", id, err)
			continue
		}
		if t, ok := tools.Lookup(id); ok && t.HumanOnly() && p == tools.Allow {
			bad("tools.%s is human-only and can never be allow", id)
		}
	}
	for _, d := range c.Constraints.AllowedAttachDirs {
		if !ValidAttachDir(d) {
			bad("invalid allowed_attach_dirs entry %q: it must not be blank or contain control, invisible or bidi characters", d)
		}
	}
	if !slices.Contains(SanitizationLevels(), c.Output.Sanitization) {
		bad("invalid output.sanitization %q", c.Output.Sanitization)
	}
	if n := c.Output.MaxFieldLength; n < MinMaxFieldLength || n > MaxMaxFieldLength {
		bad("output.max_field_length %d is outside %d..%d", n, MinMaxFieldLength, MaxMaxFieldLength)
	}
	if !slices.Contains(Languages(), c.Display.Language) {
		bad("invalid display.language %q", c.Display.Language)
	}
	if !slices.Contains(BorderStyles(), c.Display.Borders) {
		bad("invalid display.borders %q", c.Display.Borders)
	}
	if !slices.Contains(Toggles(), c.Display.Mouse) {
		bad("invalid display.mouse %q", c.Display.Mouse)
	}
	if c.Network.ProxyURL != "" {
		if _, err := ParseProxyURL(c.Network.ProxyURL); err != nil {
			bad("network.proxy_url: %v", err)
		}
	}
	if len(errs) == 0 {
		return nil
	}
	// One line, so the reason reads cleanly in the TUI banner and in errors.
	msgs := make([]string, len(errs))
	for i, e := range errs {
		msgs[i] = e.Error()
	}
	return errors.New(strings.Join(msgs, "; "))
}

// ParseProxyURL validates an explicit proxy URL (http, https or socks5). It
// rejects credentials in the URL: config.json is no place for a password, and
// the URL is shown in every diff. Its errors never repeat the input.
func ParseProxyURL(raw string) (*url.URL, error) {
	if !displaySafe(raw) {
		return nil, errors.New("proxy URL contains control, invisible or bidi characters")
	}
	u, err := url.Parse(raw)
	if err != nil {
		// url.Error quotes the whole input, password included.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return nil, fmt.Errorf("invalid proxy URL: %w", err)
	}
	switch u.Scheme {
	case "http", "https", "socks5":
	default:
		return nil, fmt.Errorf("unsupported proxy scheme %q (want http, https or socks5)", u.Scheme)
	}
	if u.User != nil {
		return nil, errors.New("proxy URL must not contain a user name or password; h1ctl stores no secrets in config.json")
	}
	if u.Host == "" {
		return nil, errors.New("proxy URL has no host")
	}
	return u, nil
}

// ValidAttachDir reports whether d can be an allowed_attach_dirs entry: not
// blank, and display-safe, so the TUI and diffs show exactly the directory
// the policy uses. The TUI editor applies the same rule while typing.
func ValidAttachDir(d string) bool { return strings.TrimSpace(d) != "" && displaySafe(d) }

// displaySafe reports whether s prints as itself on one line: valid UTF-8
// without control, invisible, bidi or tag characters. Settings that the TUI
// and diffs print verbatim must be display-safe.
func displaySafe(s string) bool {
	out, _ := sanitize.String(s, sanitize.Options{Level: sanitize.Strict, SingleLine: true})
	return out == s
}
