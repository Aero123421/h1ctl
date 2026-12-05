// Package tools is the authoritative registry of every HackerOne Hacker API
// operation h1ctl exposes. Policy keys, CLI subcommands, flags, JSON Schemas,
// HTTP requests, README tables and TUI rows are all derived from it, so adding
// or changing a tool happens here and nowhere else.
package tools

import (
	"fmt"
	"net/http"
	"regexp"
	"strings"
)

// ID identifies a tool, e.g. "intents.submit". It doubles as the policy key in
// the signed config and maps to the CLI path "<group> <action>".
type ID string

// Group returns the CLI group ("intents" for "intents.submit").
func (id ID) Group() string {
	group, _, _ := strings.Cut(string(id), ".")
	return group
}

// Action returns the CLI action ("submit" for "intents.submit").
func (id ID) Action() string {
	_, action, _ := strings.Cut(string(id), ".")
	return action
}

// Category groups tools by blast radius. The order of the constants is the
// order in which categories are presented everywhere.
type Category int

// Categories, from least to most dangerous.
const (
	PublicRead Category = iota + 1
	PrivateRead
	Drafts
	Destructive
	Submissions
)

// Categories lists every category in presentation order.
func Categories() []Category {
	return []Category{PublicRead, PrivateRead, Drafts, Destructive, Submissions}
}

// String returns the stable machine name used in JSON output.
func (c Category) String() string {
	switch c {
	case PublicRead:
		return "public-read"
	case PrivateRead:
		return "private-read"
	case Drafts:
		return "drafts"
	case Destructive:
		return "destructive"
	case Submissions:
		return "submissions"
	}
	return fmt.Sprintf("category(%d)", int(c))
}

// Title returns the human-readable category name.
func (c Category) Title() Text {
	switch c {
	case PublicRead:
		return Text{EN: "Public Read", JA: "公開情報の読み取り"}
	case PrivateRead:
		return Text{EN: "Private Read", JA: "非公開情報の読み取り"}
	case Drafts:
		return Text{EN: "Drafts", JA: "下書き"}
	case Destructive:
		return Text{EN: "Destructive", JA: "破壊的操作"}
	case Submissions:
		return Text{EN: "Submissions", JA: "提出"}
	}
	return Text{EN: c.String(), JA: c.String()}
}

// HourlyCap is the default per-tool limit on executed calls per rolling hour.
// It exists to stop runaway agent loops, not to model HackerOne's own limits.
func (c Category) HourlyCap() int {
	switch c {
	case PublicRead:
		return 300
	case PrivateRead:
		return 120
	case Drafts:
		return 60
	case Destructive:
		return 20
	case Submissions:
		return 10
	}
	return 0
}

// Permission is the per-tool policy value stored in the signed config.
type Permission string

// Permission values, from loosest to strictest.
const (
	Allow Permission = "allow"
	Ask   Permission = "ask"
	Deny  Permission = "deny"
)

// Permissions lists every permission from loosest to strictest. This is the
// order values are displayed in and the order the TUI cycles through.
func Permissions() []Permission { return []Permission{Allow, Ask, Deny} }

// ParsePermission parses a config or CLI value.
func ParsePermission(s string) (Permission, error) {
	switch p := Permission(s); p {
	case Allow, Ask, Deny:
		return p, nil
	}
	return "", fmt.Errorf("invalid permission %q (want allow, ask or deny)", s)
}

// Strictness orders permissions: allow 0 < ask 1 < deny 2. Unknown values are
// treated as the strictest.
func (p Permission) Strictness() int {
	switch p {
	case Allow:
		return 0
	case Ask:
		return 1
	}
	return 2
}

// RateClass selects which client-side HackerOne rate limit bucket a request
// consumes.
type RateClass int

// Rate classes as documented by HackerOne.
const (
	RateRead   RateClass = iota + 1 // 600 requests / minute
	RateWrite                       // 25 requests / 20 seconds
	RateScopes                      // 50 requests / minute (structured scopes)
)

// ProgramScope says how a tool relates to a program handle, which decides how
// the program allowlist applies to it.
type ProgramScope int

// Program scopes.
const (
	// ScopeNone tools do not target one program (account-wide or cross-program
	// listings); the allowlist does not apply.
	ScopeNone ProgramScope = iota
	// ScopeHandle tools name the program directly via --program or the
	// team_handle body attribute.
	ScopeHandle
	// ScopeResource tools target an existing report or report intent; the
	// program is resolved from that resource.
	ScopeResource
)

// Resource names the kind of object a ScopeResource tool addresses.
type Resource int

// Resource kinds.
const (
	ResourceNone Resource = iota
	ResourceReport
	ResourceIntent
)

// Kind is the value type of a parameter.
type Kind int

// Parameter kinds.
const (
	KindString Kind = iota + 1
	KindInteger
	KindBoolean
)

// Location says where a parameter ends up in the HTTP request.
type Location int

// Parameter locations.
const (
	InPath       Location = iota + 1 // substituted into the path template
	InQuery                          // URL query parameter
	InBody                           // --file names a JSON document with the body attributes
	InAttachment                     // --file names a local file uploaded as multipart
	InBodyField                      // fills a body attribute (e.g. --program -> team_handle)
	InOption                         // consumed by h1ctl itself (pagination, projection, dry run)
)

// Validation patterns for path parameters. Values that reach a URL path are
// validated here so that e.g. "../reports/1" can never turn a public read into
// a private one.
var (
	HandlePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,99}$`)
	IDPattern     = regexp.MustCompile(`^[1-9][0-9]{0,18}$`)
)

// ValidHandle reports whether s is a syntactically valid program handle.
func ValidHandle(s string) bool { return HandlePattern.MatchString(s) }

// ValidID reports whether s is a syntactically valid numeric object ID.
func ValidID(s string) bool { return IDPattern.MatchString(s) }

// NormalizeHandle lowercases and trims a program handle for comparison.
func NormalizeHandle(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

// Param is one tool-specific CLI flag.
type Param struct {
	// Name is the flag name without dashes, e.g. "attachment-id".
	Name string
	Kind Kind
	// In says where the value goes in the request.
	In Location
	// API is the path placeholder, query key or body attribute the value
	// maps to (e.g. "handle", "queryString", "team_handle").
	API      string
	Required bool
	// Enum restricts the accepted values when non-empty.
	Enum []string
	// MaxLen bounds string values (0 = unbounded).
	MaxLen int
	// Pattern, when set, must match the whole value.
	Pattern *regexp.Regexp
	// What the parameter is, for help text and JSON Schema.
	Description Text
}

// Validate checks a raw flag value against the parameter's syntax.
func (p Param) Validate(v string) error {
	if p.MaxLen > 0 && len([]rune(v)) > p.MaxLen {
		return fmt.Errorf("--%s is longer than %d characters", p.Name, p.MaxLen)
	}
	if len(p.Enum) > 0 {
		for _, e := range p.Enum {
			if v == e {
				return nil
			}
		}
		return fmt.Errorf("--%s must be one of %s", p.Name, strings.Join(p.Enum, ", "))
	}
	if p.Pattern != nil && !p.Pattern.MatchString(v) {
		return fmt.Errorf("--%s has an invalid value %q", p.Name, v)
	}
	return nil
}

// Body describes the JSON:API document a write tool sends. Users supply the
// attributes object (or a full {"data":{...}} document) via --file.
type Body struct {
	// Type is the JSON:API resource type, e.g. "report-intent".
	Type   string
	Fields []BodyField
}

// Field returns the body field with the given attribute name.
func (b *Body) Field(name string) (BodyField, bool) {
	for _, f := range b.Fields {
		if f.Name == name {
			return f, true
		}
	}
	return BodyField{}, false
}

// BodyField is one allowed body attribute.
type BodyField struct {
	Name        string
	Kind        Kind
	Required    bool
	Enum        []string
	Description Text
}

// Tool is one registry entry.
type Tool struct {
	ID       ID
	Category Category
	// Method is the HTTP method; GET tools are reads, everything else writes.
	Method string
	// Path is the API path template, e.g. "/v1/hackers/programs/{handle}".
	Path string
	// Default is the permission a fresh config grants. Submission tools
	// default to Ask, though users can explicitly change them to Allow.
	Default Permission
	Scope   ProgramScope
	// Resource is what a ScopeResource tool addresses.
	Resource Resource
	// Paginated tools accept --page, --page-size, --all and --max-items.
	Paginated bool
	// MaxPageSize caps page[size] for this tool; 0 means the registry default
	// MaxPageSize (100). Hacktivity caps live responses at 50 per page.
	MaxPageSize int
	// OmitNextLink marks paginated tools whose live HackerOne responses omit
	// links.next even when further pages exist (e.g. hacktivity).
	OmitNextLink bool
	// Untrusted tools return third-party text and get meta.untrusted=true.
	Untrusted bool
	// MayHaveSignedURLs marks tools whose responses can include expiring_url
	// signed attachment URLs (redacted by default unless --include-signed-urls
	// is passed).
	MayHaveSignedURLs bool
	// StripAccountFields tools return objects that mix public data with
	// fields private to the calling account; the API client deletes every
	// field AccountPrivateField matches, at any depth, before returning.
	StripAccountFields bool
	RateClass          RateClass
	Params             []Param
	// Body is non-nil for tools that send a JSON document read from --file.
	Body        *Body
	Description Text
	Risk        Text
}

// Submission reports whether the tool submits a report to a program. When
// set to ask, submission prompts verify the target, show title/program/
// severity and ignore keys for one second.
func (t Tool) Submission() bool { return t.Category == Submissions }

// ReadOnly reports whether the tool only reads data (HTTP GET).
func (t Tool) ReadOnly() bool { return t.Method == http.MethodGet }

// CLIPath returns the subcommand path, e.g. "intents submit".
func (t Tool) CLIPath() string { return t.ID.Group() + " " + t.ID.Action() }

// HourlyCap returns the tool's hourly execution cap.
func (t Tool) HourlyCap() int { return t.Category.HourlyCap() }

// EffectiveMaxPageSize returns the largest page[size] accepted by t.
func (t Tool) EffectiveMaxPageSize() int {
	if t.MaxPageSize > 0 {
		return t.MaxPageSize
	}
	return MaxPageSize
}

// Param returns the tool-specific parameter with the given flag name.
func (t Tool) Param(name string) (Param, bool) {
	for _, p := range t.Params {
		if p.Name == name {
			return p, true
		}
	}
	return Param{}, false
}

// Text is a string in every supported UI language.
type Text struct {
	EN string
	JA string
}

// In returns the text for lang ("en" or "ja"), falling back to English.
func (t Text) In(lang string) string {
	if lang == "ja" && t.JA != "" {
		return t.JA
	}
	return t.EN
}

// accountFieldNames are account-private response fields that neither the
// user_ prefix nor the _for_user suffix catches.
var accountFieldNames = map[string]bool{"bookmarked": true, "invited_at": true, "accepted_at": true}

// AccountPrivateField reports whether a response field describes the calling
// account rather than the program, e.g. bounty_earned_for_user or
// bookmarked: the names above, any user_* and any *_for_user field.
func AccountPrivateField(name string) bool {
	return accountFieldNames[name] || strings.HasPrefix(name, "user_") || strings.HasSuffix(name, "_for_user")
}
