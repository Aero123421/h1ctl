package tools

import (
	"encoding/json"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/mattn/go-runewidth"
)

// specTable is SPEC.md §3 verbatim: the registry must match it exactly.
var specTable = []struct {
	id       ID
	category Category
	method   string
	path     string
	def      Permission
}{
	{"programs.list", PublicRead, "GET", "/v1/hackers/programs", Allow},
	{"programs.get", PublicRead, "GET", "/v1/hackers/programs/{handle}", Allow},
	{"scopes.list", PublicRead, "GET", "/v1/hackers/programs/{handle}/structured_scopes", Allow},
	{"scopes.exclusions", PublicRead, "GET", "/v1/hackers/programs/{handle}/scope_exclusions", Allow},
	{"weaknesses.list", PublicRead, "GET", "/v1/hackers/programs/{handle}/weaknesses", Allow},
	{"hacktivity.search", PublicRead, "GET", "/v1/hackers/hacktivity", Allow},
	{"reports.list", PrivateRead, "GET", "/v1/hackers/me/reports", Ask},
	{"reports.get", PrivateRead, "GET", "/v1/hackers/reports/{id}", Ask},
	{"intents.list", PrivateRead, "GET", "/v1/hackers/report_intents", Ask},
	{"intents.get", PrivateRead, "GET", "/v1/hackers/report_intents/{id}", Ask},
	{"payments.balance", PrivateRead, "GET", "/v1/hackers/payments/balance", Ask},
	{"payments.earnings", PrivateRead, "GET", "/v1/hackers/payments/earnings", Ask},
	{"payments.payouts", PrivateRead, "GET", "/v1/hackers/payments/payouts", Ask},
	{"intents.create", Drafts, "POST", "/v1/hackers/report_intents", Ask},
	{"intents.update", Drafts, "PATCH", "/v1/hackers/report_intents/{id}", Ask},
	{"intents.attach", Drafts, "POST", "/v1/hackers/report_intents/{id}/attachments", Ask},
	{"intents.delete", Destructive, "DELETE", "/v1/hackers/report_intents/{id}", Deny},
	{"intents.detach", Destructive, "DELETE", "/v1/hackers/report_intents/{id}/attachments/{attachment_id}", Deny},
	{"intents.submit", Submissions, "POST", "/v1/hackers/report_intents/{id}/submit", Ask},
	{"reports.create", Submissions, "POST", "/v1/hackers/reports", Ask},
}

func TestRegistryMatchesSpec(t *testing.T) {
	all := All()
	if len(all) != len(specTable) {
		t.Fatalf("registry has %d tools, SPEC lists %d", len(all), len(specTable))
	}
	for i, want := range specTable {
		got := all[i]
		if got.ID != want.id || got.Category != want.category || got.Method != want.method ||
			got.Path != want.path || got.Default != want.def {
			t.Errorf("tool %d = {%s %s %s %s %s}, want {%s %s %s %s %s}", i,
				got.ID, got.Category, got.Method, got.Path, got.Default,
				want.id, want.category, want.method, want.path, want.def)
		}
		if lt, ok := Lookup(want.id); !ok || lt.ID != want.id {
			t.Errorf("Lookup(%s) failed", want.id)
		}
		if lt, ok := LookupCLI(want.id.Group(), want.id.Action()); !ok || lt.ID != want.id {
			t.Errorf("LookupCLI(%s) failed", got.CLIPath())
		}
	}
	if _, ok := Lookup("reports.destroy"); ok {
		t.Error("Lookup of an unknown tool succeeded")
	}
}

func TestSubmissionToolsDefaultToAsk(t *testing.T) {
	for _, tool := range All() {
		if tool.Submission() && tool.Default == Allow {
			t.Errorf("%s is a submission tool but defaults to allow", tool.ID)
		}
		if tool.Submission() && tool.ReadOnly() {
			t.Errorf("%s is a submission tool but read-only; submission tools must be writes", tool.ID)
		}
	}
}

var placeholder = regexp.MustCompile(`\{([a-z_]+)\}`)

func TestPathPlaceholdersHaveValidatedParams(t *testing.T) {
	for _, tool := range All() {
		holes := map[string]bool{}
		for _, m := range placeholder.FindAllStringSubmatch(tool.Path, -1) {
			holes[m[1]] = true
		}
		for _, p := range tool.Params {
			if p.In != InPath {
				continue
			}
			if !holes[p.API] {
				t.Errorf("%s: path param --%s maps to {%s}, which is not in %s", tool.ID, p.Name, p.API, tool.Path)
			}
			if p.Pattern == nil || !p.Required {
				t.Errorf("%s: path param --%s must be required and pattern-validated", tool.ID, p.Name)
			}
			delete(holes, p.API)
		}
		for h := range holes {
			t.Errorf("%s: placeholder {%s} has no parameter", tool.ID, h)
		}
	}
}

func TestToolShapeInvariants(t *testing.T) {
	for _, tool := range All() {
		if tool.Paginated && !tool.ReadOnly() {
			t.Errorf("%s: only reads can paginate", tool.ID)
		}
		if tool.Scope == ScopeResource && tool.Resource == ResourceNone {
			t.Errorf("%s: resource-scoped tool must name its resource", tool.ID)
		}
		if tool.Scope != ScopeResource && tool.Resource != ResourceNone {
			t.Errorf("%s: only resource-scoped tools name a resource", tool.ID)
		}
		wantClass := RateRead
		switch {
		case !tool.ReadOnly():
			wantClass = RateWrite
		case strings.HasSuffix(tool.Path, "/structured_scopes"):
			wantClass = RateScopes
		}
		if tool.RateClass != wantClass {
			t.Errorf("%s: rate class %d, want %d", tool.ID, tool.RateClass, wantClass)
		}
		hasBodyParam := false
		for _, p := range tool.Params {
			if p.In == InBody {
				hasBodyParam = true
			}
		}
		if hasBodyParam != (tool.Body != nil) {
			t.Errorf("%s: --file body parameter and Body spec must come together", tool.ID)
		}
		if tool.HourlyCap() <= 0 {
			t.Errorf("%s: hourly cap must be positive", tool.ID)
		}
		if tool.Method == http.MethodGet && tool.Body != nil {
			t.Errorf("%s: GET tools take no body", tool.ID)
		}
	}
}

// TUI rows and detail panes align columns, so registry text must not contain
// East Asian ambiguous-width runes (they render 1 or 2 cells depending on the
// terminal) or control characters.
func TestTextIsBilingualAndWidthSafe(t *testing.T) {
	check := func(where string, tx Text) {
		t.Helper()
		if tx.EN == "" || tx.JA == "" {
			t.Errorf("%s: missing translation: %+v", where, tx)
		}
		for _, s := range []string{tx.EN, tx.JA} {
			if !utf8.ValidString(s) {
				t.Errorf("%s: invalid UTF-8", where)
			}
			for _, r := range s {
				if runewidth.IsAmbiguousWidth(r) || r < 0x20 {
					t.Errorf("%s: contains width-ambiguous or control rune %U in %q", where, r, s)
				}
			}
		}
	}
	for _, c := range Categories() {
		check(c.String()+" title", c.Title())
	}
	for _, tool := range All() {
		check(string(tool.ID)+" description", tool.Description)
		check(string(tool.ID)+" risk", tool.Risk)
		for _, p := range append(append([]Param{}, tool.Params...), tool.Options()...) {
			check(string(tool.ID)+" --"+p.Name, p.Description)
		}
		if tool.Body != nil {
			for _, f := range tool.Body.Fields {
				check(string(tool.ID)+" body "+f.Name, f.Description)
			}
		}
	}
}

func TestParamValidationRejectsPathTricks(t *testing.T) {
	program, _ := mustTool(t, "programs.get").Param("program")
	id, _ := mustTool(t, "reports.get").Param("id")
	sort, _ := mustTool(t, "hacktivity.search").Param("sort")
	cases := []struct {
		p     Param
		value string
		ok    bool
	}{
		{program, "security", true},
		{program, "Acme_Corp-1", true},
		{program, "../reports/123", false},
		{program, "acme/../../me", false},
		{program, "acme%2f..", false},
		{program, "acme?x=1", false},
		{program, "", false},
		{program, "-leading-dash", false},
		{program, strings.Repeat("a", 101), false},
		{id, "12345", true},
		{id, "0", false},
		{id, "12a", false},
		{id, "1/../2", false},
		{id, "99999999999999999999", false},
		{sort, "-votes", true},
		{sort, "votes;drop", false},
	}
	for _, c := range cases {
		err := c.p.Validate(c.value)
		if (err == nil) != c.ok {
			t.Errorf("--%s %q: err=%v, want ok=%v", c.p.Name, c.value, err, c.ok)
		}
	}
}

func TestParamsSchemaDescribesFlags(t *testing.T) {
	for _, tool := range All() {
		raw, err := json.Marshal(tool.ParamsSchema("en"))
		if err != nil {
			t.Fatalf("%s: %v", tool.ID, err)
		}
		var s struct {
			Required   []string                  `json:"required"`
			Properties map[string]map[string]any `json:"properties"`
			Additional bool                      `json:"additionalProperties"`
		}
		if err := json.Unmarshal(raw, &s); err != nil {
			t.Fatalf("%s: %v", tool.ID, err)
		}
		for _, p := range tool.Params {
			if _, ok := s.Properties[p.Name]; !ok {
				t.Errorf("%s: schema lacks --%s", tool.ID, p.Name)
			}
		}
		for _, name := range []string{"fields", "dry-run"} {
			if _, ok := s.Properties[name]; !ok {
				t.Errorf("%s: schema lacks --%s", tool.ID, name)
			}
		}
		if _, ok := s.Properties["page-size"]; ok != tool.Paginated {
			t.Errorf("%s: page-size present=%v, paginated=%v", tool.ID, ok, tool.Paginated)
		}
		for _, r := range s.Required {
			if p, ok := tool.Param(r); !ok || !p.Required {
				t.Errorf("%s: %q listed as required", tool.ID, r)
			}
		}
		if (tool.BodySchema("en") == nil) != (tool.Body == nil) {
			t.Errorf("%s: body schema presence mismatch", tool.ID)
		}
	}
	create := mustTool(t, "reports.create").BodySchema("en")
	variants, _ := create["oneOf"].([]any)
	if len(variants) != 2 {
		t.Fatalf("reports.create BodySchema oneOf = %v, want 2 variants (flat + JSON:API envelope)", create["oneOf"])
	}
	flat, _ := variants[0].(map[string]any)
	req, _ := flat["required"].([]string)
	if strings.Join(req, ",") != "title,vulnerability_information,impact" {
		t.Errorf("reports.create required flat body fields = %v (team_handle optional when --program is given)", req)
	}
}

func TestGroupsAndIDs(t *testing.T) {
	want := []string{"programs", "scopes", "weaknesses", "hacktivity", "reports", "intents", "payments"}
	if got := Groups(); strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("Groups() = %v, want %v", got, want)
	}
	if n := len(InGroup("intents")); n != 8 {
		t.Errorf("intents group has %d tools, want 8", n)
	}
	if ID("intents.submit").Group() != "intents" || ID("intents.submit").Action() != "submit" {
		t.Error("ID split is wrong")
	}
	if _, err := ParsePermission("maybe"); err == nil {
		t.Error("ParsePermission accepted an unknown value")
	}
	if Allow.Strictness() >= Ask.Strictness() || Ask.Strictness() >= Deny.Strictness() {
		t.Error("permission strictness must be allow < ask < deny")
	}
	if Permission("bogus").Strictness() != Deny.Strictness() {
		t.Error("unknown permissions must be treated as the strictest")
	}
}

func mustTool(t *testing.T, id ID) Tool {
	t.Helper()
	tool, ok := Lookup(id)
	if !ok {
		t.Fatalf("missing tool %s", id)
	}
	return tool
}

func TestAccountPrivateField(t *testing.T) {
	for name, want := range map[string]bool{
		// Fields HackerOne fills in for the calling account.
		"bounty_earned_for_user":               true,
		"number_of_reports_for_user":           true,
		"number_of_valid_reports_for_user":     true,
		"last_invitation_accepted_at_for_user": true,
		"bookmarked":                           true,
		"invited_at":                           true,
		"accepted_at":                          true,
		"user_role":                            true,
		"reports_pending_for_user":             true,
		// Public program data.
		"handle":               false,
		"name":                 false,
		"offers_bounties":      false,
		"policy":               false,
		"currency":             false,
		"submission_state":     false,
		"started_accepting_at": false,
		"asset_identifier":     false,
		// Near misses: only the exact names, the user_ prefix and the
		// _for_user suffix match.
		"user":             false,
		"username":         false,
		"for_user":         false,
		"bookmarked_count": false,
		"last_accepted_at": false,
		"":                 false,
	} {
		if got := AccountPrivateField(name); got != want {
			t.Errorf("AccountPrivateField(%q) = %v, want %v", name, got, want)
		}
	}
}

// Only the program tools are known to mix account-private fields into public
// data; other tools return their data unchanged.
func TestAccountFieldsAreStrippedFromProgramTools(t *testing.T) {
	var got []ID
	for _, tool := range All() {
		if tool.StripAccountFields {
			got = append(got, tool.ID)
		}
	}
	if want := []ID{"programs.list", "programs.get"}; !slices.Equal(got, want) {
		t.Errorf("tools stripping account fields = %v, want %v", got, want)
	}
}
