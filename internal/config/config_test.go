package config

import (
	"errors"
	"strings"
	"testing"

	"github.com/Aero123421/h1ctl/internal/tools"
)

func tool(t *testing.T, id tools.ID) tools.Tool {
	t.Helper()
	tl, ok := tools.Lookup(id)
	if !ok {
		t.Fatalf("unknown tool %s", id)
	}
	return tl
}

func TestDefaultMatchesRegistryAndSpecDefaults(t *testing.T) {
	c := Default()
	if err := c.Validate(); err != nil {
		t.Fatalf("Default() is invalid: %v", err)
	}
	for _, tl := range tools.All() {
		if got := c.Permission(tl); got != tl.Default {
			t.Errorf("%s default = %s, want %s", tl.ID, got, tl.Default)
		}
	}
	// SPEC §6: max_field_length defaults to 32,000 runes; §4: ./evidence.
	if c.Output.MaxFieldLength != 32000 {
		t.Errorf("max_field_length = %d, want 32000", c.Output.MaxFieldLength)
	}
	if strings.Join(c.Constraints.AllowedAttachDirs, ",") != "./evidence" {
		t.Errorf("allowed_attach_dirs = %v, want [./evidence]", c.Constraints.AllowedAttachDirs)
	}
	if c.Mode != ModeNormal || c.Programs.Mode != ProgramsAll {
		t.Error("defaults must be normal mode for all programs")
	}
}

func TestPermissionFailsClosed(t *testing.T) {
	c := Default()
	delete(c.Tools, "programs.list")
	if got := c.Permission(tool(t, "programs.list")); got != tools.Deny {
		t.Errorf("tool missing from config = %s, want deny", got)
	}
	c.Tools["programs.get"] = "sometimes"
	if got := c.Permission(tool(t, "programs.get")); got != tools.Deny {
		t.Errorf("unknown permission value = %s, want deny", got)
	}
	c.Tools["intents.submit"] = tools.Allow
	if got := c.Permission(tool(t, "intents.submit")); got != tools.Allow {
		t.Errorf("submission allow = %s, want allow", got)
	}
	if !c.SetPermission(tool(t, "reports.create"), tools.Allow) || c.Tools["reports.create"] != tools.Allow {
		t.Error("SetPermission rejected allow on a submission tool")
	}
	if !c.SetPermission(tool(t, "reports.create"), tools.Deny) || c.Tools["reports.create"] != tools.Deny {
		t.Error("SetPermission rejected deny on a submission tool")
	}
	if c.SetPermission(tool(t, "reports.create"), "bogus") {
		t.Error("SetPermission accepted an invalid permission value")
	}
}

func TestCloneIsDeep(t *testing.T) {
	a := Default()
	a.Programs.Allowlist = []string{"acme"}
	b := a.Clone()
	b.Tools["programs.list"] = tools.Deny
	b.Programs.Allowlist[0] = "evil"
	b.Constraints.AllowedAttachDirs[0] = "/"
	if a.Tools["programs.list"] != tools.Allow || a.Programs.Allowlist[0] != "acme" ||
		a.Constraints.AllowedAttachDirs[0] != DefaultAttachDir {
		t.Error("Clone shares state with the original")
	}
}

func TestValidateRejectsBadValues(t *testing.T) {
	cases := map[string]func(*Config){
		"mode":             func(c *Config) { c.Mode = "loose" },
		"programs mode":    func(c *Config) { c.Programs.Mode = "some" },
		"handle":           func(c *Config) { c.Programs.Allowlist = []string{"../x"} },
		"uppercase handle": func(c *Config) { c.Programs.Allowlist = []string{"Acme"} },
		"unsorted":         func(c *Config) { c.Programs.Allowlist = []string{"b", "a"} },
		"permission":       func(c *Config) { c.Tools["programs.list"] = "yes" },
		"attach dir":       func(c *Config) { c.Constraints.AllowedAttachDirs = []string{" "} },
		"sanitization":     func(c *Config) { c.Output.Sanitization = "off" },
		"field length":     func(c *Config) { c.Output.MaxFieldLength = 10 },
		"language":         func(c *Config) { c.Display.Language = "fr" },
		"borders":          func(c *Config) { c.Display.Borders = "fancy" },
		"mouse":            func(c *Config) { c.Display.Mouse = "maybe" },
		"proxy scheme":     func(c *Config) { c.Network.ProxyURL = "ftp://proxy:21" },
		"proxy host":       func(c *Config) { c.Network.ProxyURL = "http://" },
	}
	for name, mutate := range cases {
		c := Default()
		mutate(&c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s: Validate accepted an invalid config", name)
		}
	}
	c := Default()
	c.Network.ProxyURL = "socks5://127.0.0.1:1080"
	c.Tools["tools.removed-in-the-future"] = tools.Allow
	if err := c.Validate(); err != nil {
		t.Errorf("valid config rejected: %v", err)
	}
}

func TestPresets(t *testing.T) {
	ps := Presets()
	if len(ps) != 3 || ps[0].ID != PresetReadOnly || ps[1].ID != PresetDrafts || ps[2].ID != PresetAskAll {
		t.Fatalf("presets = %v, want read-only, drafts, ask-all", ps)
	}
	recommended := 0
	for _, p := range ps {
		if p.Recommended {
			recommended++
		}
		if p.Name.EN == "" || p.Name.JA == "" || p.Summary.EN == "" || p.Summary.JA == "" {
			t.Errorf("%s lacks a translation", p.ID)
		}
		applied := p.Apply(Default())
		for _, tl := range tools.All() {
			if tl.Submission() && applied.Permission(tl) == tools.Allow {
				t.Errorf("%s makes %s allow", p.ID, tl.ID)
			}
		}
		if err := applied.Validate(); err != nil {
			t.Errorf("%s produces an invalid config: %v", p.ID, err)
		}
	}
	if recommended != 1 {
		t.Errorf("%d recommended presets, want exactly 1", recommended)
	}

	ro, _ := LookupPreset(PresetReadOnly)
	c := ro.Apply(Default())
	for _, tl := range tools.All() {
		want := tools.Deny
		switch tl.Category {
		case tools.PublicRead:
			want = tools.Allow
		case tools.PrivateRead:
			want = tools.Ask
		}
		if got := c.Permission(tl); got != want {
			t.Errorf("read-only preset: %s = %s, want %s", tl.ID, got, want)
		}
	}
	drafts, _ := LookupPreset(PresetDrafts)
	if d := Diff(Default(), drafts.Apply(Default())); len(d) != 0 {
		t.Errorf("drafts preset must equal the SPEC defaults, diff: %v", d)
	}
	askAll, _ := LookupPreset(PresetAskAll)
	for _, tl := range tools.All() {
		if got := askAll.Apply(Default()).Permission(tl); got != tools.Ask {
			t.Errorf("ask-all: %s = %s", tl.ID, got)
		}
	}
	// Presets leave mode and allowlist alone.
	base := Default()
	base.Mode = ModeStopped
	base.Programs = Programs{Mode: ProgramsListed, Allowlist: []string{"acme"}}
	after := askAll.Apply(base)
	if after.Mode != ModeStopped || after.Programs.Mode != ProgramsListed || len(after.Programs.Allowlist) != 1 {
		t.Error("applying a preset changed non-tool settings")
	}
	if _, ok := LookupPreset("yolo"); ok {
		t.Error("unknown preset found")
	}
}

func TestDiffClassifiesRisk(t *testing.T) {
	type tc struct {
		name   string
		mutate func(*Config)
		want   string
		risk   Risk
	}
	cases := []tc{
		{"tool looser", func(c *Config) { c.Tools["reports.get"] = tools.Allow }, "reports.get ask->allow", Looser},
		{"tool stricter", func(c *Config) { c.Tools["programs.list"] = tools.Deny }, "programs.list allow->deny", Stricter},
		{"deny to ask", func(c *Config) { c.Tools["intents.delete"] = tools.Ask }, "intents.delete deny->ask", Looser},
		{"mode stricter", func(c *Config) { c.Mode = ModeReadOnly }, "mode normal->read-only", Stricter},
		{"kill switch", func(c *Config) { c.Mode = ModeStopped }, "mode normal->stopped", Stricter},
		{"listed", func(c *Config) { c.Programs.Mode = ProgramsListed }, "programs.mode all->listed", Stricter},
		{"allowlist add", func(c *Config) { c.Programs.Allowlist = []string{"acme"} }, "programs.allowlist +acme", Looser},
		{"sanitize standard", func(c *Config) { c.Output.Sanitization = SanitizeStandard }, "output.sanitization strict->standard", Looser},
		{"longer fields", func(c *Config) { c.Output.MaxFieldLength = 64000 }, "output.max_field_length 32000->64000", Looser},
		{"shorter fields", func(c *Config) { c.Output.MaxFieldLength = 4000 }, "output.max_field_length 32000->4000", Stricter},
		{"language", func(c *Config) { c.Display.Language = LangJA }, "display.language en->ja", Neutral},
		{"borders", func(c *Config) { c.Display.Borders = BordersASCII }, "display.borders auto->ascii", Neutral},
		{"mouse", func(c *Config) { c.Display.Mouse = On }, "display.mouse off->on", Neutral},
		{"attach dir", func(c *Config) { c.Constraints.AllowedAttachDirs = append(c.Constraints.AllowedAttachDirs, "/tmp") },
			"constraints.allowed_attach_dirs +/tmp", Looser},
		{"proxy", func(c *Config) { c.Network.ProxyURL = "http://proxy:8080" }, "network.proxy_url none->http://proxy:8080", Looser},
	}
	for _, c := range cases {
		to := Default()
		c.mutate(&to)
		d := Diff(Default(), to)
		if len(d) != 1 {
			t.Errorf("%s: %d changes %v, want 1", c.name, len(d), d)
			continue
		}
		if d[0].String() != c.want || d[0].Risk != c.risk {
			t.Errorf("%s: got %q (%s), want %q (%s)", c.name, d[0], d[0].Risk, c.want, c.risk)
		}
		if HasLooser(d) != (c.risk == Looser) {
			t.Errorf("%s: HasLooser = %v", c.name, HasLooser(d))
		}
	}

	// Removing from the allowlist is stricter; reverting gives no diff.
	from := Default()
	from.Programs.Allowlist = []string{"acme", "zeta"}
	to := from.Clone()
	to.Programs.Allowlist = []string{"zeta"}
	d := Diff(from, to)
	if len(d) != 1 || d[0].String() != "programs.allowlist -acme" || d[0].Risk != Stricter {
		t.Errorf("allowlist removal diff = %v", d)
	}
	if d := Diff(from, from.Clone()); len(d) != 0 {
		t.Errorf("identical configs differ: %v", d)
	}
	// Revision changes alone are not user-visible changes.
	bumped := from.Clone()
	bumped.Revision = 99
	if d := Diff(from, bumped); len(d) != 0 {
		t.Errorf("revision bump reported as change: %v", d)
	}
}

func TestDiffOrderAndSummary(t *testing.T) {
	to := Default()
	to.Tools["reports.get"] = tools.Allow
	to.Mode = ModeReadOnly
	d := Diff(Default(), to)
	// SPEC §7 example: "Saved 2 changes: reports.get ask->allow, ..."; mode
	// sorts first because global settings precede tools.
	if got := Summary(d); got != "Saved 2 changes: mode normal->read-only, reports.get ask->allow" {
		t.Errorf("Summary = %q", got)
	}
	if got := Summary(d[:1]); got != "Saved 1 change: mode normal->read-only" {
		t.Errorf("Summary(1) = %q", got)
	}
	many := Default()
	for _, tl := range tools.All()[:6] {
		many.Tools[tl.ID] = tools.Deny
	}
	if got := Summary(Diff(Default(), many)); !strings.HasSuffix(got, ", and 2 more") || strings.Count(got, "\n") != 0 {
		t.Errorf("long Summary = %q, want one line ending in ', and 2 more'", got)
	}
	if Summary(nil) != "No changes saved" {
		t.Error("empty summary")
	}
	if got := BaselineSummary("Created", nil); got != "Created config with the default settings" {
		t.Errorf("BaselineSummary(empty) = %q", got)
	}
	stopped := Default()
	stopped.Mode = ModeStopped
	if got := BaselineSummary("Re-signed", Diff(Default(), stopped)); got != "Re-signed config: 1 change from the defaults: mode normal->stopped" {
		t.Errorf("BaselineSummary = %q", got)
	}
}

func TestCredentials(t *testing.T) {
	good := Credentials{Username: "alice_h1", Token: "AbCd+/=123xyz"}
	if err := good.Validate(); err != nil {
		t.Fatalf("valid credentials rejected: %v", err)
	}
	for _, bad := range []Credentials{
		{Username: "", Token: "x"},
		{Username: "a", Token: ""},
		{Username: "a:b", Token: "x"},
		{Username: "a b", Token: "x"},
		{Username: "a", Token: "tok en"},
		{Username: "a", Token: "tok\x1b[2J"},
		{Username: "ä", Token: "x"},
	} {
		if bad.Validate() == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	if got := good.MaskedToken(); got != "*********3xyz" {
		t.Errorf("MaskedToken = %q", got)
	}
	if MaskSecret("abc") != "***" {
		t.Error("short secrets must be fully masked")
	}

	kr := NewMemoryKeyring()
	if _, err := LoadCredentials(kr); !errors.Is(err, ErrNotFound) {
		t.Errorf("empty keychain: err = %v", err)
	}
	if err := SaveCredentials(kr, good); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{}
	getenv := func(k string) string { return env[k] }
	c, src, err := ResolveCredentials(kr, getenv)
	if err != nil || src != SourceKeychain || c != good {
		t.Errorf("keychain resolve = %+v %s %v", c, src, err)
	}
	env[EnvUsername], env[EnvToken] = " ci-bot ", "envtoken\n"
	c, src, err = ResolveCredentials(kr, getenv)
	if err != nil || src != SourceEnv || c.Username != "ci-bot" || c.Token != "envtoken" {
		t.Errorf("env resolve = %+v %s %v; env must win and be trimmed", c, src, err)
	}
	delete(env, EnvToken)
	if _, _, err := ResolveCredentials(kr, getenv); err == nil {
		t.Error("a half-set environment must be an error")
	}
	delete(env, EnvUsername)
	kr.Unavailable = errors.New("locked")
	if _, src, err := ResolveCredentials(kr, getenv); src != SourceNone || !IsUnavailable(err) {
		t.Errorf("unreachable keychain: %s %v", src, err)
	}
}
