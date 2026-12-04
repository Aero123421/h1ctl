package config

import "github.com/Aero123421/h1ctl/internal/tools"

// PresetID names a permission preset.
type PresetID string

// Preset IDs.
const (
	PresetReadOnly PresetID = "read-only"
	PresetDrafts   PresetID = "drafts"
	PresetAskAll   PresetID = "ask-all"
)

// Preset is a named set of per-tool permissions. Applying a preset only
// touches tool permissions; mode, allowlist and settings stay as they are.
type Preset struct {
	ID          PresetID
	Name        tools.Text
	Summary     tools.Text
	Recommended bool
	perm        func(tools.Tool) tools.Permission
}

var presets = []Preset{
	{
		ID:   PresetReadOnly,
		Name: tools.Text{EN: "Read-only", JA: "読み取り専用"},
		Summary: tools.Text{
			EN: "Public data is allowed, private data asks first, every write is denied.",
			JA: "公開情報は許可、非公開情報は事前に確認し、書き込みはすべて拒否します。",
		},
		perm: func(t tools.Tool) tools.Permission {
			switch t.Category {
			case tools.PublicRead:
				return tools.Allow
			case tools.PrivateRead:
				return tools.Ask
			}
			return tools.Deny
		},
	},
	{
		ID:          PresetDrafts,
		Name:        tools.Text{EN: "Drafts allowed (ask)", JA: "下書きを許可 (確認あり)"},
		Recommended: true,
		Summary: tools.Text{
			EN: "Public data is allowed; private data and drafts ask first; deletes are denied; submitting always needs you.",
			JA: "公開情報は許可、非公開情報と下書きは事前に確認、削除は拒否します。提出には毎回あなたの承認が必要です。",
		},
		perm: func(t tools.Tool) tools.Permission { return t.Default },
	},
	{
		ID:   PresetAskAll,
		Name: tools.Text{EN: "Ask everything", JA: "すべて確認"},
		Summary: tools.Text{
			EN: "Every tool asks for your approval in a terminal before it runs.",
			JA: "どのツールも実行前にターミナルであなたの承認を求めます。",
		},
		perm: func(tools.Tool) tools.Permission { return tools.Ask },
	},
}

// Presets returns every preset in presentation order.
func Presets() []Preset {
	out := make([]Preset, len(presets))
	copy(out, presets)
	return out
}

// LookupPreset returns the preset with the given ID.
func LookupPreset(id PresetID) (Preset, bool) {
	for _, p := range presets {
		if p.ID == id {
			return p, true
		}
	}
	return Preset{}, false
}

// Permission returns the permission the preset assigns to t. Human-only tools
// are clamped so a preset can never make them allow.
func (p Preset) Permission(t tools.Tool) tools.Permission {
	v := p.perm(t)
	if t.HumanOnly() && v == tools.Allow {
		return tools.Ask
	}
	return v
}

// Apply returns a copy of c with every registry tool set to the preset value.
func (p Preset) Apply(c Config) Config {
	out := c.Clone()
	for _, t := range tools.All() {
		out.Tools[t.ID] = p.Permission(t)
	}
	return out
}
