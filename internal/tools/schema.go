package tools

import "strconv"

const schemaDialect = "https://json-schema.org/draft/2020-12/schema"

// ParamsSchema returns a JSON Schema describing the tool's CLI flags. Property
// names are flag names without the leading dashes.
func (t Tool) ParamsSchema(lang string) map[string]any {
	props := map[string]any{}
	required := []string{}
	for _, p := range append(append([]Param{}, t.Params...), t.Options()...) {
		props[p.Name] = paramSchema(t, p, lang)
		if p.Required {
			required = append(required, p.Name)
		}
	}
	s := map[string]any{
		"$schema":              schemaDialect,
		"type":                 "object",
		"additionalProperties": false,
		"required":             required,
		"properties":           props,
	}
	if t.Paginated {
		s["dependentRequired"] = map[string]any{
			OptionMaxItems.Name: []string{OptionAll.Name},
		}
		s["not"] = map[string]any{
			"required": []string{OptionAll.Name, OptionPage.Name},
			"properties": map[string]any{
				OptionAll.Name: map[string]any{"const": true},
			},
		}
	}
	return s
}

func paramSchema(t Tool, p Param, lang string) map[string]any {
	s := map[string]any{"description": p.Description.In(lang)}
	switch p.Kind {
	case KindInteger:
		s["type"] = "integer"
		s["minimum"] = 1
	case KindBoolean:
		s["type"] = "boolean"
		s["default"] = false
	default:
		s["type"] = "string"
		if p.Required {
			s["minLength"] = 1
		}
	}
	if p.Pattern != nil && p.Kind == KindString {
		s["pattern"] = p.Pattern.String()
	}
	if p.MaxLen > 0 {
		s["maxLength"] = p.MaxLen
	}
	if len(p.Enum) > 0 {
		s["enum"] = p.Enum
	}
	switch p.Name {
	case OptionFieldOffset.Name:
		s["minimum"] = 0
		s["default"] = 0
		s["maximum"] = MaxFieldOffset
	case OptionPage.Name:
		s["maximum"] = 1_000_000
	case OptionPageSize.Name:
		s["default"] = DefaultPageSize
		s["maximum"] = t.EffectiveMaxPageSize()
	case OptionMaxItems.Name:
		s["maximum"] = MaxMaxItems
	}
	return s
}

// BodySchema returns a JSON Schema for the JSON document a write tool reads
// from --file, or nil when the tool takes no JSON body. A complete JSON:API
// document of the form {"data":{"type":...,"attributes":{...}}} is accepted
// as well.
func (t Tool) BodySchema(lang string) map[string]any {
	if t.Body == nil {
		return nil
	}
	props := map[string]any{}
	required := []string{}
	for _, f := range t.Body.Fields {
		fs := map[string]any{"description": f.Description.In(lang)}
		switch f.Kind {
		case KindInteger:
			fs["type"] = "integer"
			fs["minimum"] = 1
		case KindBoolean:
			fs["type"] = "boolean"
		default:
			fs["type"] = "string"
			fs["minLength"] = 1
		}
		if f.Name == "team_handle" {
			fs["pattern"] = HandlePattern.String()
			fs["maxLength"] = 100
		}
		if len(f.Enum) > 0 {
			fs["enum"] = f.Enum
		}
		props[f.Name] = fs
		if f.Required {
			required = append(required, f.Name)
		}
	}
	desc := Text{
		EN: "Attributes of the " + strconv.Quote(t.Body.Type) + " resource (omitting \"type\"). A full JSON:API document {\"data\":{\"type\":" + strconv.Quote(t.Body.Type) + ",\"attributes\":{...}}} is also accepted. When --program is given, team_handle may be omitted.",
		JA: strconv.Quote(t.Body.Type) + " リソースの属性 (\"type\" は不要)。JSON:API 形式の {\"data\":{\"type\":" + strconv.Quote(t.Body.Type) + ",\"attributes\":{...}}} も受け付けます。--program を指定した場合は team_handle を省略できます。",
	}
	return map[string]any{
		"$schema":              schemaDialect,
		"type":                 "object",
		"description":          desc.In(lang),
		"additionalProperties": false,
		"required":             required,
		"properties":           props,
	}
}
