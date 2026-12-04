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
	return map[string]any{
		"$schema":              schemaDialect,
		"type":                 "object",
		"additionalProperties": false,
		"required":             required,
		"properties":           props,
	}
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
	case OptionPage.Name:
		s["default"] = 1
	case OptionPageSize.Name:
		s["default"] = DefaultPageSize
		s["maximum"] = MaxPageSize
	case OptionMaxItems.Name:
		s["default"] = DefaultMaxItems
		s["maximum"] = MaxMaxItems
	}
	if p.In == InBody && t.Body != nil {
		s["contentMediaType"] = "application/json"
		s["contentSchema"] = t.BodySchema(lang)
	}
	return s
}

// BodySchema returns a JSON Schema for the JSON document a write tool reads
// from --file, or nil when the tool takes no JSON body. A complete JSON:API
// document of the form {"data":{"type":...,"attributes":{...}}} is accepted
// as well; the schema describes the attributes object.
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
		if len(f.Enum) > 0 {
			fs["enum"] = f.Enum
		}
		props[f.Name] = fs
		if f.Required {
			required = append(required, f.Name)
		}
	}
	desc := Text{
		EN: "Attributes of the " + strconv.Quote(t.Body.Type) + " resource. A full JSON:API document {\"data\":{\"type\":" + strconv.Quote(t.Body.Type) + ",\"attributes\":{...}}} is also accepted.",
		JA: strconv.Quote(t.Body.Type) + " リソースの属性。JSON:API 形式の {\"data\":{\"type\":" + strconv.Quote(t.Body.Type) + ",\"attributes\":{...}}} も受け付けます。",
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
