package h1api

// Flatten turns raw JSON:API data into plain objects. A resource
// {id,type,attributes,relationships,links,meta} becomes {"id":..,"type":..}
// plus its attributes at top level plus each relationship name mapped to the
// flattened related resource(s) (object, array or null), recursively.
// Resource-level "links" and "meta" are dropped. An attribute named "id" or
// "type" is kept as "attr_id"/"attr_type"; a relationship whose name collides
// with an existing key is stored as "rel_<name>". Objects without
// "attributes"/"relationships" (payouts, balance) and non-map values pass
// through unchanged. Arrays are flattened element-wise.
//
// Only map[string]any and []any are inspected, so values of other types
// (such as the sanitizer's string wrapper) survive untouched.
func Flatten(data any) any {
	switch v := data.(type) {
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = Flatten(item)
		}
		return out
	case map[string]any:
		_, hasAttrs := v["attributes"].(map[string]any)
		_, hasRels := v["relationships"].(map[string]any)
		if hasAttrs || hasRels {
			return flattenResource(v)
		}
	}
	return data
}

func flattenResource(r map[string]any) map[string]any {
	out := map[string]any{}
	for _, key := range []string{"id", "type"} {
		if v, ok := r[key]; ok {
			out[key] = v
		}
	}
	attrs, _ := r["attributes"].(map[string]any)
	for k, v := range attrs {
		if k != "id" && k != "type" {
			out[k] = v
		}
	}
	// Renamed keys go in after the plain ones so a literal "attr_id"
	// attribute deterministically wins over the renamed "id".
	for _, k := range []string{"id", "type"} {
		if v, ok := attrs[k]; ok {
			setIfAbsent(out, "attr_"+k, v)
		}
	}

	rels, _ := r["relationships"].(map[string]any)
	collided := map[string]any{}
	for name, rel := range rels {
		var value any
		if m, ok := rel.(map[string]any); ok {
			data, ok := m["data"]
			if !ok {
				continue // links-only relationship: nothing to inline
			}
			value = Flatten(data)
		} else {
			value = Flatten(rel)
		}
		if _, taken := out[name]; taken {
			collided[name] = value
			continue
		}
		out[name] = value
	}
	for name, value := range collided {
		setIfAbsent(out, "rel_"+name, value)
	}
	return out
}

func setIfAbsent(m map[string]any, key string, v any) {
	if _, ok := m[key]; !ok {
		m[key] = v
	}
}
