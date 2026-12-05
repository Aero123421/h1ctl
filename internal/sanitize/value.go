package sanitize

import (
	"maps"
	"slices"
	"strconv"
)

// Truncated is the type Value uses for strings it had to cut, so callers can
// still detect truncation after restructuring the tree (flattening,
// projection). It marshals to JSON as a plain string.
type Truncated string

// Value returns a sanitized deep copy of v, a decoded JSON value: map[string]any,
// []any, string and any nesting of them. Strings are sanitized with opts, and
// those that were cut become Truncated. Map keys are sanitized at opts.Level
// with no length limit; when two keys collide afterwards, the later ones in
// sorted order of the original keys get the suffix "~2", "~3", ... so no data
// is lost. Every other type (json.Number, float64, bool, nil, ...) is returned
// unchanged, so callers must hand Value decoded JSON and not typed containers.
// The input is never mutated.
func Value(v any, opts Options) any {
	switch x := v.(type) {
	case string:
		s, cut := String(x, opts)
		if cut {
			return Truncated(s)
		}
		return s
	case Truncated:
		s, _ := String(string(x), opts)
		return Truncated(s)
	case map[string]any:
		return object(x, opts)
	case []any:
		return array(x, opts)
	case []string:
		if x == nil {
			return nil
		}
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = Value(e, opts)
		}
		return out
	}
	return v
}

func object(m map[string]any, opts Options) map[string]any {
	if m == nil {
		return nil
	}
	keyOpts := Options{Level: opts.Level, SingleLine: opts.SingleLine}
	out := make(map[string]any, len(m))
	for _, k := range slices.Sorted(maps.Keys(m)) {
		base, _ := String(k, keyOpts)
		key := base
		for n := 2; ; n++ {
			if _, taken := out[key]; !taken {
				break
			}
			key = base + "~" + strconv.Itoa(n)
		}
		out[key] = Value(m[k], opts)
	}
	return out
}

func array(a []any, opts Options) []any {
	if a == nil {
		return nil
	}
	out := make([]any, len(a))
	for i, e := range a {
		out[i] = Value(e, opts)
	}
	return out
}

// HasTruncated reports whether v, any tree Value can return, contains a
// Truncated value.
func HasTruncated(v any) bool {
	switch x := v.(type) {
	case Truncated:
		return true
	case map[string]any:
		for _, e := range x {
			if HasTruncated(e) {
				return true
			}
		}
	case []any:
		return slices.ContainsFunc(x, HasTruncated)
	}
	return false
}
