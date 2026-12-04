package h1api

import (
	"fmt"
	"regexp"
	"strings"
)

// maxFields bounds a --fields list.
const maxFields = 50

var fieldSegment = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// ParseFields parses "--fields a,b.c": comma-separated keys, each made of
// [A-Za-z0-9_-]+ segments joined by dots, at most 50, whitespace around
// commas allowed. Duplicates are dropped. Empty input means "no projection"
// and yields nil.
func ParseFields(s string) ([]string, error) {
	if strings.TrimSpace(s) == "" {
		return nil, nil
	}
	var fields []string
	seen := map[string]bool{}
	for _, raw := range strings.Split(s, ",") {
		f := strings.TrimSpace(raw)
		for _, seg := range strings.Split(f, ".") {
			if !fieldSegment.MatchString(seg) {
				return nil, fmt.Errorf("invalid field %q: use letters, digits, _ and -, with dots for nesting", f)
			}
		}
		if !seen[f] {
			seen[f] = true
			fields = append(fields, f)
		}
	}
	if len(fields) > maxFields {
		return nil, fmt.Errorf("too many fields: %d (max %d)", len(fields), maxFields)
	}
	return fields, nil
}

// fieldTree is a parsed projection: each key maps to the projection of its
// value, or to nil when the whole value is kept.
type fieldTree map[string]fieldTree

func newFieldTree(fields []string) fieldTree {
	root := fieldTree{}
	for _, f := range fields {
		node := root
		segs := strings.Split(f, ".")
		for i, seg := range segs {
			child, exists := node[seg]
			if exists && child == nil {
				break // an ancestor is already kept whole
			}
			if i == len(segs)-1 {
				node[seg] = nil
				break
			}
			if !exists {
				child = fieldTree{}
				node[seg] = child
			}
			node = child
		}
	}
	return root
}

// Project keeps only the listed (possibly dotted) keys in each object of
// data. Arrays are projected element-wise, including arrays found under a
// dotted path. Missing keys are omitted; a null value under a dotted path is
// kept as null. With no fields, data is returned as is.
func Project(data any, fields []string) any {
	if len(fields) == 0 {
		return data
	}
	if out, ok := project(data, newFieldTree(fields)); ok {
		return out
	}
	return data
}

// project applies t to v. ok is false when v is a scalar that a sub-path
// cannot select from.
func project(v any, t fieldTree) (out any, ok bool) {
	switch v := v.(type) {
	case nil:
		return nil, true
	case []any:
		items := make([]any, 0, len(v))
		for _, item := range v {
			if p, ok := project(item, t); ok {
				items = append(items, p)
			}
		}
		return items, true
	case map[string]any:
		m := make(map[string]any, len(t))
		for key, sub := range t {
			val, present := v[key]
			if !present {
				continue
			}
			if sub == nil {
				m[key] = val
			} else if p, ok := project(val, sub); ok {
				m[key] = p
			}
		}
		return m, true
	}
	return nil, false
}
