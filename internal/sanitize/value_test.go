package sanitize

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestValueSanitizesNestedTree(t *testing.T) {
	in := map[string]any{
		"title": "a\u202eb",
		"list":  []any{"x\x1b[0m", map[string]any{"deep": "\u200bz"}, 3.5, true, nil},
		"n":     json.Number("42"),
	}
	want := map[string]any{
		"title": `a\u{202E}b`,
		"list":  []any{`x\u{001B}[0m`, map[string]any{"deep": `\u{200B}z`}, 3.5, true, nil},
		"n":     json.Number("42"),
	}
	got := Value(in, Options{Level: Standard})
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Value = %#v, want %#v", got, want)
	}
}

func TestValueLeavesOtherTypesUntouched(t *testing.T) {
	for _, v := range []any{nil, json.Number("1.5"), 2.5, true, false, 7, int64(9)} {
		if got := Value(v, Options{Level: Strict, MaxFieldLength: 1}); got != v {
			t.Errorf("Value(%#v) = %#v, want it unchanged", v, got)
		}
	}
}

func TestValueSanitizesKeysWithoutLimit(t *testing.T) {
	long := strings.Repeat("k", 50) + "\u202e"
	got := Value(map[string]any{long: "v"}, Options{Level: Standard, MaxFieldLength: 5}).(map[string]any)
	want := strings.Repeat("k", 50) + `\u{202E}`
	if v, ok := got[want]; !ok || v != "v" {
		t.Errorf("keys = %v, want key %q kept whole with its value", got, want)
	}
}

func TestValueKeyCollisions(t *testing.T) {
	// The first original key is the literal text; the second is the real
	// character that escapes to the same text; the third is a literal "~2" key
	// that the collision suffix of the second must not overwrite.
	in := map[string]any{
		`\u{200B}`:   "literal",
		`\u{200B}~2`: "literal tilde",
		"\u200b":     "real",
	}
	got := Value(in, Options{Level: Standard}).(map[string]any)
	want := map[string]any{
		`\u{200B}`:   "literal",
		`\u{200B}~2`: "literal tilde",
		`\u{200B}~3`: "real",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Value = %#v, want %#v", got, want)
	}
}

func TestValueManyCollisionsKeepEveryValue(t *testing.T) {
	in := map[string]any{"a\u200b": 1, "a\u200c": 2, "a\u200d": 3}
	got := Value(in, Options{Level: Standard}).(map[string]any)
	if len(got) != 3 {
		t.Fatalf("got %d keys, want 3: %#v", len(got), got)
	}
	sum := 0
	for _, v := range got {
		sum += v.(int)
	}
	if sum != 6 {
		t.Errorf("values lost: %#v", got)
	}
}

func TestValueTruncationPropagates(t *testing.T) {
	in := map[string]any{
		"long":  strings.Repeat("x", 20),
		"short": "ok",
		"list":  []any{"fine", strings.Repeat("y", 20)},
	}
	got := Value(in, Options{Level: Standard, MaxFieldLength: 5}).(map[string]any)
	if v, ok := got["long"].(Truncated); !ok || v != "xxxxx [...truncated 15 chars]" {
		t.Errorf("long = %#v, want Truncated with marker", got["long"])
	}
	if v, ok := got["short"].(string); !ok || v != "ok" {
		t.Errorf("short = %#v, want plain string", got["short"])
	}
	list := got["list"].([]any)
	if _, ok := list[0].(string); !ok {
		t.Errorf("list[0] = %#v, want plain string", list[0])
	}
	if _, ok := list[1].(Truncated); !ok {
		t.Errorf("list[1] = %#v, want Truncated", list[1])
	}
	if !HasTruncated(got) {
		t.Error("HasTruncated = false, want true")
	}
}

func TestHasTruncated(t *testing.T) {
	tests := []struct {
		name string
		in   any
		want bool
	}{
		{"nil", nil, false},
		{"plain string", "x", false},
		{"truncated string", Truncated("x"), true},
		{"in map", map[string]any{"a": []any{map[string]any{"b": Truncated("x")}}}, true},
		{"in list", []any{"a", Truncated("b")}, true},
		{"none", map[string]any{"a": []any{"x", 1.0}}, false},
		{"empty", map[string]any{}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := HasTruncated(tt.in); got != tt.want {
				t.Errorf("HasTruncated = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestValueRetruncatesTruncated(t *testing.T) {
	got := Value(Truncated("a\u202eb"), Options{Level: Standard})
	if got != Truncated(`a\u{202E}b`) {
		t.Errorf("Value(Truncated) = %#v", got)
	}
}

func TestValueDoesNotMutateInput(t *testing.T) {
	build := func() map[string]any {
		return map[string]any{
			"a\u202e": []any{"x\x1b", map[string]any{"k\u200b": strings.Repeat("z", 30)}},
			"b":       "plain",
		}
	}
	in := build()
	Value(in, Options{Level: Strict, MaxFieldLength: 4})
	if !reflect.DeepEqual(in, build()) {
		t.Errorf("input was mutated: %#v", in)
	}
}

func TestValueKeepsNilContainers(t *testing.T) {
	if got := Value(map[string]any(nil), Options{}); !reflect.DeepEqual(got, map[string]any(nil)) {
		t.Errorf("nil map became %#v", got)
	}
	if got := Value([]any(nil), Options{}); !reflect.DeepEqual(got, []any(nil)) {
		t.Errorf("nil slice became %#v", got)
	}
}

func TestTruncatedMarshalsAsPlainString(t *testing.T) {
	b, err := json.Marshal(map[string]any{"a": Truncated("hi")})
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != `{"a":"hi"}` {
		t.Errorf("Marshal = %s", b)
	}
}

func TestValueHandlesDecodedJSON(t *testing.T) {
	var v any
	dec := json.NewDecoder(strings.NewReader(`{"a":"\u202e","b":[1,"\u001b[2J",{"c\u200b":null}]}`))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(Value(v, Options{Level: Standard}))
	if err != nil {
		t.Fatal(err)
	}
	want := `{"a":"\\u{202E}","b":[1,"\\u{001B}[2J",{"c\\u{200B}":null}]}`
	if string(b) != want {
		t.Errorf("Marshal = %s, want %s", b, want)
	}
}
