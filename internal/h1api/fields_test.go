package h1api

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestParseFields(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want []string
	}{
		{"", nil},
		{"   ", nil},
		{"id", []string{"id"}},
		{"id, title ,program.handle", []string{"id", "title", "program.handle"}},
		{"a-b,c_d,E9", []string{"a-b", "c_d", "E9"}},
		{"id,id,title", []string{"id", "title"}},
		{strings.Repeat("f,", 49) + "f50", []string{"f", "f50"}},
	} {
		got, err := ParseFields(tc.in)
		if err != nil || !reflect.DeepEqual(got, tc.want) {
			t.Errorf("ParseFields(%q) = %q, %v; want %q", tc.in, got, err, tc.want)
		}
	}
	fifty := make([]string, 50)
	for i := range fifty {
		fifty[i] = "f" + strings.Repeat("x", i)
	}
	if got, err := ParseFields(strings.Join(fifty, ",")); err != nil || len(got) != 50 {
		t.Errorf("50 fields: %d, %v; want 50 accepted", len(got), err)
	}
	for _, bad := range []string{
		"a,,b", "a,", ",a", "a..b", ".a", "a.", "a b", "a;b", "a/b", "programs[0]", "名前", "a.b c",
		strings.Join(append(fifty, "extra"), ","),
	} {
		if got, err := ParseFields(bad); err == nil {
			t.Errorf("ParseFields(%q) = %q, want error", bad, got)
		}
	}
}

func TestProject(t *testing.T) {
	data := `[
		{"id":"1","title":"XSS","state":"open","program":{"handle":"security","name":"Sec"},
		 "attachments":[{"id":"5","file_name":"a.png","size":3},{"id":"6","file_name":"b.png"},"loose"],
		 "assignee":null},
		{"id":"2","title":"SQLi","program":null,"attachments":[]}
	]`
	for _, tc := range []struct {
		fields []string
		want   string
	}{
		{[]string{"id", "title"}, `[{"id":"1","title":"XSS"},{"id":"2","title":"SQLi"}]`},
		{[]string{"id", "program.handle"},
			`[{"id":"1","program":{"handle":"security"}},{"id":"2","program":null}]`},
		{[]string{"attachments.file_name"},
			`[{"attachments":[{"file_name":"a.png"},{"file_name":"b.png"}]},{"attachments":[]}]`},
		{[]string{"program.handle", "program"},
			`[{"program":{"handle":"security","name":"Sec"}},{"program":null}]`},
		{[]string{"title.length", "missing", "assignee.name"}, `[{"assignee":null},{}]`},
	} {
		got := Project(decode(t, data), tc.fields)
		if want := decode(t, tc.want); !reflect.DeepEqual(got, want) {
			g, _ := json.Marshal(got)
			t.Errorf("Project(%q) = %s, want %s", tc.fields, g, tc.want)
		}
	}
}

func TestProjectSingleObjectAndPassThrough(t *testing.T) {
	obj := map[string]any{"balance": json.Number("105"), "currency": "usd"}
	if got := Project(obj, []string{"balance"}); !reflect.DeepEqual(got, map[string]any{"balance": json.Number("105")}) {
		t.Errorf("Project(object) = %v", got)
	}
	if got := Project(obj, nil); !reflect.DeepEqual(got, obj) {
		t.Errorf("Project with no fields = %v, want input", got)
	}
	title := opaque{"x"}
	in := map[string]any{"title": title, "nested": map[string]any{"v": title}}
	want := map[string]any{"title": title, "nested": map[string]any{"v": title}}
	if got := Project(in, []string{"title", "nested.v"}); !reflect.DeepEqual(got, want) {
		t.Errorf("Project kept %#v, want %#v", got, want)
	}
	if got := Project(title, []string{"a"}); got != any(title) {
		t.Errorf("Project(scalar) = %#v, want it unchanged", got)
	}
}
