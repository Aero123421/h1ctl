package h1api

import (
	"bytes"
	"encoding/json"
	"reflect"
	"testing"
)

// decode parses JSON the way Execute does (numbers as json.Number).
func decode(t *testing.T, s string) any {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader([]byte(s)))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

// opaque stands in for the sanitizer's wrapped strings: a type Flatten and
// Project must carry through untouched.
type opaque struct{ s string }

func TestFlatten(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   string
		want string
	}{
		{
			name: "resource with attributes, links and meta",
			in: `{"id":"1","type":"program","attributes":{"handle":"security","offers_bounties":true},
				"links":{"self":"x"},"meta":{"m":1}}`,
			want: `{"id":"1","type":"program","handle":"security","offers_bounties":true}`,
		},
		{
			name: "relationships object, array, null and links-only",
			in: `{"id":"9","type":"report","attributes":{"title":"XSS"},"relationships":{
				"program":{"data":{"id":"3","type":"program","attributes":{"handle":"security"}},"links":{"self":"x"}},
				"attachments":{"data":[{"id":"5","type":"attachment","attributes":{"file_name":"a.png"}},{"id":"6","type":"attachment"}]},
				"assignee":{"data":null},
				"activities":{"links":{"related":"x"}}}}`,
			want: `{"id":"9","type":"report","title":"XSS",
				"program":{"id":"3","type":"program","handle":"security"},
				"attachments":[{"id":"5","type":"attachment","file_name":"a.png"},{"id":"6","type":"attachment"}],
				"assignee":null}`,
		},
		{
			name: "nested relationships",
			in: `[{"id":"1","type":"earning-bounty-earned","attributes":{"amount":"50.0"},"relationships":{
				"bounty":{"data":{"id":"2","type":"bounty","attributes":{"awarded_amount":"50.0"},"relationships":{
					"report":{"data":{"id":"3","type":"report","attributes":{"title":"SQLi"}}}}}}}}]`,
			want: `[{"id":"1","type":"earning-bounty-earned","amount":"50.0",
				"bounty":{"id":"2","type":"bounty","awarded_amount":"50.0",
					"report":{"id":"3","type":"report","title":"SQLi"}}}]`,
		},
		{
			name: "attribute and relationship collisions",
			in: `{"id":"1","type":"report","attributes":{"id":"inner","type":"bug","program":"name"},
				"relationships":{"program":{"data":{"id":"3","type":"program"}},"title":{"data":null}}}`,
			want: `{"id":"1","type":"report","attr_id":"inner","attr_type":"bug","program":"name",
				"rel_program":{"id":"3","type":"program"},"title":null}`,
		},
		{
			name: "payouts are flat items",
			in:   `[{"amount":"100.0","paid_out_at":"2026-01-01","reference":"r","payout_provider":"paypal","status":"sent"}]`,
			want: `[{"amount":"100.0","paid_out_at":"2026-01-01","reference":"r","payout_provider":"paypal","status":"sent"}]`,
		},
		{
			name: "balance object",
			in:   `{"balance":105}`,
			want: `{"balance":105}`,
		},
		{
			name: "scalars and null",
			in:   `[1,"a",null,true]`,
			want: `[1,"a",null,true]`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := Flatten(decode(t, tc.in))
			if want := decode(t, tc.want); !reflect.DeepEqual(got, want) {
				g, _ := json.Marshal(got)
				w, _ := json.Marshal(want)
				t.Errorf("Flatten =\n%s\nwant\n%s", g, w)
			}
		})
	}
}

func TestFlattenPreservesUnknownValueTypes(t *testing.T) {
	title := opaque{"<script>"}
	in := []any{
		map[string]any{"id": "1", "type": "report",
			"attributes":    map[string]any{"title": title},
			"relationships": map[string]any{"program": map[string]any{"data": map[string]any{"id": "2", "type": "program", "attributes": map[string]any{"handle": opaque{"h"}}}}},
		},
		opaque{"loose"},
	}
	want := []any{
		map[string]any{"id": "1", "type": "report", "title": title,
			"program": map[string]any{"id": "2", "type": "program", "handle": opaque{"h"}}},
		opaque{"loose"},
	}
	if got := Flatten(in); !reflect.DeepEqual(got, want) {
		t.Errorf("Flatten = %#v, want %#v", got, want)
	}
}
