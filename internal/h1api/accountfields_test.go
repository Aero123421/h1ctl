package h1api

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"testing"
)

// accountFields are the account-private keys the fixtures plant. This list,
// not tools.AccountPrivateField, is what the tests check against.
var accountFields = []string{
	"bounty_earned_for_user", "number_of_reports_for_user", "number_of_valid_reports_for_user",
	"last_invitation_accepted_at_for_user", "bookmarked", "invited_at", "accepted_at", "user_role",
}

const accountMembers = `"bounty_earned_for_user":1500.5,"number_of_reports_for_user":4,` +
	`"number_of_valid_reports_for_user":3,"last_invitation_accepted_at_for_user":"2025-01-02T03:04:05Z",` +
	`"bookmarked":true,"invited_at":"2025-01-01T00:00:00Z","accepted_at":"2025-01-02T00:00:00Z","user_role":"member"`

// programJSON renders a program resource that carries the account fields at
// its top level, in its attributes and meta, and inside related resources.
func programJSON(id int) string {
	return fmt.Sprintf(`{"id":"%[1]d","type":"program",%[2]s,`+
		`"attributes":{"handle":"h%[1]d","name":"Program %[1]d","offers_bounties":true,"policy":"Be kind",%[2]s},`+
		`"meta":{%[2]s},"relationships":{`+
		`"structured_scopes":{"data":[{"id":"9","type":"structured-scope","attributes":{"asset_identifier":"a%[1]d.example.com",%[2]s}}]},`+
		`"weakness":{"data":{"id":"5","type":"weakness","attributes":{"name":"XSS",%[2]s}}}}}`, id, accountMembers)
}

func accountFieldsServer() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/hackers/programs/h1":
			writeJSON(w, 200, `{"data":`+programJSON(1)+`}`)
		case "/v1/hackers/programs":
			pages := map[string]string{"1": programJSON(1) + "," + programJSON(2), "2": programJSON(3)}
			writeJSON(w, 200, `{"data":[`+pages[r.URL.Query().Get("page[number]")]+`],"links":{}}`)
		case "/v1/hackers/programs/h1/structured_scopes":
			writeJSON(w, 200, `{"data":[{"id":"9","type":"structured-scope",`+
				`"attributes":{"asset_identifier":"a.example.com",`+accountMembers+`}}],"links":{}}`)
		default:
			writeJSON(w, 404, `{}`)
		}
	})
}

// keysAtAnyDepth returns every object key anywhere in v.
func keysAtAnyDepth(v any) map[string]bool {
	keys := map[string]bool{}
	var walk func(any)
	walk = func(v any) {
		switch v := v.(type) {
		case map[string]any:
			for k, child := range v {
				keys[k] = true
				walk(child)
			}
		case []any:
			for _, child := range v {
				walk(child)
			}
		}
	}
	walk(v)
	return keys
}

func TestProgramToolsNeverReturnAccountFields(t *testing.T) {
	c, _ := newTestClient(t, accountFieldsServer(), Options{})
	for _, tc := range []struct {
		name     string
		call     Call
		handles  []string
		requests int
	}{
		{"programs.get", Call{Tool: lookup(t, "programs.get"), Path: map[string]string{"handle": "h1"}},
			[]string{"h1"}, 1},
		{"programs.list one page", Call{Tool: lookup(t, "programs.list"), Page: Paging{Size: 2}},
			[]string{"h1", "h2"}, 1},
		{"programs.list all over two pages", Call{Tool: lookup(t, "programs.list"), Page: Paging{Size: 2, All: true}},
			[]string{"h1", "h2", "h3"}, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, err := c.Execute(context.Background(), tc.call)
			if err != nil {
				t.Fatal(err)
			}
			if res.Requests != tc.requests {
				t.Errorf("requests = %d, want %d", res.Requests, tc.requests)
			}
			keys := keysAtAnyDepth(res.Data)
			for _, f := range accountFields {
				if keys[f] {
					t.Errorf("account field %q reached the caller", f)
				}
			}

			flat := Flatten(res.Data)
			items, ok := flat.([]any)
			if !ok {
				items = []any{flat}
			}
			var handles []string
			for _, item := range items {
				p, _ := item.(map[string]any)
				h, _ := p["handle"].(string)
				handles = append(handles, h)
				if p["name"] != "Program "+h[1:] || p["offers_bounties"] != true || p["policy"] != "Be kind" {
					t.Errorf("%s: public attributes = %v", h, p)
				}
				scopes, _ := p["structured_scopes"].([]any)
				if len(scopes) != 1 || scopes[0].(map[string]any)["asset_identifier"] != "a"+h[1:]+".example.com" {
					t.Errorf("%s: structured_scopes = %v, want its asset_identifier kept", h, p["structured_scopes"])
				}
				if w, _ := p["weakness"].(map[string]any); w["name"] != "XSS" {
					t.Errorf("%s: weakness = %v, want its name kept", h, p["weakness"])
				}
			}
			if !slices.Equal(handles, tc.handles) {
				t.Errorf("handles = %v, want %v", handles, tc.handles)
			}
		})
	}
}

// The registry decides which tools are stripped: other tools pass their
// data through untouched, even when a key looks account-specific.
func TestToolsNotDeclaringAccountFieldsKeepThem(t *testing.T) {
	c, _ := newTestClient(t, accountFieldsServer(), Options{})
	res, err := c.Execute(context.Background(), Call{
		Tool: lookup(t, "scopes.list"), Path: map[string]string{"handle": "h1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	keys := keysAtAnyDepth(res.Data)
	for _, f := range accountFields {
		if !keys[f] {
			t.Errorf("scopes.list lost %q", f)
		}
	}
}
