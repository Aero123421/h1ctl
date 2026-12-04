package h1api

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/Aero123421/h1ctl/internal/tools"
)

// specRequests is SPEC.md §3's endpoint table with placeholders filled in
// as handle=security, id=11, attachment_id=22.
var specRequests = map[tools.ID]string{
	"programs.list":     "GET /v1/hackers/programs",
	"programs.get":      "GET /v1/hackers/programs/security",
	"scopes.list":       "GET /v1/hackers/programs/security/structured_scopes",
	"scopes.exclusions": "GET /v1/hackers/programs/security/scope_exclusions",
	"weaknesses.list":   "GET /v1/hackers/programs/security/weaknesses",
	"hacktivity.search": "GET /v1/hackers/hacktivity",
	"reports.list":      "GET /v1/hackers/me/reports",
	"reports.get":       "GET /v1/hackers/reports/11",
	"intents.list":      "GET /v1/hackers/report_intents",
	"intents.get":       "GET /v1/hackers/report_intents/11",
	"payments.balance":  "GET /v1/hackers/payments/balance",
	"payments.earnings": "GET /v1/hackers/payments/earnings",
	"payments.payouts":  "GET /v1/hackers/payments/payouts",
	"intents.create":    "POST /v1/hackers/report_intents",
	"intents.update":    "PATCH /v1/hackers/report_intents/11",
	"intents.attach":    "POST /v1/hackers/report_intents/11/attachments",
	"intents.delete":    "DELETE /v1/hackers/report_intents/11",
	"intents.detach":    "DELETE /v1/hackers/report_intents/11/attachments/22",
	"intents.submit":    "POST /v1/hackers/report_intents/11/submit",
	"reports.create":    "POST /v1/hackers/reports",
}

// Which tools send a JSON document and which a multipart upload, per
// H1API.md; every other tool sends no body.
var (
	jsonBodyTools  = map[tools.ID]bool{"intents.create": true, "intents.update": true, "reports.create": true}
	multipartTools = map[tools.ID]bool{"intents.attach": true}
)

func TestEveryToolSendsItsSpecRequest(t *testing.T) {
	type seen struct {
		request, contentType, body string
	}
	var got seen
	c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = seen{r.Method + " " + r.URL.EscapedPath(), r.Header.Get("Content-Type"), string(b)}
		writeJSON(w, 200, `{"data":[],"links":{}}`)
	}), Options{})

	all := tools.All()
	if len(all) != len(specRequests) {
		t.Fatalf("registry has %d tools, SPEC lists %d", len(all), len(specRequests))
	}
	for _, tool := range all {
		t.Run(string(tool.ID), func(t *testing.T) {
			want, ok := specRequests[tool.ID]
			if !ok {
				t.Fatalf("%s is not in SPEC.md", tool.ID)
			}
			call := Call{Tool: tool, Path: map[string]string{"handle": "security", "id": "11", "attachment_id": "22"}}
			body := ""
			if tool.Body != nil {
				body = fmt.Sprintf(`{"data":{"type":%q,"attributes":{"description":"d"}}}`, tool.Body.Type)
				call.Body = []byte(body)
			}
			if multipartTools[tool.ID] {
				call.Upload = &Upload{FileName: "poc.txt", Content: strings.NewReader("poc"), Size: 3}
			}
			got = seen{}
			if _, err := c.Execute(context.Background(), call); err != nil {
				t.Fatal(err)
			}
			if got.request != want {
				t.Errorf("sent %q, want %q", got.request, want)
			}
			switch {
			case jsonBodyTools[tool.ID]:
				if got.contentType != "application/json" || got.body != body {
					t.Errorf("sent %q as %q, want the document verbatim as application/json", got.body, got.contentType)
				}
			case multipartTools[tool.ID]:
				if !strings.HasPrefix(got.contentType, "multipart/form-data; boundary=") || !strings.Contains(got.body, "poc") {
					t.Errorf("sent %q as %q, want a multipart upload", got.body, got.contentType)
				}
			default:
				if got.contentType != "" || got.body != "" {
					t.Errorf("sent body %q as %q, want none", got.body, got.contentType)
				}
			}
		})
	}
}
