package h1api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
)

func TestPreviewCall(t *testing.T) {
	createBody := `{"data":{"type":"report-intent","attributes":{"team_handle":"security","description":"XSS","n":1.50}}}`
	for _, tc := range []struct {
		name string
		call Call
		want Preview
	}{
		{
			name: "GET with query",
			call: Call{
				Tool: lookup(t, "hacktivity.search"),
				Query: url.Values{
					"queryString": {"severity_rating:critical AND disclosed:true"},
					"sort":        {"-votes"},
				},
				Page: Paging{Number: 2, Size: 10},
			},
			want: Preview{Method: "GET", URL: "https://api.hackerone.com/v1/hackers/hacktivity" +
				"?page%5Bnumber%5D=2&page%5Bsize%5D=10&queryString=severity_rating%3Acritical+AND+disclosed%3Atrue&sort=-votes"},
		},
		{
			name: "all previews the first page at size 100",
			call: Call{Tool: lookup(t, "programs.list"), Page: Paging{All: true}},
			want: Preview{Method: "GET", URL: "https://api.hackerone.com/v1/hackers/programs?page%5Bnumber%5D=1&page%5Bsize%5D=100"},
		},
		{
			name: "JSON POST",
			call: Call{Tool: lookup(t, "intents.create"), Body: []byte(createBody)},
			want: Preview{Method: "POST", URL: "https://api.hackerone.com/v1/hackers/report_intents",
				Body: map[string]any{"data": map[string]any{"type": "report-intent", "attributes": map[string]any{
					"team_handle": "security", "description": "XSS", "n": json.Number("1.50"),
				}}}},
		},
		{
			name: "upload",
			call: Call{
				Tool: lookup(t, "intents.attach"), Path: map[string]string{"id": "12"},
				Upload: &Upload{FileName: "shot.png", Content: strings.NewReader("png"), Size: 3},
			},
			want: Preview{Method: "POST", URL: "https://api.hackerone.com/v1/hackers/report_intents/12/attachments",
				Body: map[string]any{"multipart": map[string]any{
					"field": "files[]", "file_name": "shot.png", "size": int64(3), "content_type": "image/png",
				}}},
		},
		{
			// The policy denied the call before the file was examined.
			name: "upload tool without an upload",
			call: Call{Tool: lookup(t, "intents.attach"), Path: map[string]string{"id": "12"}},
			want: Preview{Method: "POST", URL: "https://api.hackerone.com/v1/hackers/report_intents/12/attachments"},
		},
		{
			name: "upload without content, type from the extension",
			call: Call{
				Tool: lookup(t, "intents.attach"), Path: map[string]string{"id": "12"},
				Upload: &Upload{FileName: "shot.png", Size: 3},
			},
			want: Preview{Method: "POST", URL: "https://api.hackerone.com/v1/hackers/report_intents/12/attachments",
				Body: map[string]any{"multipart": map[string]any{
					"field": "files[]", "file_name": "shot.png", "size": int64(3), "content_type": "image/png",
				}}},
		},
		{
			name: "upload without content, declared type",
			call: Call{
				Tool: lookup(t, "intents.attach"), Path: map[string]string{"id": "12"},
				Upload: &Upload{FileName: "evidence", Size: 9, ContentType: "application/pdf"},
			},
			want: Preview{Method: "POST", URL: "https://api.hackerone.com/v1/hackers/report_intents/12/attachments",
				Body: map[string]any{"multipart": map[string]any{
					"field": "files[]", "file_name": "evidence", "size": int64(9), "content_type": "application/pdf",
				}}},
		},
		{
			name: "upload without content, unknown type",
			call: Call{
				Tool: lookup(t, "intents.attach"), Path: map[string]string{"id": "12"},
				Upload: &Upload{FileName: "evidence", Size: 9},
			},
			want: Preview{Method: "POST", URL: "https://api.hackerone.com/v1/hackers/report_intents/12/attachments",
				Body: map[string]any{"multipart": map[string]any{
					"field": "files[]", "file_name": "evidence", "size": int64(9),
				}}},
		},
		{
			// A preview never reads the file, so content it cannot rewind
			// does not matter and an unknown type is not sniffed.
			name: "upload content is never read",
			call: Call{
				Tool: lookup(t, "intents.attach"), Path: map[string]string{"id": "12"},
				Upload: &Upload{FileName: "evidence", Size: 8, Content: unseekable{strings.NewReader("%PDF-1.4")}},
			},
			want: Preview{Method: "POST", URL: "https://api.hackerone.com/v1/hackers/report_intents/12/attachments",
				Body: map[string]any{"multipart": map[string]any{
					"field": "files[]", "file_name": "evidence", "size": int64(8),
				}}},
		},
		{
			// The policy denied the call before --file was read.
			name: "body tool without a body",
			call: Call{Tool: lookup(t, "intents.create")},
			want: Preview{Method: "POST", URL: "https://api.hackerone.com/v1/hackers/report_intents"},
		},
		{
			name: "non-paginated tool ignores paging",
			call: Call{Tool: lookup(t, "intents.list"), Page: Paging{Number: -1, Size: 500, All: true}},
			want: Preview{Method: "GET", URL: "https://api.hackerone.com/v1/hackers/report_intents"},
		},
		{
			name: "DELETE without body",
			call: Call{Tool: lookup(t, "intents.detach"), Path: map[string]string{"id": "12", "attachment_id": "34"}},
			want: Preview{Method: "DELETE", URL: "https://api.hackerone.com/v1/hackers/report_intents/12/attachments/34"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := PreviewCall(tc.call)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("preview =\n%#v\nwant\n%#v", got, tc.want)
			}
		})
	}
}

func TestPreviewCallStillRejectsWiringMistakes(t *testing.T) {
	attach := func(u *Upload) Call {
		return Call{Tool: lookup(t, "intents.attach"), Path: map[string]string{"id": "12"}, Upload: u}
	}
	for name, call := range map[string]Call{
		"invalid JSON body":   {Tool: lookup(t, "intents.create"), Body: []byte(`{"data":`)},
		"body on GET tool":    {Tool: lookup(t, "programs.list"), Body: []byte(`{}`)},
		"upload on JSON tool": {Tool: lookup(t, "intents.submit"), Path: map[string]string{"id": "1"}, Upload: &Upload{FileName: "a.txt", Size: 1}},
		"unsafe file name":    attach(&Upload{FileName: "../etc/passwd", Size: 1}),
		"negative size":       attach(&Upload{FileName: "a.txt", Size: -1}),
		"invalid type":        attach(&Upload{FileName: "a.txt", Size: 1, ContentType: "text/"}),
		"missing placeholder": {Tool: lookup(t, "intents.attach")},
	} {
		if _, err := PreviewCall(call); err == nil {
			t.Errorf("%s: PreviewCall succeeded, want error", name)
		}
	}
}

// TestExecuteRejectsWhatOnlyAPreviewAllows pairs each call a dry run must
// describe with Execute's refusal to send it.
func TestExecuteRejectsWhatOnlyAPreviewAllows(t *testing.T) {
	var hits atomic.Int32
	c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		writeJSON(w, 200, `{"data":{}}`)
	}), Options{})
	attach := lookup(t, "intents.attach")
	for name, call := range map[string]Call{
		"upload tool without an upload": {Tool: attach, Path: map[string]string{"id": "12"}},
		"upload without content": {Tool: attach, Path: map[string]string{"id": "12"},
			Upload: &Upload{FileName: "shot.png", Size: 3}},
		"body tool without a body": {Tool: lookup(t, "intents.create")},
	} {
		if _, err := PreviewCall(call); err != nil {
			t.Errorf("%s: PreviewCall = %v, want a preview", name, err)
		}
		if _, err := c.Execute(context.Background(), call); err == nil {
			t.Errorf("%s: Execute succeeded, want error", name)
		}
	}
	if n := hits.Load(); n != 0 {
		t.Errorf("server received %d requests, want 0", n)
	}
}
