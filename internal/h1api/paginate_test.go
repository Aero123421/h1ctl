package h1api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/Aero123421/h1ctl/internal/tools"
)

func TestHasNext(t *testing.T) {
	for _, tc := range []struct {
		name  string
		links string // raw JSON for "links", "" to omit it
		items int
		want  bool
	}{
		{"links.next set", `{"self":"s","next":"https://api.hackerone.com/x?page[number]=2"}`, 1, true},
		{"links.next empty", `{"next":""}`, 2, false},
		{"links.next null", `{"next":null}`, 2, false},
		{"links without next on a full page", `{"self":"s","last":"l"}`, 2, false},
		{"empty links, full page", `{}`, 2, true},
		{"empty links, short page", `{}`, 1, false},
		{"no links, full page", ``, 2, true},
		{"no links, empty page", ``, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				doc := `{"data":` + itemsJSON(1, tc.items)
				if tc.links != "" {
					doc += `,"links":` + tc.links
				}
				writeJSON(w, 200, doc+"}")
			}), Options{})
			res, err := c.Execute(context.Background(), Call{Tool: lookup(t, "programs.list"), Page: Paging{Number: 2, Size: 2}})
			if err != nil {
				t.Fatal(err)
			}
			want := PageInfo{Number: 2, Size: 2, HasNext: tc.want}
			if *res.Page != want {
				t.Errorf("page = %+v, want %+v", *res.Page, want)
			}
		})
	}
}

// itemsJSON renders resources with ids first..first+n-1.
func itemsJSON(first, n int) string {
	items := make([]any, n)
	for i := range items {
		id := strconv.Itoa(first + i)
		items[i] = map[string]any{"id": id, "type": "program", "attributes": map[string]any{"handle": "h" + id}}
	}
	b, _ := json.Marshal(items)
	return string(b)
}

// listServer serves total items through page[number]/page[size] with empty
// links, recording each request's query.
type listServer struct {
	mu      sync.Mutex
	total   int
	queries []url.Values
}

func (s *listServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	s.mu.Lock()
	s.queries = append(s.queries, q)
	s.mu.Unlock()
	number, _ := strconv.Atoi(q.Get("page[number]"))
	size, _ := strconv.Atoi(q.Get("page[size]"))
	first := (number-1)*size + 1
	n := max(0, min(size, s.total-first+1))
	writeJSON(w, 200, `{"data":`+itemsJSON(first, n)+`,"links":{}}`)
}

func TestDefaultPaging(t *testing.T) {
	for _, tc := range []struct {
		name     string
		page     Paging
		wantSize string
	}{
		{"single page defaults to 25", Paging{}, "25"},
		{"all defaults to 100", Paging{All: true}, "100"},
		{"all keeps an explicit size", Paging{All: true, Size: 10}, "10"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := &listServer{total: 3}
			c, _ := newTestClient(t, srv, Options{})
			if _, err := c.Execute(context.Background(), Call{Tool: lookup(t, "programs.list"), Page: tc.page}); err != nil {
				t.Fatal(err)
			}
			q := srv.queries[0]
			if q.Get("page[number]") != "1" || q.Get("page[size]") != tc.wantSize {
				t.Errorf("first query = %v, want page[number]=1 page[size]=%s", q, tc.wantSize)
			}
		})
	}
}

func TestAllFollowsPagesUpToMaxItems(t *testing.T) {
	for _, tc := range []struct {
		name     string
		total    int
		maxItems int
		wantIDs  int
		wantReqs int
		wantPage PageInfo
	}{
		{"truncates mid-page", 7, 5, 5, 2, PageInfo{Number: 2, Size: 3, HasNext: true, Items: 5}},
		{"truncates the final short page", 5, 4, 4, 2, PageInfo{Number: 2, Size: 3, HasNext: true, Items: 4}},
		{"stops at a short page", 7, 100, 7, 3, PageInfo{Number: 3, Size: 3, HasNext: false, Items: 7}},
		{"stops at an empty page", 6, 100, 6, 3, PageInfo{Number: 3, Size: 3, HasNext: false, Items: 6}},
		{"cap reached at page end with more data", 9, 6, 6, 2, PageInfo{Number: 2, Size: 3, HasNext: true, Items: 6}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := &listServer{total: tc.total}
			c, _ := newTestClient(t, srv, Options{})
			res, err := c.Execute(context.Background(), Call{
				Tool: lookup(t, "programs.list"), Page: Paging{Size: 3, All: true, MaxItems: tc.maxItems},
			})
			if err != nil {
				t.Fatal(err)
			}
			items := res.Data.([]any)
			if len(items) != tc.wantIDs || res.Requests != tc.wantReqs || *res.Page != tc.wantPage {
				t.Errorf("items=%d requests=%d page=%+v; want %d, %d, %+v",
					len(items), res.Requests, *res.Page, tc.wantIDs, tc.wantReqs, tc.wantPage)
			}
			for i, item := range items {
				if id := item.(map[string]any)["id"]; id != strconv.Itoa(i+1) {
					t.Fatalf("item %d has id %v, want %d", i, id, i+1)
				}
			}
		})
	}
}

func TestAllNeverExceedsMaxMaxItems(t *testing.T) {
	srv := &listServer{total: 1 << 30}
	c, _ := newTestClient(t, srv, Options{})
	res, err := c.Execute(context.Background(), Call{
		Tool: lookup(t, "programs.list"), Page: Paging{All: true, MaxItems: 1_000_000},
	})
	if err != nil {
		t.Fatal(err)
	}
	if n := len(res.Data.([]any)); n != 50000 || res.Requests != 500 || !res.Page.HasNext {
		t.Errorf("items=%d requests=%d has_next=%v; want 50000, 500, true", n, res.Requests, res.Page.HasNext)
	}
}

func TestAllKeepsItemsWithoutIDs(t *testing.T) {
	// Payouts are flat objects with no id; identical ones are distinct payouts.
	var hits atomic.Int32
	c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		payout := `{"amount":"100.00","status":"sent"}`
		if hits.Add(1) == 1 {
			writeJSON(w, 200, `{"data":[`+payout+`,`+payout+`],"links":{}}`)
			return
		}
		writeJSON(w, 200, `{"data":[`+payout+`],"links":{}}`)
	}), Options{})
	res, err := c.Execute(context.Background(), Call{Tool: lookup(t, "payments.payouts"), Page: Paging{Size: 2, All: true}})
	if err != nil {
		t.Fatal(err)
	}
	if n := len(res.Data.([]any)); n != 3 {
		t.Errorf("items = %d, want 3", n)
	}
}

func TestAllEmptyResultIsEmptyList(t *testing.T) {
	c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, `{"data":[],"links":{}}`)
	}), Options{})
	res, err := c.Execute(context.Background(), Call{Tool: lookup(t, "programs.list"), Page: Paging{All: true}})
	if err != nil {
		t.Fatal(err)
	}
	if items, ok := res.Data.([]any); !ok || len(items) != 0 || res.Page.HasNext {
		t.Errorf("data = %#v page = %+v, want empty list without next", res.Data, *res.Page)
	}
}

// scopesServer imitates HackerOne's structured scopes endpoint: ids 1..total
// ascending, filter[id__gt], and only the first 10,000 matching records
// reachable through page[number] (a page reaching past them is refused).
// With links set it sends self/last and a next link only while another
// page is reachable inside the window, the least helpful reading of the
// documented shape.
type scopesServer struct {
	mu      sync.Mutex
	total   int
	links   bool
	queries []url.Values
}

func (s *scopesServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	s.mu.Lock()
	s.queries = append(s.queries, q)
	s.mu.Unlock()
	number, _ := strconv.Atoi(q.Get("page[number]"))
	size, _ := strconv.Atoi(q.Get("page[size]"))
	after, _ := strconv.Atoi(q.Get("filter[id__gt]"))
	if after == 0 && number*size > tools.ScopesPageWindow {
		writeJSON(w, 400, `{"errors":[{"detail":"The page parameter exceeds the maximum of 9999 records"}]}`)
		return
	}
	pageNum := max(number, 1)
	first := after + (pageNum-1)*size + 1
	n := max(0, min(size, s.total-first+1))
	items := make([]any, n)
	for i := range items {
		items[i] = map[string]any{"id": strconv.Itoa(first + i), "type": "structured-scope",
			"attributes": map[string]any{"asset_identifier": fmt.Sprintf("a%d.example.com", first+i)}}
	}
	links := map[string]any{}
	if s.links {
		base := "http://" + r.Host + r.URL.Path
		links["self"] = fmt.Sprintf("%s?page%%5Bnumber%%5D=%d&page%%5Bsize%%5D=%d", base, pageNum, size)
		links["last"] = fmt.Sprintf("%s?page%%5Bnumber%%5D=99&page%%5Bsize%%5D=%d", base, size)
		if after == 0 && (pageNum+1)*size <= tools.ScopesPageWindow && first+n <= s.total {
			links["next"] = fmt.Sprintf("%s?page%%5Bnumber%%5D=%d&page%%5Bsize%%5D=%d", base, pageNum+1, size)
		}
	}
	b, _ := json.Marshal(map[string]any{"data": items, "links": links})
	writeJSON(w, 200, string(b))
}

func TestStructuredScopesSwitchToIDFilterPastWindow(t *testing.T) {
	for _, tc := range []struct {
		name            string
		total           int
		size            int
		links           bool
		wantReqs        int
		switchAt        int    // index of the first filtered request
		wantFirstCursor string // first filter[id__gt] used after the switch
		wantLastCursor  string // last filter[id__gt] used
	}{
		// 99 pages of 100 (9,900 <= 9,999), then keyset pages >9900, >10000, >10100, >10200 (50 items).
		{"10,250 records by 100", 10250, 100, false, 103, 99, "9900", "10200"},
		{"10,250 records by 100 with links", 10250, 100, true, 103, 99, "9900", "10200"},
		// 333 pages of 30 end at 9,990 <= 9,999; page 334 would reach 10,020 > 9,999.
		// Then keyset pages >9990 (30), >10020 (30), and >10050 (0).
		{"10,050 records by 30", 10050, 30, false, 336, 333, "9990", "10050"},
		{"10,050 records by 30 with links", 10050, 30, true, 336, 333, "9990", "10050"},
		// 99 pages of 100, then keyset >9900 (100 items) and probe >10000 (0 items).
		{"exactly 10,000 records with links", 10000, 100, true, 101, 99, "9900", "10000"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := &scopesServer{total: tc.total, links: tc.links}
			c, _ := newTestClient(t, srv, Options{})
			res, err := c.Execute(context.Background(), Call{
				Tool: lookup(t, "scopes.list"), Path: map[string]string{"handle": "security"},
				Page: Paging{Size: tc.size, All: true, MaxItems: 20000},
			})
			if err != nil {
				t.Fatal(err)
			}
			items := res.Data.([]any)
			if len(items) != tc.total || res.Requests != tc.wantReqs || len(srv.queries) != tc.wantReqs {
				t.Fatalf("items=%d requests=%d server saw %d; want %d items, %d requests",
					len(items), res.Requests, len(srv.queries), tc.total, tc.wantReqs)
			}
			for i, item := range items {
				if id := item.(map[string]any)["id"]; id != strconv.Itoa(i+1) {
					t.Fatalf("item %d has id %v, want %d (duplicate or gap)", i, id, i+1)
				}
			}
			before, after := srv.queries[tc.switchAt-1], srv.queries[tc.switchAt]
			if before.Has("filter[id__gt]") {
				t.Errorf("request %d already filtered: %v", tc.switchAt, before)
			}
			if after.Get("filter[id__gt]") != tc.wantFirstCursor || after.Has("page[number]") {
				t.Errorf("first filtered request = %v, want filter[id__gt]=%s without page[number]", after, tc.wantFirstCursor)
			}
			last := srv.queries[len(srv.queries)-1]
			if last.Get("filter[id__gt]") != tc.wantLastCursor || last.Has("page[number]") {
				t.Errorf("last request = %v, want filter[id__gt]=%s without page[number]", last, tc.wantLastCursor)
			}
			if want := (PageInfo{Number: tc.wantReqs, Size: tc.size, HasNext: false, Items: tc.total}); *res.Page != want {
				t.Errorf("page = %+v, want %+v", *res.Page, want)
			}
		})
	}
}

func TestStructuredScopesDropDuplicateIDs(t *testing.T) {
	// The second page overlaps the first, as happens when a scope is added
	// while paging. Ids arrive as both strings and numbers.
	pages := []string{
		`{"data":[{"id":"1","type":"structured-scope"},{"id":2,"type":"structured-scope"}],"links":{}}`,
		`{"data":[{"id":"2","type":"structured-scope"},{"id":"3","type":"structured-scope"}],"links":{}}`,
		`{"data":[{"id":3,"type":"structured-scope"}],"links":{}}`,
	}
	var hits atomic.Int32
	c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, pages[min(int(hits.Add(1))-1, len(pages)-1)])
	}), Options{})
	res, err := c.Execute(context.Background(), Call{
		Tool: lookup(t, "scopes.list"), Path: map[string]string{"handle": "security"},
		Page: Paging{Size: 2, All: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, item := range res.Data.([]any) {
		ids = append(ids, fmt.Sprint(item.(map[string]any)["id"]))
	}
	if fmt.Sprint(ids) != "[1 2 3]" || res.Requests != 3 {
		t.Errorf("ids = %v after %d requests, want [1 2 3] after 3", ids, res.Requests)
	}
}

func TestAllRejectsNonListData(t *testing.T) {
	c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, `{"data":{"id":"1"}}`)
	}), Options{})
	_, err := c.Execute(context.Background(), Call{Tool: lookup(t, "programs.list"), Page: Paging{All: true}})
	if apiErr := asAPIError(t, err); apiErr.Kind != KindProtocol {
		t.Errorf("kind = %v, want protocol", apiErr.Kind)
	}
}
