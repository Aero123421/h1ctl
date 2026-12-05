package h1api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestParseDocumentBareResourceAndEdgeCases(t *testing.T) {
	t.Run("unwrapped live programs.get preserves policy and strips account fields", func(t *testing.T) {
		body := `{
			"id": "9",
			"type": "program",
			"attributes": {
				"handle": "acme",
				"name": "Acme",
				"policy": "# Program Policy\nNo DoS.",
				"bookmarked": true,
				"bounty_earned_for_user": 500
			},
			"relationships": {
				"structured_scopes": {
					"data": [{"id": "10", "type": "structured-scope", "attributes": {"asset_identifier": "app.acme.test"}}]
				}
			}
		}`
		c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/v1/hackers/programs/acme" {
				t.Errorf("path = %q, want lowercase /v1/hackers/programs/acme", r.URL.Path)
			}
			writeJSON(w, 200, body)
		}), Options{})
		res, err := c.Execute(context.Background(), Call{
			Tool: lookup(t, "programs.get"),
			Path: map[string]string{"handle": "Acme"},
		})
		if err != nil {
			t.Fatal(err)
		}
		flat, ok := Flatten(res.Data).(map[string]any)
		if !ok {
			t.Fatalf("flattened data = %#v, want map", res.Data)
		}
		if flat["policy"] != "# Program Policy\nNo DoS." {
			t.Errorf("policy = %#v, want full policy text", flat["policy"])
		}
		if _, leaked := flat["bookmarked"]; leaked {
			t.Errorf("bookmarked was not stripped")
		}
		if _, leaked := flat["bounty_earned_for_user"]; leaked {
			t.Errorf("bounty_earned_for_user was not stripped")
		}
		scopes, _ := flat["structured_scopes"].([]any)
		if len(scopes) != 1 {
			t.Errorf("structured_scopes len = %d, want 1", len(scopes))
		}
	})

	t.Run("explicit data null stays nil", func(t *testing.T) {
		doc, err := parseDocument([]byte(`{"data":null}`))
		if err != nil || doc.data != nil {
			t.Fatalf("got (%#v, %v), want (nil, nil)", doc.data, err)
		}
	})

	t.Run("empty and envelope-only objects yield nil data", func(t *testing.T) {
		for _, raw := range []string{`{}`, `{"links":{}}`, `{"meta":{"total":0}}`, `{"status":"challenge"}`} {
			doc, err := parseDocument([]byte(raw))
			if err != nil || doc.data != nil {
				t.Errorf("parseDocument(%s) = (%#v, %v), want (nil, nil)", raw, doc.data, err)
			}
		}
	})

	t.Run("JSON null rejected as protocol error", func(t *testing.T) {
		c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			writeJSON(w, 200, `null`)
		}), Options{})
		_, err := c.Execute(context.Background(), Call{Tool: lookup(t, "payments.balance")})
		var ae *APIError
		if !errors.As(err, &ae) || ae.Kind != KindProtocol {
			t.Fatalf("err = %v, want KindProtocol", err)
		}
	})

	t.Run("200 with errors rejected as protocol error with Details", func(t *testing.T) {
		c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			writeJSON(w, 200, `{"errors":[{"title":"Bad","detail":"something failed"}]}`)
		}), Options{})
		_, err := c.Execute(context.Background(), Call{Tool: lookup(t, "payments.balance")})
		var ae *APIError
		if !errors.As(err, &ae) || ae.Kind != KindProtocol || ae.Status != 200 {
			t.Fatalf("err = %v, want KindProtocol status 200", err)
		}
		if len(ae.Details) != 1 || ae.Details[0] != "Bad: something failed" {
			t.Errorf("Details = %#v, want [Bad: something failed]", ae.Details)
		}
	})

	t.Run("single-page paginated endpoint rejects non-list data", func(t *testing.T) {
		c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			writeJSON(w, 200, `{"id":"1","type":"program","attributes":{"handle":"acme"}}`)
		}), Options{})
		_, err := c.Execute(context.Background(), Call{Tool: lookup(t, "programs.list"), Page: Paging{Number: 1, Size: 10}})
		var ae *APIError
		if !errors.As(err, &ae) || ae.Kind != KindProtocol || ae.Status != 200 {
			t.Fatalf("err = %v, want KindProtocol status 200", err)
		}
	})
}

func TestHacktivityLivePaginationQuirks(t *testing.T) {
	t.Run("page size above 50 rejected", func(t *testing.T) {
		c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			t.Fatal("should not send HTTP request")
		}), Options{})
		if _, err := c.Execute(context.Background(), Call{
			Tool: lookup(t, "hacktivity.search"),
			Page: Paging{Number: 1, Size: 51},
		}); err == nil {
			t.Fatal("expected error for hacktivity page size 51")
		}
		if _, err := PreviewCall(Call{
			Tool: lookup(t, "hacktivity.search"),
			Page: Paging{Number: 1, Size: 100},
		}); err == nil {
			t.Fatal("expected PreviewCall error for hacktivity page size 100")
		}
	})

	t.Run("all mode uses page size 50, survives missing links.next and short mid-pages, stops on repeat", func(t *testing.T) {
		var sawSizes []string
		c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			q := r.URL.Query()
			sawSizes = append(sawSizes, q.Get("page[size]"))
			p, _ := strconv.Atoi(q.Get("page[number]"))
			switch p {
			case 1:
				// Live quirk: 50 items with links: {}
				writeJSON(w, 200, `{"data":`+itemsJSON(1, 50)+`,"links":{}}`)
			case 2:
				// Live quirk: 10 items with self/first/prev (no next!)
				writeJSON(w, 200, `{"data":`+itemsJSON(51, 10)+`,"links":{"self":"x","first":"x","prev":"x"}}`)
			case 3:
				// Live quirk: another 10 items with self/first/prev
				writeJSON(w, 200, `{"data":`+itemsJSON(61, 10)+`,"links":{"self":"x","first":"x","prev":"x"}}`)
			default:
				// Repeats page 3 to verify repeat guard terminates with HasNext=false.
				writeJSON(w, 200, `{"data":`+itemsJSON(61, 10)+`,"links":{"self":"x","first":"x","prev":"x"}}`)
			}
		}), Options{})
		res, err := c.Execute(context.Background(), Call{
			Tool: lookup(t, "hacktivity.search"),
			Page: Paging{All: true, MaxItems: 500},
		})
		if err != nil {
			t.Fatal(err)
		}
		items := res.Data.([]any)
		if len(items) != 70 {
			t.Fatalf("len(items) = %d, want 70", len(items))
		}
		if res.Page.HasNext {
			t.Errorf("HasNext = true after repeat termination, want false")
		}
		for i, sz := range sawSizes {
			if sz != "50" {
				t.Errorf("request %d sent page[size]=%q, want 50", i+1, sz)
			}
		}
	})
}

func TestLinksNextValidationAndCursorSupport(t *testing.T) {
	t.Run("rejects cross-origin and cross-path links.next", func(t *testing.T) {
		for _, bad := range []string{
			"https://evil.example/v1/hackers/programs?page[number]=2",
			"http://user:pass@127.0.0.1/v1/hackers/programs?page[number]=2",
			"/v1/hackers/me/reports?page[number]=2",
		} {
			c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				b, _ := json.Marshal(map[string]any{
					"data":  []any{map[string]any{"id": "1", "type": "program"}},
					"links": map[string]any{"next": bad},
				})
				writeJSON(w, 200, string(b))
			}), Options{})
			_, err := c.Execute(context.Background(), Call{
				Tool: lookup(t, "programs.list"),
				Page: Paging{All: true, Size: 1},
			})
			var ae *APIError
			if !errors.As(err, &ae) || ae.Kind != KindProtocol {
				t.Errorf("links.next=%q: err = %v, want KindProtocol", bad, err)
			}
		}
	})

	t.Run("follows same-origin page[cursor] preserving query and size", func(t *testing.T) {
		var queries []url.Values
		c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			q := r.URL.Query()
			queries = append(queries, q)
			base := "http://" + r.Host + r.URL.Path
			if q.Get("page[cursor]") == "" {
				writeJSON(w, 200, `{"data":[{"id":"1","type":"program"}],"links":{"next":"`+base+`?page%5Bcursor%5D=tok2"}}`)
				return
			}
			writeJSON(w, 200, `{"data":[{"id":"2","type":"program"}],"links":{"self":"`+base+`"}}`)
		}), Options{})
		res, err := c.Execute(context.Background(), Call{
			Tool: lookup(t, "programs.list"),
			Page: Paging{All: true, Size: 10},
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Data.([]any)) != 2 || len(queries) != 2 {
			t.Fatalf("items=%d queries=%d, want 2 and 2", len(res.Data.([]any)), len(queries))
		}
		if queries[1].Get("page[cursor]") != "tok2" || queries[1].Has("page[number]") || queries[1].Get("page[size]") != "10" {
			t.Errorf("second query = %v, want page[cursor]=tok2 page[size]=10 without page[number]", queries[1])
		}
	})

	t.Run("empty link object does not claim hasNext", func(t *testing.T) {
		c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			writeJSON(w, 200, `{"data":[{"id":"1","type":"program"}],"links":{"next":{"href":""}}}`)
		}), Options{})
		res, err := c.Execute(context.Background(), Call{
			Tool: lookup(t, "programs.list"),
			Page: Paging{Number: 1, Size: 1},
		})
		if err != nil {
			t.Fatal(err)
		}
		if res.Page.HasNext {
			t.Errorf("HasNext = true for empty link object, want false")
		}
	})
}

func TestPolymorphicDedupAndIDLessRepeatGuard(t *testing.T) {
	t.Run("earnings with same id and different types are both kept", func(t *testing.T) {
		var hits atomic.Int32
		c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if hits.Add(1) == 1 {
				writeJSON(w, 200, `{"data":[{"id":"1","type":"earning-bounty-earned"}],"links":{}}`)
				return
			}
			writeJSON(w, 200, `{"data":[{"id":"1","type":"earning-swag-earned"}],"links":{"self":"x"}}`)
		}), Options{})
		res, err := c.Execute(context.Background(), Call{
			Tool: lookup(t, "payments.earnings"),
			Page: Paging{All: true, Size: 1},
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Data.([]any)) != 2 {
			t.Fatalf("items = %d, want 2 distinct polymorphic earnings", len(res.Data.([]any)))
		}
	})

	t.Run("ID-less payouts stop when server repeats identical full page", func(t *testing.T) {
		c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			writeJSON(w, 200, `{"data":[{"amount":"100.00","status":"sent"}],"links":{}}`)
		}), Options{})
		res, err := c.Execute(context.Background(), Call{
			Tool: lookup(t, "payments.payouts"),
			Page: Paging{All: true, Size: 1, MaxItems: 10},
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Data.([]any)) != 1 || res.Requests != 2 || res.Page.HasNext {
			t.Fatalf("items=%d reqs=%d has_next=%v; want 1, 2, false", len(res.Data.([]any)), res.Requests, res.Page.HasNext)
		}
	})
}

func TestFlattenPlainObjectWithNonMapAttributes(t *testing.T) {
	in := map[string]any{
		"name":       "keep-me",
		"count":      3,
		"attributes": []any{"a", "b"},
	}
	got, ok := Flatten(in).(map[string]any)
	if !ok || got["name"] != "keep-me" || got["count"] != 3 {
		t.Fatalf("Flatten wiped plain object: %#v", got)
	}
}

func TestUploadContentTypeCRLFRejected(t *testing.T) {
	_, err := PreviewCall(Call{
		Tool:   lookup(t, "intents.attach"),
		Path:   map[string]string{"id": "42"},
		Upload: &Upload{FileName: "poc.txt", Size: 1, ContentType: "text/plain\r\nX-Injected: 1"},
	})
	if err == nil {
		t.Fatal("expected CRLF ContentType to be rejected")
	}
}

func TestRetryAfterWhitespaceAndZeroFloor(t *testing.T) {
	var slept []time.Duration
	var hits atomic.Int32
	c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits.Add(1) == 1 {
			w.Header().Set("Retry-After", " 0 ")
			writeJSON(w, 429, `{"errors":[{"detail":"slow down"}]}`)
			return
		}
		writeJSON(w, 200, `{"data":{"balance":10}}`)
	}), Options{MaxRetries: 2})
	c.sleep = func(_ context.Context, d time.Duration) error {
		slept = append(slept, d)
		return nil
	}
	if _, err := c.Execute(context.Background(), Call{Tool: lookup(t, "payments.balance")}); err != nil {
		t.Fatal(err)
	}
	if len(slept) != 1 || slept[0] <= 0 {
		t.Fatalf("slept = %v, want single positive backoff floor for Retry-After: 0", slept)
	}

	// Padded large Retry-After must fail fast instead of silently retrying.
	c2, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", " 120 ")
		writeJSON(w, 429, `{"errors":[{"detail":"slow down"}]}`)
	}), Options{MaxRetryWait: 10 * time.Second})
	_, err := c2.Execute(context.Background(), Call{Tool: lookup(t, "payments.balance")})
	var ae *APIError
	if !errors.As(err, &ae) || ae.Kind != KindRateLimited || ae.RetryAfter != 120*time.Second {
		t.Fatalf("err = %v, want KindRateLimited with RetryAfter=120s", err)
	}
}

func TestError413And415AndSourceParameter(t *testing.T) {
	for _, code := range []int{413, 415} {
		c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			writeJSON(w, code, `{"errors":[{"detail":"bad file","source":{"parameter":"files[]"}}]}`)
		}), Options{})
		_, err := c.Execute(context.Background(), Call{Tool: lookup(t, "payments.balance")})
		var ae *APIError
		if !errors.As(err, &ae) || ae.Kind != KindInvalid {
			t.Errorf("HTTP %d: err = %v, want KindInvalid", code, err)
		}
		if len(ae.Details) != 1 || !strings.Contains(ae.Details[0], "files[]") {
			t.Errorf("HTTP %d: Details = %#v, want source parameter included", code, ae.Details)
		}
	}
}

// R05: equal-valued ID-less payout items across pages with an advancing
// links.next must all be kept (not truncated by page-hash dedup).
func TestReviewRepeatedPayoutValuesWithAdvancingNextLinkAreNotLost(t *testing.T) {
	var hits int
	c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		base := "http://" + r.Host + "/v1/hackers/payments/payouts"
		switch r.URL.Query().Get("page[number]") {
		case "1", "":
			writeJSON(w, 200, `{"data":[{"amount":"100.00","status":"sent"}],"links":{"next":"`+base+`?page[number]=2&page[size]=1"}}`)
		case "2":
			writeJSON(w, 200, `{"data":[{"amount":"100.00","status":"sent"}],"links":{"next":"`+base+`?page[number]=3&page[size]=1"}}`)
		case "3":
			writeJSON(w, 200, `{"data":[{"amount":"200.00","status":"sent"}],"links":{"next":null}}`)
		default:
			t.Errorf("unexpected page query: %s", r.URL.RawQuery)
			writeJSON(w, 200, `{"data":[],"links":{}}`)
		}
	}), Options{})

	res, err := c.Execute(context.Background(), Call{
		Tool: lookup(t, "payments.payouts"),
		Page: Paging{Size: 1, All: true, MaxItems: 10},
	})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	items := res.Data.([]any)
	if len(items) != 3 || hits != 3 {
		t.Fatalf("got %d items in %d hits, want 3 items in 3 hits: %v", len(items), hits, items)
	}
}

// Issue #6: a duplicate-only page with an unvisited explicit links.next must
// still follow the next link rather than terminating early, while preserving
// explicit termination, visited-link loop detection, safety caps, cancellation,
// and immediate stop on linkless speculative pagination.
func TestAllDuplicateOnlyPageWithExplicitNextLink(t *testing.T) {
	t.Run("follows unvisited explicit links.next past duplicate-only page", func(t *testing.T) {
		var pages []string
		c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p := r.URL.Query().Get("page[number]")
			pages = append(pages, p)
			base := "http://" + r.Host + r.URL.Path
			switch p {
			case "1":
				writeJSON(w, 200, `{"data":[{"id":"10","type":"program"}],"links":{"next":"`+base+`?page[number]=2&page[size]=1"}}`)
			case "2":
				writeJSON(w, 200, `{"data":[{"id":"10","type":"program"}],"links":{"next":"`+base+`?page[number]=3&page[size]=1"}}`)
			case "3":
				writeJSON(w, 200, `{"data":[{"id":"12","type":"program"}],"links":{"next":null}}`)
			default:
				t.Errorf("unexpected page %q", p)
				writeJSON(w, 200, `{"data":[],"links":{"next":null}}`)
			}
		}), Options{})

		res, err := c.Execute(context.Background(), Call{
			Tool: lookup(t, "programs.list"),
			Page: Paging{Size: 1, All: true, MaxItems: 10},
		})
		if err != nil {
			t.Fatalf("Execute: %v", err)
		}
		if strings.Join(pages, ",") != "1,2,3" {
			t.Fatalf("pages = %v, want [1 2 3]", pages)
		}
		items := res.Data.([]any)
		if len(items) != 2 || items[0].(map[string]any)["id"] != "10" || items[1].(map[string]any)["id"] != "12" {
			t.Fatalf("items = %#v, want ids [10 12]", items)
		}
		if res.Page.HasNext {
			t.Errorf("HasNext = true, want false")
		}
	})

	t.Run("follows unvisited cursor links.next past duplicate-only page", func(t *testing.T) {
		var cursors []string
		c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			cur := r.URL.Query().Get("page[cursor]")
			cursors = append(cursors, cur)
			base := "http://" + r.Host + r.URL.Path
			switch cur {
			case "":
				writeJSON(w, 200, `{"data":[{"id":"10","type":"program"}],"links":{"next":"`+base+`?page[cursor]=c2"}}`)
			case "c2":
				writeJSON(w, 200, `{"data":[{"id":"10","type":"program"}],"links":{"next":"`+base+`?page[cursor]=c3"}}`)
			case "c3":
				writeJSON(w, 200, `{"data":[{"id":"12","type":"program"}],"links":{"self":"`+base+`"}}`)
			default:
				t.Errorf("unexpected cursor %q", cur)
				writeJSON(w, 200, `{"data":[],"links":{"next":null}}`)
			}
		}), Options{})

		res, err := c.Execute(context.Background(), Call{
			Tool: lookup(t, "programs.list"),
			Page: Paging{Size: 1, All: true, MaxItems: 10},
		})
		if err != nil {
			t.Fatalf("Execute: %v", err)
		}
		if strings.Join(cursors, ",") != ",c2,c3" {
			t.Fatalf("cursors = %v, want [\"\" c2 c3]", cursors)
		}
		items := res.Data.([]any)
		if len(items) != 2 || items[0].(map[string]any)["id"] != "10" || items[1].(map[string]any)["id"] != "12" {
			t.Fatalf("items = %#v, want ids [10 12]", items)
		}
		if res.Page.HasNext {
			t.Errorf("HasNext = true, want false")
		}
	})

	t.Run("stops on duplicate-only page with explicit termination", func(t *testing.T) {
		var pages []string
		c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p := r.URL.Query().Get("page[number]")
			pages = append(pages, p)
			base := "http://" + r.Host + r.URL.Path
			if p == "1" {
				writeJSON(w, 200, `{"data":[{"id":"10","type":"program"}],"links":{"next":"`+base+`?page[number]=2&page[size]=1"}}`)
				return
			}
			writeJSON(w, 200, `{"data":[{"id":"10","type":"program"}],"links":{"next":null}}`)
		}), Options{})

		res, err := c.Execute(context.Background(), Call{
			Tool: lookup(t, "programs.list"),
			Page: Paging{Size: 1, All: true, MaxItems: 10},
		})
		if err != nil {
			t.Fatalf("Execute: %v", err)
		}
		if strings.Join(pages, ",") != "1,2" || len(res.Data.([]any)) != 1 || res.Page.HasNext {
			t.Fatalf("pages=%v items=%d hasNext=%v; want [1 2], 1, false", pages, len(res.Data.([]any)), res.Page.HasNext)
		}
	})

	t.Run("stops immediately when duplicate-only page points back to visited query", func(t *testing.T) {
		for _, target := range []string{"1", "2"} {
			t.Run("next="+target, func(t *testing.T) {
				var pages []string
				c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					p := r.URL.Query().Get("page[number]")
					pages = append(pages, p)
					base := "http://" + r.Host + r.URL.Path
					if p == "1" {
						writeJSON(w, 200, `{"data":[{"id":"10","type":"program"}],"links":{"next":"`+base+`?page[number]=2&page[size]=1"}}`)
						return
					}
					writeJSON(w, 200, `{"data":[{"id":"10","type":"program"}],"links":{"next":"`+base+`?page[number]=`+target+`&page[size]=1"}}`)
				}), Options{})

				res, err := c.Execute(context.Background(), Call{
					Tool: lookup(t, "programs.list"),
					Page: Paging{Size: 1, All: true, MaxItems: 10},
				})
				if err != nil {
					t.Fatalf("Execute: %v", err)
				}
				if strings.Join(pages, ",") != "1,2" || len(res.Data.([]any)) != 1 || res.Page.HasNext {
					t.Fatalf("pages=%v items=%d hasNext=%v; want [1 2], 1, false", pages, len(res.Data.([]any)), res.Page.HasNext)
				}
			})
		}
	})

	t.Run("bounds infinite distinct explicit next links returning only duplicates", func(t *testing.T) {
		var hits atomic.Int32
		c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := hits.Add(1)
			base := "http://" + r.Host + r.URL.Path
			writeJSON(w, 200, `{"data":[{"id":"10","type":"program"}],"links":{"next":"`+base+`?page[number]=`+strconv.Itoa(int(n)+1)+`&page[size]=1"}}`)
		}), Options{})

		res, err := c.Execute(context.Background(), Call{
			Tool: lookup(t, "programs.list"),
			Page: Paging{Size: 1, All: true, MaxItems: 100},
		})
		if err != nil {
			t.Fatalf("Execute: %v", err)
		}
		wantHits := int32(1 + maxConsecutiveDuplicatePages)
		if hits.Load() != wantHits || len(res.Data.([]any)) != 1 || !res.Page.HasNext {
			t.Fatalf("hits=%d items=%d hasNext=%v; want %d, 1, true", hits.Load(), len(res.Data.([]any)), res.Page.HasNext, wantHits)
		}
	})

	t.Run("speculative pagination without links.next still stops on duplicate-only page", func(t *testing.T) {
		var pages []string
		c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p := r.URL.Query().Get("page[number]")
			pages = append(pages, p)
			writeJSON(w, 200, `{"data":[{"id":"10","type":"program"}],"links":{}}`)
		}), Options{})

		res, err := c.Execute(context.Background(), Call{
			Tool: lookup(t, "programs.list"),
			Page: Paging{Size: 1, All: true, MaxItems: 10},
		})
		if err != nil {
			t.Fatalf("Execute: %v", err)
		}
		if strings.Join(pages, ",") != "1,2" || len(res.Data.([]any)) != 1 || res.Page.HasNext {
			t.Fatalf("pages=%v items=%d hasNext=%v; want [1 2], 1, false", pages, len(res.Data.([]any)), res.Page.HasNext)
		}
	})

	t.Run("validates links.next and honors context cancellation on duplicate-only pages", func(t *testing.T) {
		c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			base := "http://" + r.Host + r.URL.Path
			if r.URL.Query().Get("page[number]") == "1" {
				writeJSON(w, 200, `{"data":[{"id":"10","type":"program"}],"links":{"next":"`+base+`?page[number]=2&page[size]=1"}}`)
				return
			}
			writeJSON(w, 200, `{"data":[{"id":"10","type":"program"}],"links":{"next":"https://evil.example/v1/hackers/programs?page[number]=3"}}`)
		}), Options{})

		_, err := c.Execute(context.Background(), Call{
			Tool: lookup(t, "programs.list"),
			Page: Paging{Size: 1, All: true, MaxItems: 10},
		})
		var ae *APIError
		if !errors.As(err, &ae) || ae.Kind != KindProtocol {
			t.Fatalf("err = %v, want KindProtocol for cross-origin links.next on duplicate page", err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		var cancelHits atomic.Int32
		c2, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := cancelHits.Add(1)
			base := "http://" + r.Host + r.URL.Path
			if n == 2 {
				cancel()
			}
			writeJSON(w, 200, `{"data":[{"id":"10","type":"program"}],"links":{"next":"`+base+`?page[number]=`+strconv.Itoa(int(n)+1)+`&page[size]=1"}}`)
		}), Options{})

		_, err = c2.Execute(ctx, Call{
			Tool: lookup(t, "programs.list"),
			Page: Paging{Size: 1, All: true, MaxItems: 10},
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
		if cancelHits.Load() != 2 {
			t.Fatalf("hits = %d, want 2 (stopped immediately after cancel)", cancelHits.Load())
		}
	})
}
