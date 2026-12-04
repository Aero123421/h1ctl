package h1api

import (
	"context"
	"math"
	"net/http"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// scripted answers the n-th request with steps[n] (the last step repeats).
func scripted(hits *atomic.Int32, steps ...func(http.ResponseWriter, *http.Request)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := int(hits.Add(1)) - 1
		steps[min(n, len(steps)-1)](w, r)
	})
}

func respondStatus(code int, header ...string) func(http.ResponseWriter, *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		for i := 0; i+1 < len(header); i += 2 {
			w.Header().Set(header[i], header[i+1])
		}
		writeJSON(w, code, `{"errors":[{"detail":"x"}]}`)
	}
}

func respondOK(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, `{"data":{"balance":105}}`) }

func TestRateLimitRetries(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	// The longest wait a time.Duration holds in whole seconds; anything
	// longer is reported as this instead of wrapping around.
	longest := time.Duration(math.MaxInt64).Truncate(time.Second)
	for _, tc := range []struct {
		name           string
		opts           Options
		steps          []func(http.ResponseWriter, *http.Request)
		wantWaits      []time.Duration
		wantReqs       int
		wantKind       ErrorKind
		wantRetryAfter time.Duration
	}{
		{
			name:      "Retry-After seconds",
			steps:     []func(http.ResponseWriter, *http.Request){respondStatus(429, "Retry-After", "7"), respondOK},
			wantWaits: []time.Duration{7 * time.Second}, wantReqs: 2,
		},
		{
			name:      "Retry-After seconds equal to the cap",
			opts:      Options{MaxRetryWait: 10 * time.Second},
			steps:     []func(http.ResponseWriter, *http.Request){respondStatus(429, "Retry-After", "10"), respondOK},
			wantWaits: []time.Duration{10 * time.Second}, wantReqs: 2,
		},
		{
			name:     "Retry-After seconds beyond the cap",
			opts:     Options{MaxRetryWait: 10 * time.Second},
			steps:    []func(http.ResponseWriter, *http.Request){respondStatus(429, "Retry-After", "3600"), respondOK},
			wantReqs: 1, wantKind: KindRateLimited, wantRetryAfter: time.Hour,
		},
		{
			name: "Retry-After seconds overflowing a Duration",
			steps: []func(http.ResponseWriter, *http.Request){
				respondStatus(429, "Retry-After", "9223372037"), respondOK,
			},
			wantReqs: 1, wantKind: KindRateLimited, wantRetryAfter: longest,
		},
		{
			name: "Retry-After seconds overflowing int64",
			steps: []func(http.ResponseWriter, *http.Request){
				respondStatus(429, "Retry-After", "99999999999999999999"), respondOK,
			},
			wantReqs: 1, wantKind: KindRateLimited, wantRetryAfter: longest,
		},
		{
			name: "Retry-After HTTP-date",
			steps: []func(http.ResponseWriter, *http.Request){
				respondStatus(429, "Retry-After", base.Add(30*time.Second).Format(http.TimeFormat)), respondOK,
			},
			wantWaits: []time.Duration{30 * time.Second}, wantReqs: 2,
		},
		{
			name: "Retry-After HTTP-date beyond the cap",
			steps: []func(http.ResponseWriter, *http.Request){
				respondStatus(429, "Retry-After", base.Add(2*time.Hour).Format(http.TimeFormat)), respondOK,
			},
			wantReqs: 1, wantKind: KindRateLimited, wantRetryAfter: 2 * time.Hour,
		},
		{
			name:      "no Retry-After backs off then exhausts",
			steps:     []func(http.ResponseWriter, *http.Request){respondStatus(429)},
			wantWaits: []time.Duration{time.Second, 2 * time.Second, 4 * time.Second}, wantReqs: 4,
			wantKind: KindRateLimited,
		},
		{
			name:      "unparseable Retry-After backs off within the cap",
			opts:      Options{MaxRetryWait: 1500 * time.Millisecond},
			steps:     []func(http.ResponseWriter, *http.Request){respondStatus(429, "Retry-After", "soon")},
			wantWaits: []time.Duration{time.Second, 1500 * time.Millisecond, 1500 * time.Millisecond}, wantReqs: 4,
			wantKind: KindRateLimited,
		},
		{
			name:      "custom retry budget",
			opts:      Options{MaxRetries: 1},
			steps:     []func(http.ResponseWriter, *http.Request){respondStatus(429, "Retry-After", "2")},
			wantWaits: []time.Duration{2 * time.Second}, wantReqs: 2,
			wantKind: KindRateLimited, wantRetryAfter: 2 * time.Second,
		},
		{
			name:     "retries disabled",
			opts:     Options{MaxRetries: -1},
			steps:    []func(http.ResponseWriter, *http.Request){respondStatus(429, "Retry-After", "2")},
			wantReqs: 1, wantKind: KindRateLimited, wantRetryAfter: 2 * time.Second,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var hits atomic.Int32
			c, ft := newTestClient(t, scripted(&hits, tc.steps...), tc.opts)
			res, err := c.Execute(context.Background(), Call{Tool: lookup(t, "payments.balance")})
			if tc.wantKind == 0 && err != nil {
				t.Fatal(err)
			}
			if tc.wantKind != 0 {
				apiErr := asAPIError(t, err)
				if apiErr.Kind != tc.wantKind || apiErr.Status != 429 {
					t.Errorf("kind=%v status=%d, want %v 429", apiErr.Kind, apiErr.Status, tc.wantKind)
				}
				if apiErr.RetryAfter != tc.wantRetryAfter {
					t.Errorf("RetryAfter = %v, want %v", apiErr.RetryAfter, tc.wantRetryAfter)
				}
			}
			if got := ft.Waits(); !reflect.DeepEqual(got, tc.wantWaits) {
				t.Errorf("waits = %v, want %v", got, tc.wantWaits)
			}
			if res.Requests != tc.wantReqs || int(hits.Load()) != tc.wantReqs {
				t.Errorf("requests = %d (server saw %d), want %d", res.Requests, hits.Load(), tc.wantReqs)
			}
		})
	}
}

func TestRateLimitExhaustionNamesLastWait(t *testing.T) {
	var hits atomic.Int32
	c, _ := newTestClient(t, scripted(&hits, respondStatus(429)), Options{})
	_, err := c.Execute(context.Background(), Call{Tool: lookup(t, "payments.balance")})
	apiErr := asAPIError(t, err)
	if !strings.Contains(apiErr.Error(), "last wait 4s") {
		t.Errorf("error %q does not name the last wait 4s", apiErr.Error())
	}
	if !strings.Contains(apiErr.Hint, "rate limit") {
		t.Errorf("hint %q does not mention the rate limit", apiErr.Hint)
	}
}

func TestRetryAfterBeyondCapTellsTheCallerHowLongToWait(t *testing.T) {
	var hits atomic.Int32
	c, ft := newTestClient(t, scripted(&hits, respondStatus(429, "Retry-After", "3600")), Options{})
	_, err := c.Execute(context.Background(), Call{Tool: lookup(t, "payments.balance")})
	apiErr := asAPIError(t, err)
	if len(ft.Waits()) != 0 || hits.Load() != 1 {
		t.Errorf("waited %v over %d requests, want no wait and no retry", ft.Waits(), hits.Load())
	}
	for where, s := range map[string]string{"error": apiErr.Error(), "hint": apiErr.Hint} {
		if !strings.Contains(s, "1h0m0s") {
			t.Errorf("%s %q does not name the requested wait 1h0m0s", where, s)
		}
	}
	for _, r := range apiErr.Hint {
		if r > 0x7e || r < 0x20 {
			t.Errorf("hint contains non-ASCII %q", r)
		}
	}
}

func TestWriteRetriesOnlyOn429(t *testing.T) {
	submit := Call{Tool: lookup(t, "intents.submit"), Path: map[string]string{"id": "7"}}

	var hits atomic.Int32
	c, _ := newTestClient(t, scripted(&hits, respondStatus(429, "Retry-After", "1"), respondOK), Options{})
	if _, err := c.Execute(context.Background(), submit); err != nil || hits.Load() != 2 {
		t.Errorf("429 then 200: err=%v requests=%d, want success after 2", err, hits.Load())
	}

	for _, code := range []int{500, 502, 503, 504} {
		var hits atomic.Int32
		c, _ := newTestClient(t, scripted(&hits, respondStatus(code), respondOK), Options{})
		_, err := c.Execute(context.Background(), submit)
		if apiErr := asAPIError(t, err); apiErr.Kind != KindServer || hits.Load() != 1 {
			t.Errorf("POST %d: kind=%v requests=%d, want server error after 1 request", code, apiErr.Kind, hits.Load())
		}
	}
}

func TestGetRetriesTransientStatuses(t *testing.T) {
	var hits atomic.Int32
	c, ft := newTestClient(t, scripted(&hits, respondStatus(503), respondStatus(502), respondOK), Options{})
	res, err := c.Execute(context.Background(), Call{Tool: lookup(t, "payments.balance")})
	if err != nil || res.Requests != 3 {
		t.Fatalf("err=%v requests=%d, want success after 3", err, res.Requests)
	}
	if want := []time.Duration{time.Second, 2 * time.Second}; !reflect.DeepEqual(ft.Waits(), want) {
		t.Errorf("waits = %v, want %v", ft.Waits(), want)
	}

	hits.Store(0)
	c, _ = newTestClient(t, scripted(&hits, respondStatus(503)), Options{})
	_, err = c.Execute(context.Background(), Call{Tool: lookup(t, "payments.balance")})
	if apiErr := asAPIError(t, err); apiErr.Kind != KindServer || hits.Load() != 3 {
		t.Errorf("kind=%v requests=%d, want server error after 3 requests", apiErr.Kind, hits.Load())
	}

	hits.Store(0)
	c, _ = newTestClient(t, scripted(&hits, respondStatus(500), respondOK), Options{})
	_, err = c.Execute(context.Background(), Call{Tool: lookup(t, "payments.balance")})
	if apiErr := asAPIError(t, err); apiErr.Kind != KindServer || hits.Load() != 1 {
		t.Errorf("GET 500: kind=%v requests=%d, want server error without retry", apiErr.Kind, hits.Load())
	}
}

// dropConnection closes the connection without a response, which the client
// sees as an unexpected EOF.
func dropConnection(w http.ResponseWriter, r *http.Request) {
	conn, _, err := http.NewResponseController(w).Hijack()
	if err == nil {
		conn.Close()
	}
}

func TestNetworkErrorsRetryOnlyForGet(t *testing.T) {
	var hits atomic.Int32
	c, _ := newTestClient(t, scripted(&hits, dropConnection, respondOK), Options{})
	if _, err := c.Execute(context.Background(), Call{Tool: lookup(t, "payments.balance")}); err != nil || hits.Load() != 2 {
		t.Errorf("GET: err=%v requests=%d, want success after 2", err, hits.Load())
	}

	hits.Store(0)
	c, _ = newTestClient(t, scripted(&hits, dropConnection, respondOK), Options{})
	_, err := c.Execute(context.Background(), Call{Tool: lookup(t, "intents.submit"), Path: map[string]string{"id": "1"}})
	apiErr := asAPIError(t, err)
	if apiErr.Kind != KindNetwork || apiErr.Status != 0 || hits.Load() != 1 {
		t.Errorf("POST: kind=%v status=%d requests=%d, want network error after 1", apiErr.Kind, apiErr.Status, hits.Load())
	}
	if !strings.Contains(apiErr.Hint, "proxy") {
		t.Errorf("network hint %q does not mention the proxy", apiErr.Hint)
	}
}

func TestErrorClassificationAndDetails(t *testing.T) {
	for _, tc := range []struct {
		name        string
		status      int
		body        string
		wantKind    ErrorKind
		wantDetails []string
	}{
		{"string detail", 404, `{"errors":[{"status":404,"detail":"Report Intent not found"}]}`,
			KindNotFound, []string{"Report Intent not found"}},
		{"object detail", 422, `{"errors":[{"status":0,"detail":{"title": ["can't be blank"]}}]}`,
			KindInvalid, []string{`{"title":["can't be blank"]}`}},
		{"empty object detail", 422, `{"errors":[{"status":0,"detail":{}}]}`, KindInvalid, []string{"{}"}},
		{"title and detail", 400, `{"errors":[{"title":"Bad Request","detail":"page[size] too large"},{"title":"Second"}]}`,
			KindInvalid, []string{"Bad Request: page[size] too large", "Second"}},
		{"missing body", 403, ``, KindForbidden, nil},
		{"HTML body", 503, `<html>maintenance</html>`, KindServer, nil},
		{"not acceptable", 406, `{}`, KindInvalid, nil},
		{"conflict", 409, `{"errors":[]}`, KindInvalid, nil},
		{"unauthorized", 401, `{"errors":[{"detail":"Unauthorized"}]}`, KindAuth, []string{"Unauthorized"}},
		{"server", 500, `{"errors":[{"detail":null}]}`, KindServer, nil},
		{"unexpected status", 418, `{}`, KindProtocol, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				writeJSON(w, tc.status, tc.body)
			}), Options{})
			_, err := c.Execute(context.Background(), Call{
				Tool: lookup(t, "intents.get"), Path: map[string]string{"id": "42"},
			})
			apiErr := asAPIError(t, err)
			if apiErr.Kind != tc.wantKind || apiErr.Status != tc.status {
				t.Errorf("kind=%v status=%d, want %v %d", apiErr.Kind, apiErr.Status, tc.wantKind, tc.status)
			}
			if !reflect.DeepEqual(apiErr.Details, tc.wantDetails) {
				t.Errorf("details = %q, want %q", apiErr.Details, tc.wantDetails)
			}
			if apiErr.Method != "GET" || apiErr.Path != "/v1/hackers/report_intents/42" {
				t.Errorf("request = %s %s, want GET /v1/hackers/report_intents/42", apiErr.Method, apiErr.Path)
			}
			if apiErr.Hint == "" {
				t.Error("no hint")
			}
			for _, d := range tc.wantDetails {
				if strings.Contains(apiErr.Error(), d) {
					t.Errorf("Error() %q includes untrusted detail %q", apiErr.Error(), d)
				}
			}
		})
	}
}

func TestHints(t *testing.T) {
	for code, want := range map[int][]string{
		401: {"API token identifier", "Customer API", "https://hackerone.com/settings/api_token/edit", "h1ctl auth login"},
		403: {"access to this program"},
		404: {"program handle or ID"},
		422: {"rejected the request content"},
	} {
		c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			writeJSON(w, code, `{}`)
		}), Options{})
		_, err := c.Execute(context.Background(), Call{Tool: lookup(t, "payments.balance")})
		apiErr := asAPIError(t, err)
		for _, s := range want {
			if !strings.Contains(apiErr.Hint, s) {
				t.Errorf("%d hint %q lacks %q", code, apiErr.Hint, s)
			}
		}
		for _, r := range apiErr.Hint {
			if r > 0x7e || r < 0x20 {
				t.Errorf("%d hint contains non-ASCII %q", code, r)
			}
		}
	}
}

func TestErrorKindNames(t *testing.T) {
	want := map[ErrorKind]string{
		KindNetwork: "network", KindAuth: "auth", KindForbidden: "forbidden", KindNotFound: "not_found",
		KindInvalid: "invalid", KindRateLimited: "rate_limited", KindServer: "server",
		KindTooLarge: "too_large", KindProtocol: "protocol",
	}
	for k, name := range want {
		if k.String() != name {
			t.Errorf("%d.String() = %q, want %q", int(k), k.String(), name)
		}
	}
}
