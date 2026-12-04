package h1api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

func TestRequestCarriesAuthAcceptAndUserAgent(t *testing.T) {
	for _, tc := range []struct {
		name    string
		opts    Options
		wantUA  string
		program string
	}{
		{"default user agent", Options{}, "h1ctl", "security"},
		{"custom user agent", Options{UserAgent: "h1ctl/1.2.3"}, "h1ctl/1.2.3", "security"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got *http.Request
			c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				got = r
				writeJSON(w, 200, `{"data":{"id":"1","type":"program","attributes":{"handle":"security"}}}`)
			}), tc.opts)
			_, err := c.Execute(context.Background(), Call{
				Tool: lookup(t, "programs.get"), Path: map[string]string{"handle": tc.program},
			})
			if err != nil {
				t.Fatal(err)
			}
			user, pass, ok := got.BasicAuth()
			if !ok || user != "token-ident" || pass != "s3cret-token" {
				t.Errorf("basic auth = %q, %q, %v; want token-ident, s3cret-token", user, pass, ok)
			}
			if ua := got.Header.Get("User-Agent"); ua != tc.wantUA {
				t.Errorf("User-Agent = %q, want %q", ua, tc.wantUA)
			}
			if a := got.Header.Get("Accept"); a != "application/json" {
				t.Errorf("Accept = %q, want application/json", a)
			}
			if got.Method != http.MethodGet || got.URL.Path != "/v1/hackers/programs/security" {
				t.Errorf("request = %s %s, want GET /v1/hackers/programs/security", got.Method, got.URL.Path)
			}
		})
	}
}

func TestQueryEncodingIncludesToolAndPageParams(t *testing.T) {
	var got url.Values
	c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.URL.Query()
		writeJSON(w, 200, `{"data":[],"links":{}}`)
	}), Options{})
	_, err := c.Execute(context.Background(), Call{
		Tool: lookup(t, "hacktivity.search"),
		Query: url.Values{
			"queryString": {"severity_rating:critical AND disclosed_at:>=01-01-1970 & x=y"},
			"sort":        {"-votes"},
		},
		Page: Paging{Number: 3, Size: 50},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := url.Values{
		"queryString":  {"severity_rating:critical AND disclosed_at:>=01-01-1970 & x=y"},
		"sort":         {"-votes"},
		"page[number]": {"3"},
		"page[size]":   {"50"},
	}
	if got.Encode() != want.Encode() {
		t.Errorf("query = %v, want %v", got, want)
	}
}

func TestNonPaginatedToolSendsNoPageParams(t *testing.T) {
	var rawQuery string
	c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawQuery = r.URL.RawQuery
		writeJSON(w, 200, `{"data":[]}`)
	}), Options{})
	res, err := c.Execute(context.Background(), Call{
		Tool: lookup(t, "intents.list"), Page: Paging{Number: 4, Size: 10, All: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	if rawQuery != "" || res.Page != nil {
		t.Errorf("query = %q, page = %+v; want no pagination", rawQuery, res.Page)
	}
}

func TestPathPlaceholdersAreEscaped(t *testing.T) {
	var escaped string
	c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		escaped = r.URL.EscapedPath()
		writeJSON(w, 200, `{"data":[]}`)
	}), Options{})
	_, err := c.Execute(context.Background(), Call{
		Tool:  lookup(t, "intents.detach"),
		Path:  map[string]string{"id": "12/../34", "attachment_id": "5?x=1"},
		Query: nil,
	})
	if err != nil {
		t.Fatal(err)
	}
	if want := "/v1/hackers/report_intents/12%2F..%2F34/attachments/5%3Fx=1"; escaped != want {
		t.Errorf("path = %q, want %q", escaped, want)
	}
}

func TestInvalidCallsAreRejectedBeforeSending(t *testing.T) {
	var hits atomic.Int32
	c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		writeJSON(w, 200, `{"data":{}}`)
	}), Options{})
	for name, call := range map[string]Call{
		"missing placeholder": {Tool: lookup(t, "programs.get")},
		"dot-dot segment":     {Tool: lookup(t, "programs.get"), Path: map[string]string{"handle": ".."}},
		"undeclared query":    {Tool: lookup(t, "programs.list"), Query: url.Values{"filter[id__gt]": {"1"}}},
		"body on GET tool":    {Tool: lookup(t, "programs.list"), Body: []byte(`{}`)},
		"missing JSON body":   {Tool: lookup(t, "intents.create")},
		"invalid JSON body":   {Tool: lookup(t, "intents.create"), Body: []byte(`{"data":`)},
		"missing upload":      {Tool: lookup(t, "intents.attach"), Path: map[string]string{"id": "1"}},
		"upload without content": {Tool: lookup(t, "intents.attach"), Path: map[string]string{"id": "1"},
			Upload: &Upload{FileName: "a.txt", Size: 1}},
		"upload on JSON tool": {Tool: lookup(t, "intents.submit"), Path: map[string]string{"id": "1"},
			Upload: &Upload{FileName: "a.txt", Content: strings.NewReader("a"), Size: 1}},
		"page size above 100": {Tool: lookup(t, "programs.list"), Page: Paging{Size: 101}},
	} {
		if _, err := c.Execute(context.Background(), call); err == nil {
			t.Errorf("%s: Execute succeeded, want error", name)
		}
	}
	if n := hits.Load(); n != 0 {
		t.Errorf("server received %d requests, want 0", n)
	}
}

func TestRedirectIsRefusedAndNeverFollowed(t *testing.T) {
	for _, status := range []int{301, 302, 307, 308} {
		var targetHits atomic.Int32
		var targetAuth atomic.Value
		target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			targetHits.Add(1)
			targetAuth.Store(r.Header.Get("Authorization"))
			writeJSON(w, 200, `{"data":[]}`)
		}))
		t.Cleanup(target.Close)
		c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target.URL+"/steal", status)
		}), Options{})

		_, err := c.Execute(context.Background(), Call{Tool: lookup(t, "programs.list")})
		apiErr := asAPIError(t, err)
		if apiErr.Kind != KindProtocol || apiErr.Status != status {
			t.Errorf("%d: kind=%v status=%d, want protocol %d", status, apiErr.Kind, apiErr.Status, status)
		}
		targetHost := strings.TrimPrefix(target.URL, "http://")
		if !strings.Contains(apiErr.Error(), targetHost) {
			t.Errorf("%d: error %q does not name the Location host %s", status, apiErr.Error(), targetHost)
		}
		if targetHits.Load() != 0 || targetAuth.Load() != nil {
			t.Errorf("%d: redirect target got %d requests (auth %v), want none", status, targetHits.Load(), targetAuth.Load())
		}
	}
}

func TestAmbientProxyEnvironmentIsIgnored(t *testing.T) {
	var proxyHits atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHits.Add(1)
		writeJSON(w, 200, `{"data":[]}`)
	}))
	t.Cleanup(proxy.Close)
	var targetURI atomic.Value
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetURI.Store(r.RequestURI)
		writeJSON(w, 200, `{"data":[]}`)
	}))
	t.Cleanup(target.Close)
	for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"} {
		t.Setenv(k, proxy.URL)
	}
	t.Setenv("NO_PROXY", "")
	t.Setenv("no_proxy", "")

	c := New(testCreds, Options{})
	withFakeTime(c)
	// A non-loopback name, so an environment proxy would apply to it.
	c.base = "http://h1ctl-target.test"
	routeHost(c, "h1ctl-target.test:80", target.Listener.Addr().String())

	if c.httpc.Transport.(*http.Transport).Proxy != nil {
		t.Error("Transport.Proxy is set without Options.ProxyURL; it must be nil")
	}
	if _, err := c.Execute(context.Background(), Call{Tool: lookup(t, "programs.list")}); err != nil {
		t.Fatal(err)
	}
	if proxyHits.Load() != 0 {
		t.Errorf("environment proxy received %d requests, want 0", proxyHits.Load())
	}
	if uri, _ := targetURI.Load().(string); !strings.HasPrefix(uri, "/v1/hackers/programs") {
		t.Errorf("target request URI = %q, want a direct origin-form request", uri)
	}
}

func TestExplicitProxyURLIsUsed(t *testing.T) {
	var proxiedHost atomic.Value
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxiedHost.Store(r.URL.Host)
		writeJSON(w, 200, `{"data":[]}`)
	}))
	t.Cleanup(proxy.Close)
	var targetHits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		writeJSON(w, 200, `{"data":[]}`)
	}))
	t.Cleanup(target.Close)
	proxyURL, _ := url.Parse(proxy.URL)

	c := New(testCreds, Options{ProxyURL: proxyURL})
	withFakeTime(c)
	c.base = "http://h1ctl-target.test"
	routeHost(c, "h1ctl-target.test:80", target.Listener.Addr().String())

	if _, err := c.Execute(context.Background(), Call{Tool: lookup(t, "programs.list")}); err != nil {
		t.Fatal(err)
	}
	if host, _ := proxiedHost.Load().(string); host != "h1ctl-target.test" {
		t.Errorf("proxy saw host %q, want h1ctl-target.test", host)
	}
	if targetHits.Load() != 0 {
		t.Errorf("target was hit directly %d times, want 0", targetHits.Load())
	}
}

func TestResponseBodyCap(t *testing.T) {
	// A valid JSON document of exactly n bytes.
	doc := func(n int) string {
		const prefix, suffix = `{"data":"`, `"}`
		return prefix + strings.Repeat("a", n-len(prefix)-len(suffix)) + suffix
	}
	for _, tc := range []struct {
		name     string
		size     int
		wantKind ErrorKind
	}{
		{"exactly 10 MiB", 10 << 20, 0},
		{"10 MiB plus one byte", 10<<20 + 1, KindTooLarge},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := doc(tc.size)
			c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				writeJSON(w, 200, body)
			}), Options{})
			res, err := c.Execute(context.Background(), Call{Tool: lookup(t, "payments.balance")})
			if tc.wantKind == 0 {
				if err != nil {
					t.Fatal(err)
				}
				if s, _ := res.Data.(string); len(s) != tc.size-len(`{"data":""}`) {
					t.Errorf("data length = %d, want %d", len(s), tc.size-len(`{"data":""}`))
				}
				return
			}
			if apiErr := asAPIError(t, err); apiErr.Kind != tc.wantKind {
				t.Errorf("kind = %v, want %v", apiErr.Kind, tc.wantKind)
			}
			if res.Data != nil {
				t.Error("data returned from a truncated body")
			}
		})
	}
}

func TestEmptySuccessBodyYieldsNilData(t *testing.T) {
	c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}), Options{})
	res, err := c.Execute(context.Background(), Call{
		Tool: lookup(t, "intents.delete"), Path: map[string]string{"id": "9"},
	})
	if err != nil || res.Data != nil || res.Requests != 1 {
		t.Errorf("result = %+v, %v; want nil data, 1 request, no error", res, err)
	}
}

func TestMalformedSuccessBodyIsProtocolError(t *testing.T) {
	for name, body := range map[string]string{
		"HTML":             `<html>captive portal</html>`,
		"trailing brace":   `{"data":[]}}`,
		"trailing bracket": `{"data":[]}]`,
		"trailing garbage": `{"data":[]} x`,
		"second document":  `{"data":[]}{"data":[]}`,
	} {
		t.Run(name, func(t *testing.T) {
			c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				writeJSON(w, 200, body)
			}), Options{})
			res, err := c.Execute(context.Background(), Call{Tool: lookup(t, "payments.balance")})
			if apiErr := asAPIError(t, err); apiErr.Kind != KindProtocol || apiErr.Status != 200 {
				t.Errorf("kind=%v status=%d, want protocol 200", apiErr.Kind, apiErr.Status)
			}
			if res.Data != nil {
				t.Errorf("data = %v from a malformed body, want none", res.Data)
			}
		})
	}
}

func TestTrailingWhitespaceAfterDocumentIsAccepted(t *testing.T) {
	c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, "{\"data\":{\"balance\":1}}\r\n\t ")
	}), Options{})
	res, err := c.Execute(context.Background(), Call{Tool: lookup(t, "payments.balance")})
	if err != nil {
		t.Fatal(err)
	}
	if m, _ := res.Data.(map[string]any); m["balance"] == nil {
		t.Errorf("data = %v, want the balance object", res.Data)
	}
}

func TestNewForTestingAcceptsOnlyLoopback(t *testing.T) {
	for _, u := range []string{
		"http://127.0.0.1:8080", "https://127.5.6.7", "http://[::1]:9000", "http://localhost:3000",
		"http://localhost:3000/",
	} {
		if _, err := NewForTesting(u, testCreds, Options{}); err != nil {
			t.Errorf("NewForTesting(%q) = %v, want accepted", u, err)
		}
	}
	for _, u := range []string{
		"https://api.hackerone.com", "http://127.0.0.1.evil.com", "http://localhost.evil.com",
		"http://10.0.0.1", "http://[::2]", "ftp://127.0.0.1", "http://user:pw@127.0.0.1",
		"http://127.0.0.1/prefix", "http://127.0.0.1?x=1", "127.0.0.1:80", "",
	} {
		if _, err := NewForTesting(u, testCreds, Options{}); err == nil {
			t.Errorf("NewForTesting(%q) accepted, want error", u)
		}
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestNewTargetsProductionAndPingIsCheapest(t *testing.T) {
	c := New(testCreds, Options{})
	var sent string
	c.httpc.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		sent = r.Method + " " + r.URL.String()
		rec := httptest.NewRecorder()
		writeJSON(rec, 200, `{"data":[]}`)
		return rec.Result(), nil
	})
	if err := c.Ping(context.Background()); err != nil {
		t.Fatal(err)
	}
	want := "GET https://api.hackerone.com/v1/hackers/programs?page%5Bnumber%5D=1&page%5Bsize%5D=1"
	if sent != want {
		t.Errorf("sent %q, want %q", sent, want)
	}
}
