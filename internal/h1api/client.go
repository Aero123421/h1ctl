// Package h1api is h1ctl's HackerOne Hacker API client. Requests are derived
// from the tool registry, sent only to the hardcoded production host without
// following redirects or ambient proxies, rate limited client-side, and
// returned as raw JSON:API data for the CLI to sanitize, flatten and project.
package h1api

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Aero123421/h1ctl/internal/config"
	"github.com/Aero123421/h1ctl/internal/tools"
)

// BaseURL is the only production endpoint.
const BaseURL = "https://api.hackerone.com"

// maxBody caps every response body.
const maxBody = 10 << 20

// maxTransientRetries bounds retries of GETs after 502/503/504 or a
// transient network error.
const maxTransientRetries = 2

// Options tune a Client. Zero values select the defaults.
type Options struct {
	// ProxyURL is the explicit proxy from the signed config; nil means a
	// direct connection. Ambient HTTP_PROXY/HTTPS_PROXY/NO_PROXY are always
	// ignored.
	ProxyURL      *url.URL
	UserAgent     string        // default "h1ctl"
	Timeout       time.Duration // per request, default 30s
	UploadTimeout time.Duration // attachment uploads, default 5m
	// MaxRetries bounds 429 retries: 0 means the default 3, a negative value
	// disables them.
	MaxRetries int
	// MaxRetryWait caps h1ctl's own backoff, default 60s. A 429 whose
	// Retry-After asks for longer is not retried early: it fails at once
	// with KindRateLimited and APIError.RetryAfter set.
	MaxRetryWait time.Duration
	// RateStateDir, when set, makes every Client of the same account share
	// HackerOne's rate limits across processes through a state file in this
	// directory. h1ctl must own the directory: it is created owner-only, or
	// tightened to that. Empty keeps the limits per Client.
	RateStateDir string
}

// Client calls the HackerOne Hacker API. It is safe for concurrent use.
type Client struct {
	base          string
	creds         config.Credentials
	userAgent     string
	timeout       time.Duration
	uploadTimeout time.Duration
	maxRetries    int
	maxRetryWait  time.Duration
	httpc         *http.Client
	buckets       map[tools.RateClass]*bucket
	// rateState is the account's shared rate-limit path prefix
	// (rateStatePath), or "" to rely on buckets alone.
	rateState string
	// now and sleep are replaced in tests so nothing really waits.
	now   func() time.Time
	sleep func(context.Context, time.Duration) error
}

// New returns a client for the production API.
func New(creds config.Credentials, opts Options) *Client {
	c := &Client{
		base:          BaseURL,
		creds:         creds,
		userAgent:     orDefault(opts.UserAgent, "h1ctl"),
		timeout:       orDefault(opts.Timeout, 30*time.Second),
		uploadTimeout: orDefault(opts.UploadTimeout, 5*time.Minute),
		maxRetries:    max(orDefault(opts.MaxRetries, 3), 0),
		maxRetryWait:  orDefault(opts.MaxRetryWait, 60*time.Second),
		buckets:       make(map[tools.RateClass]*bucket, len(rateLimits)),
		now:           time.Now,
		sleep:         sleepContext,
	}
	for class, l := range rateLimits {
		c.buckets[class] = newBucket(l.capacity, l.window)
	}
	if opts.RateStateDir != "" {
		c.rateState = rateStatePath(opts.RateStateDir, creds.Username)
	}

	var proxy func(*http.Request) (*url.URL, error)
	if opts.ProxyURL != nil {
		proxy = http.ProxyURL(opts.ProxyURL)
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	c.httpc = &http.Client{
		Transport: &http.Transport{
			Proxy:                 proxy,
			DialContext:           dialer.DialContext,
			TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout:   10 * time.Second,
			ExpectContinueTimeout: time.Second,
			IdleConnTimeout:       90 * time.Second,
			MaxIdleConns:          10,
			ForceAttemptHTTP2:     true,
		},
		// Never follow a redirect: the Authorization header must not reach
		// another host. The 3xx response is returned and reported instead.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return c
}

// NewForTesting points the client at a loopback test server. It returns an
// error for any host that is not 127.0.0.0/8, ::1 or "localhost". Production
// code never calls it; tests in other packages use it with httptest.
func NewForTesting(baseURL string, creds config.Credentials, opts Options) (*Client, error) {
	u, err := url.Parse(baseURL)
	if err != nil {
		return nil, fmt.Errorf("h1api: test base URL: %w", err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.User != nil ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("h1api: test base URL %q must be http(s)://host[:port]", baseURL)
	}
	if host := u.Hostname(); host != "localhost" {
		addr, err := netip.ParseAddr(host)
		if err != nil || !addr.Unmap().IsLoopback() {
			return nil, fmt.Errorf("h1api: test base URL host %q is not loopback", host)
		}
	}
	c := New(creds, opts)
	c.base = u.Scheme + "://" + u.Host
	return c, nil
}

func orDefault[T comparable](v, def T) T {
	var zero T
	if v == zero {
		return def
	}
	return v
}

// Result is the outcome of Execute.
type Result struct {
	// Data is the raw JSON:API "data": merged []any across pages for All, a
	// map for single objects, nil if absent.
	Data     any
	Page     *PageInfo // non-nil for paginated tools
	Requests int       // HTTP requests made, retries included
}

// PageInfo describes the pagination state after Execute.
type PageInfo struct {
	Number  int  `json:"number"`
	Size    int  `json:"size"`
	HasNext bool `json:"has_next"`
	Items   int  `json:"items,omitempty"` // with All: number of items returned
}

// Execute sends call (following pages for paginated tools) and returns the
// raw JSON:API data. API failures are *APIError; a cancelled ctx returns its
// error; anything else is a wiring mistake by the caller.
func (c *Client) Execute(ctx context.Context, call Call) (Result, error) {
	p, err := newPlan(call, false)
	if err != nil {
		return Result{}, err
	}
	var res Result
	if p.tool.Paginated {
		res, err = c.paginate(ctx, p, call.Page)
	} else {
		var doc document
		doc, err = c.send(ctx, p, p.query, &res.Requests)
		res.Data = doc.data
	}
	if p.tool.StripAccountFields {
		stripAccountFields(res.Data)
	}
	return res, err
}

// stripAccountFields deletes every key tools.AccountPrivateField matches from
// every object at any depth of v, so no consumer of the data sees them.
func stripAccountFields(v any) {
	switch v := v.(type) {
	case map[string]any:
		for k, child := range v {
			if tools.AccountPrivateField(k) {
				delete(v, k)
			} else {
				stripAccountFields(child)
			}
		}
	case []any:
		for _, child := range v {
			stripAccountFields(child)
		}
	}
}

// Ping makes the cheapest authenticated request to check credentials.
func (c *Client) Ping(ctx context.Context) error {
	t, ok := tools.Lookup("programs.list")
	if !ok {
		return errors.New("h1api: programs.list is missing from the registry")
	}
	_, err := c.Execute(ctx, Call{Tool: t, Page: Paging{Size: 1}})
	return err
}

// document is a parsed JSON:API response.
type document struct {
	data   any
	links  map[string]any
	status int
}

var errDocumentErrors = errors.New("API returned errors in a 2xx response")

// response is one fully read HTTP response.
type response struct {
	status int
	header http.Header
	body   []byte
}

var errTooLarge = errors.New("response body exceeds 10 MiB")

// localError marks a failure to prepare a request (e.g. rewinding an
// upload), which says nothing about the network.
type localError struct{ err error }

func (e *localError) Error() string { return e.err.Error() }
func (e *localError) Unwrap() error { return e.err }

// send performs one logical request, retrying 429s (any method) and
// transient failures (GET only). requests counts every HTTP attempt.
func (c *Client) send(ctx context.Context, p *plan, query url.Values, requests *int) (document, error) {
	classes := rateClasses(p.tool)
	isGet := p.tool.Method == http.MethodGet
	rateRetries, transientRetries := 0, 0
	var lastWait time.Duration
	for {
		if p.beforeRequest != nil {
			if err := p.beforeRequest(ctx); err != nil {
				return document{}, err
			}
		}
		if err := c.acquire(ctx, classes); err != nil {
			return document{}, err
		}
		if p.beforeRequest != nil {
			if err := p.beforeRequest(ctx); err != nil {
				return document{}, err
			}
		}
		*requests++
		resp, err := c.attempt(ctx, p, query)

		var wait time.Duration
		var local *localError
		switch {
		case err != nil && ctx.Err() != nil:
			return document{}, ctx.Err()
		case errors.As(err, &local):
			return document{}, local.err
		case errors.Is(err, errTooLarge):
			return document{}, newAPIError(KindTooLarge, p, resp.status, err)
		case err != nil && (!isGet || transientRetries >= maxTransientRetries || !transient(err)):
			return document{}, newAPIError(KindNetwork, p, 0, err)
		case err != nil:
			wait = c.backoff(transientRetries)
			transientRetries++
		case resp.status == http.StatusTooManyRequests:
			asked, named := c.retryAfter(resp.header)
			if named && asked > c.maxRetryWait {
				// Retrying sooner would ignore what HackerOne asked for, so
				// the wait goes back to the caller instead.
				apiErr := c.statusError(p, resp)
				apiErr.RetryAfter = asked
				apiErr.Err = fmt.Errorf("HackerOne asked to wait %s before retrying, longer than h1ctl waits on its own (%s)",
					asked, c.maxRetryWait)
				apiErr.Hint = fmt.Sprintf("HackerOne's rate limit was hit and it asked to wait %s. Retry after that.", asked)
				return document{}, apiErr
			}
			if rateRetries >= c.maxRetries {
				apiErr := c.statusError(p, resp)
				apiErr.RetryAfter = asked
				apiErr.Err = fmt.Errorf("still rate limited after %d retries (last wait %s)", rateRetries, lastWait)
				return document{}, apiErr
			}
			wait = asked
			if !named || wait == 0 {
				wait = min(c.backoff(rateRetries), c.maxRetryWait)
			}
			rateRetries++
			lastWait = wait
		case isGet && retryableStatus(resp.status) && transientRetries < maxTransientRetries:
			wait = c.backoff(transientRetries)
			transientRetries++
		case resp.status >= 300 && resp.status <= 399:
			return document{}, redirectError(p, resp)
		case resp.status < 200 || resp.status > 299:
			return document{}, c.statusError(p, resp)
		default:
			doc, err := parseDocument(resp.body)
			if err != nil {
				apiErr := newAPIError(KindProtocol, p, resp.status, err)
				if errors.Is(err, errDocumentErrors) {
					apiErr.Details = errorDetails(resp.body)
				}
				return document{}, apiErr
			}
			doc.status = resp.status
			return doc, nil
		}
		if err := c.sleep(ctx, wait); err != nil {
			return document{}, err
		}
	}
}

// attempt sends one HTTP request and reads at most maxBody bytes of the
// response. The per-attempt timeout covers reading the body.
func (c *Client) attempt(ctx context.Context, p *plan, query url.Values) (response, error) {
	timeout := c.timeout
	if p.upload != nil {
		timeout = c.uploadTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := c.newRequest(ctx, p, query)
	if err != nil {
		return response{}, &localError{err}
	}
	resp, err := c.httpc.Do(req)
	if err != nil {
		return response{}, err
	}
	defer resp.Body.Close()
	out := response{status: resp.StatusCode, header: resp.Header}
	out.body, err = io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return out, err
	}
	if len(out.body) > maxBody {
		out.body = nil
		return out, errTooLarge
	}
	return out, nil
}

func (c *Client) newRequest(ctx context.Context, p *plan, query url.Values) (*http.Request, error) {
	target := requestURL(c.base, p.path, query)
	var (
		req *http.Request
		err error
	)
	switch {
	case p.upload != nil:
		body, length, ctype, berr := multipartBody(p.fileField, p.upload)
		if berr != nil {
			return nil, berr
		}
		req, err = http.NewRequestWithContext(ctx, p.tool.Method, target, body)
		if err == nil {
			req.ContentLength = length
			req.Header.Set("Content-Type", ctype)
		}
	case len(p.body) > 0:
		req, err = http.NewRequestWithContext(ctx, p.tool.Method, target, bytes.NewReader(p.body))
		if err == nil {
			req.Header.Set("Content-Type", "application/json")
		}
	default:
		req, err = http.NewRequestWithContext(ctx, p.tool.Method, target, nil)
	}
	if err != nil {
		return nil, fmt.Errorf("h1api: build request: %w", err)
	}
	req.SetBasicAuth(c.creds.Username, c.creds.Token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.userAgent)
	return req, nil
}

func parseDocument(body []byte) (document, error) {
	if len(bytes.TrimSpace(body)) == 0 {
		return document{}, nil
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var top map[string]any
	if err := dec.Decode(&top); err != nil {
		return document{}, fmt.Errorf("malformed JSON response: %w", err)
	}
	if top == nil {
		return document{}, errors.New("malformed JSON response: expected JSON object")
	}
	// More() would miss a stray } or ], so the document must end at EOF.
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return document{}, errors.New("malformed JSON response: trailing data")
	}
	links, _ := top["links"].(map[string]any)
	if data, hasData := top["data"]; hasData {
		return document{data: data, links: links}, nil
	}
	if _, hasErrors := top["errors"]; hasErrors {
		return document{}, errDocumentErrors
	}
	// Some live HackerOne endpoints (notably GET /v1/hackers/programs/{handle})
	// return a JSON:API resource directly at top level without a {"data": ...}
	// wrapper, despite the official docs showing one.
	if isBareResource(top) {
		return document{data: top, links: links}, nil
	}
	return document{data: nil, links: links}, nil
}

// isBareResource reports whether m is an unwrapped JSON:API resource object
// (e.g. live GET /v1/hackers/programs/{handle}).
func isBareResource(m map[string]any) bool {
	typ, ok := m["type"].(string)
	if !ok || typ == "" {
		return false
	}
	if m["id"] != nil {
		return true
	}
	if _, ok := m["attributes"].(map[string]any); ok {
		return true
	}
	if _, ok := m["relationships"].(map[string]any); ok {
		return true
	}
	return false
}

func (c *Client) statusError(p *plan, resp response) *APIError {
	e := newAPIError(statusKind(resp.status), p, resp.status, nil)
	e.Details = errorDetails(resp.body)
	return e
}

func redirectError(p *plan, resp response) *APIError {
	host := "(no Location)"
	if loc, err := url.Parse(resp.header.Get("Location")); err == nil && loc.Host != "" {
		host = loc.Host
	}
	e := newAPIError(KindProtocol, p, resp.status, fmt.Errorf("refused to follow redirect to %+q", host))
	e.Hint = hintRedirect
	return e
}

func retryableStatus(status int) bool {
	return status == http.StatusBadGateway || status == http.StatusServiceUnavailable ||
		status == http.StatusGatewayTimeout
}

// transient reports network failures worth retrying for idempotent requests.
// DNS, TLS and refused redirects are not transient.
func transient(err error) bool {
	var ne net.Error
	return (errors.As(err, &ne) && ne.Timeout()) ||
		errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNRESET)
}

// backoff returns 1s, 2s, 4s... for the n-th retry, capped.
func (c *Client) backoff(n int) time.Duration {
	return min(time.Second<<min(n, 30), c.maxRetryWait)
}

// maxWaitSeconds is the longest wait in seconds that a time.Duration holds.
const maxWaitSeconds = int64(math.MaxInt64 / time.Second)

// retryAfter reads Retry-After as delta-seconds or an HTTP-date. named is
// false when the header is absent or unusable. A wait too long for a
// time.Duration saturates instead of wrapping around to a short one.
func (c *Client) retryAfter(h http.Header) (wait time.Duration, named bool) {
	v := strings.TrimSpace(h.Get("Retry-After"))
	if v == "" {
		return 0, false
	}
	secs, err := strconv.ParseInt(v, 10, 64)
	if (err == nil || errors.Is(err, strconv.ErrRange)) && secs >= 0 {
		return time.Duration(min(secs, maxWaitSeconds)) * time.Second, true
	}
	if at, err := http.ParseTime(v); err == nil {
		return max(at.Sub(c.now()), 0), true
	}
	return 0, false
}
