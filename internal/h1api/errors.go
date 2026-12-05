package h1api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// ErrorKind classifies a failed API call so callers can choose an exit code
// and guidance without parsing messages.
type ErrorKind int

// Error kinds.
const (
	KindNetwork     ErrorKind = iota + 1 // DNS, TLS, timeouts, connection resets
	KindAuth                             // 401
	KindForbidden                        // 403
	KindNotFound                         // 404
	KindInvalid                          // 400, 406, 409, 422
	KindRateLimited                      // 429 after retries are exhausted, or asking to wait past MaxRetryWait
	KindServer                           // 5xx
	KindTooLarge                         // response body over 10 MiB
	KindProtocol                         // redirect refused, malformed/unexpected response, other statuses
)

var kindNames = map[ErrorKind]string{
	KindNetwork:     "network",
	KindAuth:        "auth",
	KindForbidden:   "forbidden",
	KindNotFound:    "not_found",
	KindInvalid:     "invalid",
	KindRateLimited: "rate_limited",
	KindServer:      "server",
	KindTooLarge:    "too_large",
	KindProtocol:    "protocol",
}

// String returns the stable machine name of the kind, e.g. "not_found".
func (k ErrorKind) String() string {
	if name, ok := kindNames[k]; ok {
		return name
	}
	return fmt.Sprintf("kind(%d)", int(k))
}

// Hints are h1ctl's own guidance, so they are trusted plain ASCII.
const hintAuth = "HackerOne rejected the credentials. The username must be your HackerOne username (handle), " +
	"not your email address. Create a personal Hacker API token at " +
	"https://hackerone.com/settings/api_token/edit. Tokens created for an organization (Customer API) " +
	"do not work with the Hacker API. Then run `h1ctl auth login` again."

const hintWriteUncertain = "The write request was sent, so HackerOne may have already processed it. " +
	"Do not blindly retry; check existing state first (for example, list intents or reports if permitted) " +
	"to avoid creating duplicates."

const hintWriteNetwork = "Could not complete the write request to api.hackerone.com (check your network connection " +
	"and the proxy set in h1ctl config; HTTP_PROXY and HTTPS_PROXY are ignored). If the request reached HackerOne, " +
	"it may have already succeeded; check existing state first before retrying."

var kindHints = map[ErrorKind]string{
	KindNetwork: "Could not reach api.hackerone.com. Check your network connection and the proxy set in " +
		"h1ctl config (HTTP_PROXY and HTTPS_PROXY are ignored).",
	KindAuth: hintAuth,
	KindForbidden: "Access was forbidden (HTTP 403). Common causes: the program is not currently accepting " +
		"submissions (check submission_state with `h1ctl programs get --program <handle>`), it is private/invite-only, " +
		"Report Assistant is disabled for intents, or your API token lacks access to this program or resource.",
	KindNotFound:    "Nothing was found. Check the program handle or ID.",
	KindInvalid:     "HackerOne rejected the request content; see the details.",
	KindRateLimited: "HackerOne's rate limit was hit. Wait a while and retry later.",
	KindServer:      "HackerOne had a server error. Try again later.",
	KindTooLarge:    "The response is larger than h1ctl's 10 MiB limit. Request fewer items with --page-size.",
	KindProtocol:    "HackerOne sent an unexpected response.",
}

const hintRedirect = "h1ctl never follows redirects, so your credentials cannot reach another host. " +
	"A proxy or network device may be intercepting traffic to api.hackerone.com."

// statusKinds maps the documented error statuses; anything else is
// classified by statusKind.
var statusKinds = map[int]ErrorKind{
	http.StatusBadRequest:            KindInvalid,
	http.StatusUnauthorized:          KindAuth,
	http.StatusForbidden:             KindForbidden,
	http.StatusNotFound:              KindNotFound,
	http.StatusNotAcceptable:         KindInvalid,
	http.StatusConflict:              KindInvalid,
	http.StatusRequestEntityTooLarge: KindInvalid,
	http.StatusUnsupportedMediaType:  KindInvalid,
	http.StatusUnprocessableEntity:   KindInvalid,
	http.StatusTooManyRequests:       KindRateLimited,
}

func statusKind(status int) ErrorKind {
	if k, ok := statusKinds[status]; ok {
		return k
	}
	if status >= 500 && status <= 599 {
		return KindServer
	}
	return KindProtocol
}

// APIError describes a failed HackerOne API call.
type APIError struct {
	Kind   ErrorKind
	Status int // 0 for network errors
	Method string
	Path   string // request path, never including credentials
	// Details are the "title"/"detail" strings of HackerOne's error document.
	// They are UNTRUSTED third-party text: sanitize before display. Error()
	// never includes them for that reason.
	Details []string
	Hint    string // h1ctl's own guidance (trusted, plain ASCII)
	Err     error  // underlying cause, if any
	// RetryAfter is the wait the final 429's Retry-After header asked for,
	// or 0 when it named none. Only KindRateLimited sets it.
	RetryAfter time.Duration
}

// Error describes the failure without the untrusted Details.
func (e *APIError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s: %s", e.Method, e.Path, e.Kind)
	if e.Status != 0 {
		fmt.Fprintf(&b, " (HTTP %d)", e.Status)
	}
	if e.Err != nil {
		fmt.Fprintf(&b, ": %v", e.Err)
	}
	return b.String()
}

// Unwrap returns the underlying cause.
func (e *APIError) Unwrap() error { return e.Err }

func newAPIError(kind ErrorKind, p *plan, status int, err error) *APIError {
	hint := kindHints[kind]
	switch {
	case kind == KindTooLarge && !p.tool.Paginated:
		hint = "The response is larger than h1ctl's 10 MiB limit."
	case kind == KindForbidden && p.tool.ID == "intents.create":
		hint = "Access was forbidden (HTTP 403). The program may not be accepting submissions " +
			"(check `h1ctl programs get --program <handle>`), may not have Report Assistant enabled, " +
			"or may be invite-only."
	case kind == KindForbidden && p.tool.ID == "reports.create":
		hint = "Access was forbidden (HTTP 403). The program may not be accepting submissions " +
			"(check `h1ctl programs get --program <handle>`), may be invite-only, or may require " +
			"custom fields/web submission."
	case !p.tool.ReadOnly() && kind == KindNetwork:
		hint = hintWriteNetwork
	case !p.tool.ReadOnly() && (kind == KindServer || kind == KindProtocol):
		hint = hintWriteUncertain
	}
	return &APIError{
		Kind:   kind,
		Status: status,
		Method: p.tool.Method,
		Path:   p.path,
		Hint:   hint,
		Err:    err,
	}
}

// errorDetails extracts the messages of a {"errors":[...]} or {"message":...}
// document. Anything else yields no details: the status code alone still
// classifies the error.
func errorDetails(body []byte) []string {
	var top struct {
		Errors  []json.RawMessage `json:"errors"`
		Message json.RawMessage   `json:"message"`
		Error   json.RawMessage   `json:"error"`
	}
	if json.Unmarshal(body, &top) != nil {
		return nil
	}
	var details []string
	for _, rawErr := range top.Errors {
		var obj struct {
			Title  json.RawMessage `json:"title"`
			Detail json.RawMessage `json:"detail"`
			Source struct {
				Parameter string `json:"parameter"`
				Pointer   string `json:"pointer"`
			} `json:"source"`
		}
		if json.Unmarshal(rawErr, &obj) == nil {
			parts := make([]string, 0, 3)
			for _, raw := range []json.RawMessage{obj.Title, obj.Detail} {
				if s := renderDetail(raw); s != "" {
					parts = append(parts, s)
				}
			}
			src := obj.Source.Parameter
			if src == "" {
				src = obj.Source.Pointer
			}
			if src != "" {
				if len(parts) > 0 {
					parts[len(parts)-1] += " (" + src + ")"
				} else {
					parts = append(parts, src)
				}
			}
			if len(parts) > 0 {
				details = append(details, strings.Join(parts, ": "))
			}
			continue
		}
		var str string
		if json.Unmarshal(rawErr, &str) == nil && str != "" {
			details = append(details, str)
		}
	}
	if len(details) == 0 {
		for _, raw := range []json.RawMessage{top.Message, top.Error} {
			if s := renderDetail(raw); s != "" {
				details = append(details, s)
			}
		}
	}
	return details
}

// renderDetail returns a JSON string's value, or any other non-null value as
// compact JSON (HackerOne sometimes sends "detail" as an object).
func renderDetail(raw json.RawMessage) string {
	if len(raw) == 0 || string(raw) == "null" {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var buf bytes.Buffer
	if json.Compact(&buf, raw) != nil {
		return ""
	}
	return buf.String()
}
