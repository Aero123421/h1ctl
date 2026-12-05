package cli

import (
	"context"
	"errors"
	"fmt"

	"github.com/Aero123421/h1ctl/internal/h1api"
	"github.com/Aero123421/h1ctl/internal/policy"
)

// Exit codes (SPEC.md §5). They are a public contract.
const (
	ExitOK        = 0
	ExitInternal  = 1
	ExitUsage     = 2
	ExitPolicy    = 3
	ExitAuth      = 4
	ExitAPI       = 5
	ExitRateLimit = 6
	ExitTamper    = 7
)

// Error codes that are not policy reason codes.
const (
	codeInternal            = "internal_error"
	codeUsage               = "invalid_arguments"
	codeApprovalRequired    = "approval_required"
	codeCancelled           = "cancelled"
	codeInteractiveRequired = "interactive_terminal_required"
	codeAuthRequired        = "auth_required"
	codeAuthFailed          = "auth_failed"
	codeKeychainUnavailable = "keychain_unavailable"
	codeAuditUnavailable    = "audit_unavailable"
	codeAuditBroken         = "audit_chain_broken"
	codeNetwork             = "network_error"
	codeForbidden           = "forbidden"
	codeNotFound            = "not_found"
	codeInvalidRequest      = "invalid_request"
	codeServer              = "server_error"
	codeTooLarge            = "response_too_large"
	codeProtocol            = "protocol_error"
	codeAPIRateLimited      = "api_rate_limited"
)

// exitCodes maps every error code h1ctl emits to its exit code. It is the
// single source of truth; unknown codes are internal errors.
var exitCodes = map[string]int{
	codeInternal:                          ExitInternal,
	codeAuditUnavailable:                  ExitInternal,
	codeUsage:                             ExitUsage,
	codeApprovalRequired:                  ExitPolicy,
	codeCancelled:                         ExitPolicy,
	codeInteractiveRequired:               ExitPolicy,
	string(policy.CodeKillSwitch):         ExitPolicy,
	string(policy.CodeReadOnlyMode):       ExitPolicy,
	string(policy.CodeReadOnlyForced):     ExitPolicy,
	string(policy.CodePolicyDeny):         ExitPolicy,
	string(policy.CodeProgramUnresolved):  ExitPolicy,
	string(policy.CodeProgramNotAllowed):  ExitPolicy,
	string(policy.CodePathNotAllowed):     ExitPolicy,
	codeAuthRequired:                      ExitAuth,
	codeAuthFailed:                        ExitAuth,
	codeKeychainUnavailable:               ExitAuth,
	codeNetwork:                           ExitAPI,
	codeForbidden:                         ExitAPI,
	codeNotFound:                          ExitAPI,
	codeInvalidRequest:                    ExitAPI,
	codeServer:                            ExitAPI,
	codeTooLarge:                          ExitAPI,
	codeProtocol:                          ExitAPI,
	string(policy.CodeRateLimited):        ExitRateLimit,
	codeAPIRateLimited:                    ExitRateLimit,
	string(policy.CodeConfigTampered):     ExitTamper,
	string(policy.CodeConfigUnverifiable): ExitTamper,
	codeAuditBroken:                       ExitTamper,
}

func exitFor(code string) int {
	if c, ok := exitCodes[code]; ok {
		return c
	}
	return ExitInternal
}

// failure is an error that becomes a JSON error envelope.
type failure struct {
	code    string
	message string
	hint    string
	// details carry untrusted text (HackerOne error details); they are
	// sanitized when emitted.
	details []string
}

func (f *failure) Error() string { return f.code + ": " + f.message }

func fail(code, format string, args ...any) *failure {
	return &failure{code: code, message: fmt.Sprintf(format, args...)}
}

func usage(format string, args ...any) *failure { return fail(codeUsage, format, args...) }

func (f *failure) withHint(h string) *failure {
	f.hint = h
	return f
}

// apiKindCodes maps HackerOne client error kinds to error codes.
var apiKindCodes = map[h1api.ErrorKind]string{
	h1api.KindNetwork:     codeNetwork,
	h1api.KindAuth:        codeAuthFailed,
	h1api.KindForbidden:   codeForbidden,
	h1api.KindNotFound:    codeNotFound,
	h1api.KindInvalid:     codeInvalidRequest,
	h1api.KindRateLimited: codeAPIRateLimited,
	h1api.KindServer:      codeServer,
	h1api.KindTooLarge:    codeTooLarge,
	h1api.KindProtocol:    codeProtocol,
}

// asFailure converts any error into a failure, classifying API errors.
func asFailure(err error) *failure {
	var f *failure
	if errors.As(err, &f) {
		return f
	}
	var apiErr *h1api.APIError
	if errors.As(err, &apiErr) {
		code, ok := apiKindCodes[apiErr.Kind]
		if !ok {
			code = codeProtocol
		}
		return &failure{code: code, message: apiErr.Error(), hint: apiErr.Hint, details: apiErr.Details}
	}
	if errors.Is(err, context.Canceled) {
		return fail(codeCancelled, "interrupted")
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return fail(codeNetwork, "request timed out").withHint(
			"Check your network connection and the proxy set in h1ctl config (HTTP_PROXY and HTTPS_PROXY are ignored).")
	}
	return fail(codeInternal, "%v", err)
}
