package tui

import (
	"context"
	"errors"
	"time"

	"github.com/Aero123421/h1ctl/internal/audit"
	"github.com/Aero123421/h1ctl/internal/config"
)

// Backend is everything the TUI needs from the outside world: keychain,
// config store, HackerOne API and audit log. The CLI provides the real
// implementation; tests use a fake.
//
// Every method may block on disk, keychain or network, so the TUI only calls
// them from inside a tea.Cmd, never from Update or View. Strings a Backend
// returns need not be display-safe: the TUI escapes free text (errors,
// names, the load problem, config values, audit fields) when it renders it.
type Backend interface {
	// Load reads the config trust state and the config to enforce. For
	// fail-closed states, Loaded.Unverified holds the on-disk content when
	// it parses.
	Load() config.Loaded
	// Save signs and writes cfg. expectedRevision is the revision that was
	// loaded (0 on first run); a stale revision yields config.ErrConflict.
	// The backend records the save in the audit log.
	Save(cfg config.Config, expectedRevision uint64) (config.Config, error)
	// Recover replaces a tampered or unverifiable config with cfg, signed
	// by a fresh key. The backend records it in the audit log.
	Recover(cfg config.Config) (config.Config, error)
	// Account reports who is logged in and how.
	Account() (Account, error)
	// Login checks creds against the HackerOne API and stores them in the
	// keychain only if HackerOne accepts them. A 401 yields an error that
	// wraps ErrUnauthorized.
	Login(ctx context.Context, creds config.Credentials) (Account, error)
	// Logout deletes the stored credentials (the signing key stays).
	Logout() error
	// TestConnection calls the API with the stored credentials. A 401
	// yields an error that wraps ErrUnauthorized.
	TestConnection(ctx context.Context) error
	// Programs lists program handles the account can access, used as
	// allowlist suggestions.
	Programs(ctx context.Context) ([]Program, error)
	// AuditEntries returns up to limit entries, newest first.
	AuditEntries(limit int) ([]audit.Entry, error)
	// VerifyAudit checks the audit log hash chain.
	VerifyAudit() (audit.VerifyResult, error)
}

// Account describes the stored credentials.
type Account struct {
	LoggedIn bool
	Username string
	Source   config.CredentialSource
}

// Program is an allowlist suggestion.
type Program struct {
	Handle string
	Name   string
}

// ErrUnauthorized marks credentials HackerOne rejected with 401. The TUI
// shows dedicated guidance for it (including the Customer API token pitfall).
var ErrUnauthorized = errors.New("HackerOne rejected the credentials (401)")

// ErrNoCredentials means no credentials are stored.
var ErrNoCredentials = errors.New("not logged in")

// Options configure a TUI session.
type Options struct {
	Backend Backend
	// Getenv reads the environment (NO_COLOR, TERM, LANG, LC_ALL,
	// LC_CTYPE, ...). Nil means os.Getenv.
	Getenv func(string) string
	// Now is the clock. Nil means time.Now.
	Now func() time.Time
}
