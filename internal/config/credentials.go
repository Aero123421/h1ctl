package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// Environment variables for headless use. Supplying credentials this way
// always forces read-only mode.
const (
	EnvUsername = "H1_USERNAME"
	EnvToken    = "H1_API_TOKEN"
)

// Credentials are a HackerOne username (handle) and personal Hacker API token.
type Credentials struct {
	Username string `json:"username"`
	Token    string `json:"token"`
}

// CredentialSource says where credentials came from.
type CredentialSource string

// Credential sources.
const (
	SourceNone     CredentialSource = "none"
	SourceKeychain CredentialSource = "keychain"
	SourceEnv      CredentialSource = "env"
)

// Validate checks that both parts are present and safe to put in a Basic
// Authorization header.
func (c Credentials) Validate() error {
	if c.Username == "" {
		return errors.New("HackerOne username is empty")
	}
	if c.Token == "" {
		return errors.New("API token is empty")
	}
	for _, r := range c.Username {
		if r <= ' ' || r == ':' || r > '~' {
			return errors.New("HackerOne username contains whitespace, ':' or non-ASCII characters")
		}
	}
	for _, r := range c.Token {
		if r <= ' ' || r > '~' {
			return errors.New("API token contains whitespace or non-ASCII characters")
		}
	}
	return nil
}

// MaskedToken shows only the last four characters of the token.
func (c Credentials) MaskedToken() string { return MaskSecret(c.Token) }

// MaskSecret replaces all but the last four characters with '*'.
func MaskSecret(s string) string {
	r := []rune(s)
	if len(r) <= 4 {
		return strings.Repeat("*", len(r))
	}
	return strings.Repeat("*", len(r)-4) + string(r[len(r)-4:])
}

// TrimCredentials strips whitespace that pasting commonly adds.
func TrimCredentials(username, token string) Credentials {
	return Credentials{Username: strings.TrimSpace(username), Token: strings.TrimSpace(token)}
}

// LoadCredentials reads credentials from the keychain. It returns ErrNotFound
// when the user has not logged in and an *UnavailableError when the keychain
// cannot be reached.
func LoadCredentials(kr Keyring) (Credentials, error) {
	raw, err := kr.Get(KeyringService, accountCredentials)
	if err != nil {
		return Credentials{}, err
	}
	var c Credentials
	if err := json.Unmarshal([]byte(raw), &c); err != nil {
		return Credentials{}, fmt.Errorf("stored credentials are corrupt: %w", err)
	}
	return c, c.Validate()
}

// SaveCredentials stores credentials in the keychain.
func SaveCredentials(kr Keyring, c Credentials) error {
	if err := c.Validate(); err != nil {
		return err
	}
	raw, err := json.Marshal(c)
	if err != nil {
		return err
	}
	return kr.Set(KeyringService, accountCredentials, string(raw))
}

// DeleteCredentials removes stored credentials. Deleting credentials that do
// not exist is not an error. The config signing key is left untouched.
func DeleteCredentials(kr Keyring) error {
	if err := kr.Delete(KeyringService, accountCredentials); err != nil && !errors.Is(err, ErrNotFound) {
		return err
	}
	return nil
}

// CredentialsFromEnv reads H1_USERNAME and H1_API_TOKEN. It reports ok=false
// when neither is set and an error when only one is.
func CredentialsFromEnv(getenv func(string) string) (c Credentials, ok bool, err error) {
	u, t := getenv(EnvUsername), getenv(EnvToken)
	if u == "" && t == "" {
		return Credentials{}, false, nil
	}
	if u == "" || t == "" {
		return Credentials{}, false, fmt.Errorf("set both %s and %s, or neither", EnvUsername, EnvToken)
	}
	c = TrimCredentials(u, t)
	if err := c.Validate(); err != nil {
		return Credentials{}, false, fmt.Errorf("%s/%s: %w", EnvUsername, EnvToken, err)
	}
	return c, true, nil
}

// ResolveCredentials picks credentials for an invocation. Environment
// variables win (and force read-only mode); otherwise the keychain is used.
// It returns SourceNone with a nil error when nothing is configured, and
// SourceNone with the keychain error when the keychain is unreachable.
func ResolveCredentials(kr Keyring, getenv func(string) string) (Credentials, CredentialSource, error) {
	c, ok, err := CredentialsFromEnv(getenv)
	if err != nil {
		return Credentials{}, SourceNone, err
	}
	if ok {
		return c, SourceEnv, nil
	}
	c, err = LoadCredentials(kr)
	switch {
	case err == nil:
		return c, SourceKeychain, nil
	case errors.Is(err, ErrNotFound):
		return Credentials{}, SourceNone, nil
	}
	return Credentials{}, SourceNone, err
}
