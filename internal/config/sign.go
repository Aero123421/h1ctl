package config

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

const (
	envelopeFormat = "h1ctl-config"
	envelopeAlg    = "HMAC-SHA256"
	// macDomain separates config MACs from any other use of the key.
	macDomain  = "h1ctl-config-v1\n"
	signingKey = 32
)

// envelope is the on-disk file. The MAC covers the compact form of Payload,
// so re-indenting the file is harmless but any semantic edit is detected.
type envelope struct {
	Format  string          `json:"format"`
	Alg     string          `json:"alg"`
	Payload json.RawMessage `json:"payload"`
	HMAC    string          `json:"hmac"`
}

// keyRecord is the keychain entry holding the signing key and the state
// that lets Load detect deleted, restored or relocated config files.
type keyRecord struct {
	Key []byte `json:"key"`
	// Revision is the latest saved revision (rollback detection).
	Revision uint64 `json:"revision"`
	// Dir is the absolute config directory the key signs for. A config
	// read from any other directory fails closed, so pointing HOME or
	// XDG_CONFIG_HOME at a copy cannot swap the policy or the audit log.
	Dir string `json:"dir,omitempty"`
	// Saved is set once a config was written with this key; from then on
	// a missing config file is tampering, never a first run.
	Saved bool `json:"saved,omitempty"`
	// PendingRevision and PendingMAC record a write in progress: Save and
	// Recover store the revision and hex HMAC tag of the file they are about
	// to put in place before they touch the disk, and clear both once
	// Revision has caught up. Load uses them to tell an interrupted write
	// from a restored or planted file.
	PendingRevision uint64 `json:"pending_revision,omitempty"`
	PendingMAC      string `json:"pending_mac,omitempty"`
	// Sealed is the highest revision ever signed with Key. It outlives a
	// pending write that Load settles as lost, so no revision is signed
	// twice: a sealed copy of a lost write (a temp file a crash left behind)
	// can never pass for the config saved after it.
	Sealed uint64 `json:"sealed,omitempty"`
}

func newKeyRecord(revision uint64, dir string) (keyRecord, error) {
	k := make([]byte, signingKey)
	if _, err := rand.Read(k); err != nil {
		return keyRecord{}, err
	}
	return keyRecord{Key: k, Revision: revision, Dir: dir}, nil
}

// errRevisionOverflow guards revision arithmetic against wrap-around.
var errRevisionOverflow = errors.New("config revision overflow")

// nextRevision returns rev+1, refusing to wrap to 0.
func nextRevision(rev uint64) (uint64, error) {
	if rev == ^uint64(0) {
		return 0, errRevisionOverflow
	}
	return rev + 1, nil
}

func loadKeyRecord(kr Keyring) (keyRecord, error) {
	raw, err := kr.Get(KeyringService, accountSigningKey)
	if err != nil {
		return keyRecord{}, err
	}
	var rec keyRecord
	if err := json.Unmarshal([]byte(raw), &rec); err != nil || len(rec.Key) != signingKey {
		return keyRecord{}, errors.New("the config signing key in the keychain is corrupt")
	}
	return rec, nil
}

func storeKeyRecord(kr Keyring, rec keyRecord) error {
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	return kr.Set(KeyringService, accountSigningKey, string(raw))
}

// canonicalPayload is the exact byte string that gets signed: compact JSON
// with struct field order and sorted map keys.
func canonicalPayload(c Config) ([]byte, error) { return json.Marshal(c) }

func computeMAC(key, payload []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(macDomain))
	m.Write(payload)
	return m.Sum(nil)
}

// sealConfig renders the signed file contents and returns them with the hex
// MAC tag they carry.
func sealConfig(c Config, key []byte) (data []byte, mac string, err error) {
	payload, err := canonicalPayload(c)
	if err != nil {
		return nil, "", err
	}
	mac = hex.EncodeToString(computeMAC(key, payload))
	out, err := json.MarshalIndent(envelope{
		Format:  envelopeFormat,
		Alg:     envelopeAlg,
		Payload: payload,
		HMAC:    mac,
	}, "", "  ")
	if err != nil {
		return nil, "", err
	}
	return append(out, '\n'), mac, nil
}

// errSignature is returned when the MAC does not verify.
var errSignature = errors.New("signature does not match")

// parseEnvelope decodes the file without verifying it.
func parseEnvelope(data []byte) (envelope, error) {
	var env envelope
	if err := decodeOne(data, &env); err != nil {
		return envelope{}, fmt.Errorf("config file is not valid JSON: %w", err)
	}
	if env.Format != envelopeFormat || env.Alg != envelopeAlg {
		return envelope{}, fmt.Errorf("config file has unknown format %q/%q", env.Format, env.Alg)
	}
	if len(env.Payload) == 0 {
		return envelope{}, errors.New("config file has no payload")
	}
	return env, nil
}

// verifyEnvelope checks the MAC in constant time and returns the tag.
func verifyEnvelope(env envelope, key []byte) ([]byte, error) {
	var compact bytes.Buffer
	if err := json.Compact(&compact, env.Payload); err != nil {
		return nil, fmt.Errorf("config payload is not valid JSON: %w", err)
	}
	tag, err := hex.DecodeString(env.HMAC)
	if err != nil {
		return nil, errSignature
	}
	if !hmac.Equal(tag, computeMAC(key, compact.Bytes())) {
		return nil, errSignature
	}
	return tag, nil
}

// openConfig parses a config file, verifies its MAC with key and decodes
// the payload. It returns the config and the file's MAC tag.
func openConfig(data, key []byte) (Config, []byte, error) {
	env, err := parseEnvelope(data)
	if err != nil {
		return Config{}, nil, err
	}
	tag, err := verifyEnvelope(env, key)
	if err != nil {
		return Config{}, nil, fmt.Errorf("the config file's %w; it was edited outside h1ctl config", err)
	}
	c, err := decodePayload(env.Payload)
	if err != nil {
		return Config{}, nil, err
	}
	return c, tag, nil
}

// decodePayload strictly parses and validates a payload.
func decodePayload(raw json.RawMessage) (Config, error) {
	var c Config
	if err := decodeOne(raw, &c); err != nil {
		return Config{}, fmt.Errorf("config payload does not match the schema: %w", err)
	}
	c.Normalize()
	if err := c.Validate(); err != nil {
		return Config{}, err
	}
	return c, nil
}

// decodeOne strictly decodes data, which must hold exactly one JSON value
// with no unknown fields. Anything after that value, even a stray closing
// brace, is an error: a signed file must not carry unsigned extra bytes.
func decodeOne(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("unexpected data after the JSON value")
	}
	return nil
}

// fingerprint returns a short, non-secret identifier for the signing key so
// users can tell from doctor output whether the key changed.
func (r keyRecord) fingerprint() string {
	sum := sha256.Sum256(append([]byte("h1ctl-key-fingerprint\n"), r.Key...))
	return base64.RawURLEncoding.EncodeToString(sum[:6])
}
