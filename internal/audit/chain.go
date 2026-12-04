package audit

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
)

const (
	// hashDomain separates audit hashes from every other SHA-256 use and
	// versions the scheme.
	hashDomain = "h1ctl-audit-v1\n"

	// maxLineBytes bounds one log line, not counting its newline. Readers skip
	// longer lines instead of buffering them, so a corrupted or hostile file
	// cannot exhaust memory.
	maxLineBytes = 1 << 20
)

var errNotEntry = errors.New("not a valid audit entry")

// Digest returns the lowercase hex SHA-256 of data, the form used for the
// input_hash and output_hash fields.
func Digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// hashOf computes the chain hash of e from its content; e.Hash is ignored.
func hashOf(e Entry) (string, error) {
	e.Hash = ""
	canonical, err := json.Marshal(e)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	io.WriteString(h, hashDomain)
	h.Write(canonical)
	return hex.EncodeToString(h.Sum(nil)), nil
}

// parseLine strictly decodes one log line: a single JSON object with only
// known fields. Strictness keeps bytes outside the hashed content (extra
// fields, trailing data) from passing verification unnoticed.
func parseLine(line []byte) (Entry, error) {
	line = bytes.Trim(line, " \t\r\n")
	if len(line) == 0 || line[0] != '{' {
		return Entry{}, errNotEntry
	}
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	var e Entry
	if err := dec.Decode(&e); err != nil {
		return Entry{}, errNotEntry
	}
	if _, err := dec.Token(); err != io.EOF {
		return Entry{}, errNotEntry
	}
	return e, nil
}

// normalize returns e as it reads back from the log. encoding/json rewrites
// invalid UTF-8 differently when encoding and when re-encoding a decoded
// value, so hashing must start from the decoded form for Verify to agree.
func normalize(e Entry) (Entry, error) {
	b, err := json.Marshal(e)
	if err != nil {
		return Entry{}, err
	}
	return parseLine(b)
}

// sealed reports whether e's hash matches its content.
func sealed(e Entry) bool {
	h, err := hashOf(e)
	return err == nil && e.Hash == h
}
