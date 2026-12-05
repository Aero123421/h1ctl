package audit

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestParseLineRejectsDuplicateKeysAndEmbeddedCR(t *testing.T) {
	dir := t.TempDir()
	log := &Log{Path: filepath.Join(dir, "audit.jsonl")}
	stored, err := log.Append(Entry{
		Tool:     "programs.list",
		Decision: DecisionAllow,
		Outcome:  OutcomeOK,
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(log.Path)
	if err != nil {
		t.Fatal(err)
	}
	// Prepending a duplicate key before the real fields must fail verification.
	forged := bytes.Replace(raw, []byte(`{"seq":`), []byte(`{"program":"forged","seq":`), 1)
	if _, err := parseLine(forged); err == nil {
		t.Errorf("parseLine accepted duplicate key in %s (seq %d)", forged, stored.Seq)
	}
	// Embedded CR inside the JSON line must fail verification.
	withCR := bytes.Replace(raw, []byte(`,"tool":`), []byte(",\r\"tool\":"), 1)
	if _, err := parseLine(withCR); err == nil {
		t.Errorf("parseLine accepted embedded CR in %s", withCR)
	}
}
