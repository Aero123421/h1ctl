package config

import (
	"bytes"
	"os"
	"slices"
	"testing"
)

// Review finding L2: decoding stopped after the first JSON value, so a signed
// file with anything appended to it still verified.
func TestTrailingDataAfterTheEnvelopeIsTampering(t *testing.T) {
	for name, suffix := range map[string]string{
		"extra closing brace": "}",
		"garbage":             "garbage",
		"second object":       `{"format":"h1ctl-config"}`,
	} {
		t.Run(name, func(t *testing.T) {
			s, _ := newStore(t)
			mustSave(t, s, Default(), 0)
			data, err := os.ReadFile(s.ConfigPath())
			if err != nil {
				t.Fatal(err)
			}
			// Right after the envelope's closing brace, as in `{...}}`.
			data = append(bytes.TrimRight(data, "\n"), suffix...)
			if err := os.WriteFile(s.ConfigPath(), data, 0o600); err != nil {
				t.Fatal(err)
			}
			wantState(t, s, StateTampered)
		})
	}
}

func TestDecodePayloadRejectsTrailingData(t *testing.T) {
	raw, err := canonicalPayload(Default())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodePayload(append(slices.Clone(raw), "\n \t"...)); err != nil {
		t.Fatalf("trailing whitespace must be accepted: %v", err)
	}
	for _, suffix := range []string{"}", " {}", "null", "x"} {
		if _, err := decodePayload(append(slices.Clone(raw), suffix...)); err == nil {
			t.Errorf("a payload followed by %q was accepted", suffix)
		}
	}
}
