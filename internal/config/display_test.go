package config

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/Aero123421/h1ctl/internal/sanitize"
)

// unsafeDisplayStrings each carry one character class that would let a
// setting rewrite or hide what the TUI and diffs print.
func unsafeDisplayStrings() map[string]string {
	return map[string]string{
		"escape":          "./ev" + string(rune(0x1b)) + "[2Jidence",
		"carriage return": "./evidence" + string(rune(0x0d)) + "/srv",
		"line feed":       "./evidence" + string(rune(0x0a)) + "/srv",
		"tab":             "./evi" + string(rune(0x09)) + "dence",
		"bidi override":   "./evi" + string(rune(0x202E)) + "ecnedi",
		"tag character":   "./evidence" + string(rune(0xE0041)),
		"zero width":      "./evi" + string(rune(0x200B)) + "dence",
		"invalid UTF-8":   "./evidence" + string([]byte{0xff}),
	}
}

func printable(s string) bool {
	out, _ := sanitize.String(s, sanitize.Options{Level: sanitize.Strict, SingleLine: true})
	return out == s
}

// Review finding H4: attach directories and the proxy URL are shown verbatim
// in the TUI and in diffs, but validation let control, bidi and tag
// characters through.
func TestValidateRejectsUnsafeDisplayStrings(t *testing.T) {
	for name, v := range unsafeDisplayStrings() {
		c := Default()
		c.Constraints.AllowedAttachDirs = []string{v}
		err := c.Validate()
		if err == nil {
			t.Errorf("%s: Validate accepted allowed_attach_dirs entry %q", name, v)
		} else if !printable(err.Error()) {
			t.Errorf("%s: the error is not escaped: %q", name, err.Error())
		}

		c = Default()
		c.Network.ProxyURL = "http://proxy.example:8080/" + v
		if err := c.Validate(); err == nil {
			t.Errorf("%s: Validate accepted network.proxy_url %q", name, c.Network.ProxyURL)
		} else if !printable(err.Error()) {
			t.Errorf("%s: the error is not escaped: %q", name, err.Error())
		}
	}
	c := Default()
	c.Constraints.AllowedAttachDirs = []string{"./evidence", `C:\evidence`, "./" + string([]rune{0x8A3C, 0x62E0})}
	c.Network.ProxyURL = "http://proxy.example:8080"
	if err := c.Validate(); err != nil {
		t.Errorf("valid display strings rejected: %v", err)
	}
}

func TestSignedConfigWithUnsafeAttachDirIsTampered(t *testing.T) {
	for _, name := range []string{"escape", "bidi override"} {
		t.Run(name, func(t *testing.T) {
			s, kr := newStore(t)
			saved := mustSave(t, s, Default(), 0)
			rec, err := loadKeyRecord(kr)
			if err != nil {
				t.Fatal(err)
			}
			forged := saved.Clone()
			forged.Constraints.AllowedAttachDirs = []string{unsafeDisplayStrings()[name]}
			payload, err := json.Marshal(forged)
			if err != nil {
				t.Fatal(err)
			}
			// Signed with the real key: only validation can catch it.
			data, err := json.Marshal(envelope{Format: envelopeFormat, Alg: envelopeAlg, Payload: payload,
				HMAC: hexMAC(rec.Key, payload)})
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(s.ConfigPath(), data, 0o600); err != nil {
				t.Fatal(err)
			}
			if l := wantState(t, s, StateTampered); l.Unverified != nil {
				t.Error("an invalid config must not be offered for display")
			}
		})
	}
}

// Validate reports every problem on one line, so a fail-closed state's
// reason reads cleanly in the TUI banner and in JSON errors.
func TestValidateJoinsProblemsOnOneLine(t *testing.T) {
	c := Default()
	c.Mode, c.Display.Borders = "x", "y"
	err := c.Validate()
	if err == nil {
		t.Fatal("Validate accepted two invalid settings")
	}
	if msg := err.Error(); strings.Contains(msg, "\n") || strings.Count(msg, "; ") != 1 {
		t.Errorf("Validate error %q: want the two problems joined by \"; \" on one line", msg)
	}
}
