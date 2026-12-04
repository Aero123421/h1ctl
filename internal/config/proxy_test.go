package config

import (
	"strings"
	"testing"
)

// Review finding M16: a proxy URL with user:password@ was accepted, so the
// password was stored in config.json and shown in every diff of the setting.
func TestProxyURLMustNotCarryCredentials(t *testing.T) {
	for _, raw := range []string{
		"http://user:hunter2@proxy:8080",
		"socks5://user@127.0.0.1:1080",
		"https://@proxy:443",
	} {
		if _, err := ParseProxyURL(raw); err == nil {
			t.Errorf("ParseProxyURL(%q) accepted credentials", raw)
		} else if strings.Contains(err.Error(), "hunter2") {
			t.Errorf("ParseProxyURL error repeats the password: %v", err)
		}
		c := Default()
		c.Network.ProxyURL = raw
		if err := c.Validate(); err == nil {
			t.Errorf("Validate accepted network.proxy_url %q", raw)
		} else if strings.Contains(err.Error(), "hunter2") {
			t.Errorf("Validate error repeats the password: %v", err)
		}
	}
}

// url.Parse errors quote the whole input, password included.
func TestProxyURLParseErrorsDoNotRepeatTheInput(t *testing.T) {
	del := string(rune(0x7f))
	for _, raw := range []string{
		"http://user:hunter2@proxy:bad",
		"http://user:hunter2 x@proxy:8080",
		"http://user:hunter2@proxy:8080/" + del,
	} {
		_, err := ParseProxyURL(raw)
		if err == nil {
			t.Fatalf("ParseProxyURL(%q) succeeded", raw)
		}
		if strings.Contains(err.Error(), "hunter2") {
			t.Errorf("error repeats the password: %v", err)
		}
	}
}

func TestDiffMasksProxyCredentials(t *testing.T) {
	for raw, want := range map[string]string{
		"http://user:hunter2@proxy:8080":     "http://***@proxy:8080",
		"socks5://u:hun@ter2@h:1080/p?q=1#f": "socks5://***@h:1080/p?q=1#f",
		"user:hunter2@proxy:8080":            "***@proxy:8080",
		"http://proxy:8080/at@path":          "http://proxy:8080/at@path",
		"socks5://127.0.0.1:1080":            "socks5://127.0.0.1:1080",
	} {
		to := Default()
		to.Network.ProxyURL = raw
		d := Diff(Default(), to)
		if len(d) != 1 || d[0].String() != "network.proxy_url none->"+want {
			t.Errorf("Diff for %q = %v, want network.proxy_url none->%s", raw, d, want)
		}
		if back := Diff(to, Default()); len(back) != 1 || back[0].From != want {
			t.Errorf("Diff back from %q = %v, want From %q", raw, back, want)
		}
	}
}
