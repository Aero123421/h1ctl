package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Aero123421/h1ctl/internal/tools"
)

func newStore(t *testing.T) (Store, *MemoryKeyring) {
	t.Helper()
	kr := NewMemoryKeyring()
	return Store{Dir: filepath.Join(t.TempDir(), "h1ctl"), Keyring: kr}, kr
}

func mustSave(t *testing.T, s Store, c Config, expected uint64) Config {
	t.Helper()
	saved, err := s.Save(c, expected)
	if err != nil {
		t.Fatalf("Save: %v", err)
	}
	return saved
}

func wantState(t *testing.T, s Store, want State) Loaded {
	t.Helper()
	l := s.Load()
	if l.State != want {
		t.Fatalf("state = %s (%s), want %s", l.State, l.Problem, want)
	}
	return l
}

func TestNoKeychainNoFileIsDefaultsInReadOnly(t *testing.T) {
	s, kr := newStore(t)
	kr.Unavailable = errors.New("org.freedesktop.secrets not provided")
	l := wantState(t, s, StateNoKeychain)
	if l.State.FailsClosed() {
		t.Error("no-keychain must not fail closed: public reads keep working in read-only mode")
	}
	if len(Diff(Default(), l.Config)) != 0 {
		t.Error("no-keychain state must enforce the defaults")
	}
	if l.Problem == "" {
		t.Error("no-keychain state must explain itself")
	}
}

func TestFirstRunAndLoginDoNotLookTampered(t *testing.T) {
	s, kr := newStore(t)
	wantState(t, s, StateFirstRun)
	if err := SaveCredentials(kr, Credentials{Username: "alice", Token: "tok123456"}); err != nil {
		t.Fatal(err)
	}
	// Logging in creates no signing key, so the next run is still first-run.
	wantState(t, s, StateFirstRun)
}

func TestSaveThenLoadVerifies(t *testing.T) {
	s, _ := newStore(t)
	c := Default()
	c.Mode = ModeReadOnly
	c.Programs = Programs{Mode: ProgramsListed, Allowlist: []string{"Acme", "security", "acme"}}
	saved := mustSave(t, s, c, 0)
	if saved.Revision != 1 {
		t.Errorf("first save revision = %d, want 1", saved.Revision)
	}
	l := wantState(t, s, StateVerified)
	if got := strings.Join(l.Config.Programs.Allowlist, ","); got != "acme,security" {
		t.Errorf("allowlist = %q, want normalized acme,security", got)
	}
	if l.Config.Mode != ModeReadOnly || l.KeyFingerprint == "" {
		t.Errorf("loaded config = %+v, fingerprint %q", l.Config, l.KeyFingerprint)
	}
	second := mustSave(t, s, l.Config, l.Config.Revision)
	if second.Revision != 2 {
		t.Errorf("second save revision = %d, want 2", second.Revision)
	}
}

func TestLogoutKeepsSigningKey(t *testing.T) {
	s, kr := newStore(t)
	_ = SaveCredentials(kr, Credentials{Username: "alice", Token: "tok123456"})
	mustSave(t, s, Default(), 0)
	if err := DeleteCredentials(kr); err != nil {
		t.Fatal(err)
	}
	if err := DeleteCredentials(kr); err != nil {
		t.Errorf("deleting missing credentials must succeed: %v", err)
	}
	wantState(t, s, StateVerified)
}

func TestEditingTheFileIsTampering(t *testing.T) {
	s, _ := newStore(t)
	mustSave(t, s, Default(), 0)
	data, _ := os.ReadFile(s.ConfigPath())
	edited := bytes.Replace(data, []byte(`"intents.delete":"deny"`), []byte(`"intents.delete":"allow"`), 1)
	if bytes.Equal(edited, data) {
		// The payload is pretty-printed inside the envelope.
		edited = bytes.Replace(data, []byte(`"intents.delete": "deny"`), []byte(`"intents.delete": "allow"`), 1)
	}
	if bytes.Equal(edited, data) {
		t.Fatal("test could not find the value to edit")
	}
	if err := os.WriteFile(s.ConfigPath(), edited, 0o600); err != nil {
		t.Fatal(err)
	}
	l := wantState(t, s, StateTampered)
	if !l.State.FailsClosed() {
		t.Error("tampered state must fail closed")
	}
	if l.Unverified == nil || l.Unverified.Tools["intents.delete"] != tools.Allow {
		t.Error("the TUI needs the unverified content to show what changed")
	}
	if l.Config.Tools["intents.delete"] != tools.Deny {
		t.Error("the enforced config must never be the unverified one")
	}
}

func TestReformattingTheFileStillVerifies(t *testing.T) {
	s, _ := newStore(t)
	mustSave(t, s, Default(), 0)
	data, _ := os.ReadFile(s.ConfigPath())
	var compact bytes.Buffer
	if err := json.Compact(&compact, data); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.ConfigPath(), compact.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	wantState(t, s, StateVerified)
}

func TestDeletedFileIsTampering(t *testing.T) {
	s, _ := newStore(t)
	mustSave(t, s, Default(), 0)
	if err := os.Remove(s.ConfigPath()); err != nil {
		t.Fatal(err)
	}
	l := wantState(t, s, StateTampered)
	if !strings.Contains(l.Problem, "deleted") {
		t.Errorf("problem = %q, want it to mention deletion", l.Problem)
	}
}

func TestInterruptedFirstSaveIsStillFirstRun(t *testing.T) {
	s, kr := newStore(t)
	rec, err := newKeyRecord(0, s.Dir)
	if err != nil {
		t.Fatal(err)
	}
	// Crash after the key was stored but before the file was written.
	if err := storeKeyRecord(kr, rec); err != nil {
		t.Fatal(err)
	}
	wantState(t, s, StateFirstRun)
	saved := mustSave(t, s, Default(), 0)
	if saved.Revision != 1 {
		t.Errorf("revision = %d, want 1", saved.Revision)
	}
	wantState(t, s, StateVerified)
}

func TestRestoringAnOlderSignedFileIsRollback(t *testing.T) {
	s, _ := newStore(t)
	v1 := mustSave(t, s, Default(), 0)
	old, _ := os.ReadFile(s.ConfigPath())
	tight := v1.Clone()
	tight.Mode = ModeStopped
	mustSave(t, s, tight, v1.Revision)
	if err := os.WriteFile(s.ConfigPath(), old, 0o600); err != nil {
		t.Fatal(err)
	}
	l := wantState(t, s, StateTampered)
	if !strings.Contains(l.Problem, "older") {
		t.Errorf("problem = %q, want a rollback explanation", l.Problem)
	}
}

func TestMissingKeyWithFileIsTampering(t *testing.T) {
	s, kr := newStore(t)
	mustSave(t, s, Default(), 0)
	if err := kr.Delete(KeyringService, accountSigningKey); err != nil {
		t.Fatal(err)
	}
	wantState(t, s, StateTampered)
}

func TestUnreachableKeychainWithFileIsUnverifiable(t *testing.T) {
	s, kr := newStore(t)
	c := Default()
	c.Mode = ModeStopped
	mustSave(t, s, c, 0)
	kr.Unavailable = errors.New("dbus: no such service")
	l := wantState(t, s, StateUnverifiable)
	if !l.State.FailsClosed() {
		t.Error("a config that cannot be verified must fail closed, or the kill switch could be bypassed")
	}
	if l.Unverified == nil || l.Unverified.Mode != ModeStopped {
		t.Error("unverified content should be available for display")
	}
}

func TestGarbageFileIsTampering(t *testing.T) {
	s, _ := newStore(t)
	mustSave(t, s, Default(), 0)
	if err := os.WriteFile(s.ConfigPath(), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	l := wantState(t, s, StateTampered)
	if l.Unverified != nil {
		t.Error("unparseable content cannot be shown")
	}
}

func TestSignedButInvalidPayloadIsRejected(t *testing.T) {
	cases := map[string]func(map[string]any){
		"human-only allow": func(p map[string]any) { p["tools"].(map[string]any)["intents.submit"] = "allow" },
		"unknown field":    func(p map[string]any) { p["extra"] = true },
		"bad mode":         func(p map[string]any) { p["mode"] = "yolo" },
		"bad version":      func(p map[string]any) { p["version"] = 99 },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			s, kr := newStore(t)
			saved := mustSave(t, s, Default(), 0)
			rec, _ := loadKeyRecord(kr)
			raw, _ := json.Marshal(saved)
			var p map[string]any
			_ = json.Unmarshal(raw, &p)
			mutate(p)
			payload, _ := json.Marshal(p)
			// Sign the mutated payload with the real key: only validation
			// can catch it.
			data, _ := json.Marshal(envelope{Format: envelopeFormat, Alg: envelopeAlg, Payload: payload,
				HMAC: hexMAC(rec.Key, payload)})
			_ = os.WriteFile(s.ConfigPath(), data, 0o600)
			wantState(t, s, StateTampered)
		})
	}
}

func TestConcurrentSaveIsAConflict(t *testing.T) {
	s, _ := newStore(t)
	base := mustSave(t, s, Default(), 0)
	a := base.Clone()
	a.Mode = ModeReadOnly
	mustSave(t, s, a, base.Revision)
	b := base.Clone()
	b.Mode = ModeStopped
	if _, err := s.Save(b, base.Revision); !errors.Is(err, ErrConflict) {
		t.Fatalf("second save from a stale revision: err = %v, want ErrConflict", err)
	}
}

func TestRecoverReplacesTamperedConfigWithNewKey(t *testing.T) {
	s, _ := newStore(t)
	saved := mustSave(t, s, Default(), 0)
	before := s.Load().KeyFingerprint
	_ = os.WriteFile(s.ConfigPath(), []byte("garbage"), 0o600)
	wantState(t, s, StateTampered)
	recovered, err := s.Recover(Default())
	if err != nil {
		t.Fatal(err)
	}
	if recovered.Revision <= saved.Revision {
		t.Errorf("recovered revision %d must exceed %d", recovered.Revision, saved.Revision)
	}
	l := wantState(t, s, StateVerified)
	if l.KeyFingerprint == before {
		t.Error("recovery must rotate the signing key")
	}
}

func TestSaveRejectsInvalidConfig(t *testing.T) {
	s, _ := newStore(t)
	c := Default()
	c.Tools["reports.create"] = tools.Allow
	if _, err := s.Save(c, 0); err == nil {
		t.Fatal("saving human-only allow must fail")
	}
	if _, err := os.Stat(s.ConfigPath()); !errors.Is(err, os.ErrNotExist) {
		t.Error("a rejected save must not write a file")
	}
}

func TestFilesAreOwnerOnly(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits")
	}
	s, _ := newStore(t)
	mustSave(t, s, Default(), 0)
	for path, want := range map[string]os.FileMode{s.Dir: 0o700, s.ConfigPath(): 0o600} {
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := fi.Mode().Perm(); got != want {
			t.Errorf("%s mode = %04o, want %04o", path, got, want)
		}
		if ok, _, _ := CheckPrivate(path); !ok {
			t.Errorf("CheckPrivate(%s) = false", path)
		}
	}
	entries, _ := os.ReadDir(s.Dir)
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Errorf("temp file left behind: %s", e.Name())
		}
	}
}

func TestPrivateDirIsTightened(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits")
	}
	dir := filepath.Join(t.TempDir(), "loose")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := EnsurePrivateDir(dir); err != nil {
		t.Fatal(err)
	}
	if ok, detail, _ := CheckPrivate(dir); !ok {
		t.Errorf("existing directory was not tightened: %s", detail)
	}
}

func hexMAC(key, payload []byte) string {
	var compact bytes.Buffer
	_ = json.Compact(&compact, payload)
	const digits = "0123456789abcdef"
	sum := computeMAC(key, compact.Bytes())
	out := make([]byte, 0, len(sum)*2)
	for _, b := range sum {
		out = append(out, digits[b>>4], digits[b&0xf])
	}
	return string(out)
}

// Review finding: the config directory follows HOME / XDG_CONFIG_HOME, so an
// agent could point h1ctl at a copy of the signed config and a fresh audit
// log. The keychain record binds the key to one directory.
func TestRelocatedConfigDirectoryFailsClosed(t *testing.T) {
	s, kr := newStore(t)
	mustSave(t, s, Default(), 0)
	copyDir := Store{Dir: filepath.Join(t.TempDir(), "elsewhere", "h1ctl"), Keyring: kr}
	data, _ := os.ReadFile(s.ConfigPath())
	if err := os.MkdirAll(copyDir.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(copyDir.ConfigPath(), data, 0o600); err != nil {
		t.Fatal(err)
	}
	l := wantState(t, copyDir, StateTampered)
	if !strings.Contains(l.Problem, "config directory changed") {
		t.Errorf("problem = %q", l.Problem)
	}
	if _, err := copyDir.Save(Default(), l.Config.Revision); err == nil {
		t.Error("Save into another directory must refuse; recovery rebinds it")
	}
	if _, err := copyDir.Recover(Default()); err != nil {
		t.Fatal(err)
	}
	wantState(t, copyDir, StateVerified)
	wantState(t, s, StateTampered) // the old directory is no longer the trusted one
}

func TestBindOnFirstUse(t *testing.T) {
	s, kr := newStore(t)
	if err := s.Bind(); err != nil {
		t.Fatal(err)
	}
	wantState(t, s, StateFirstRun)
	other := Store{Dir: filepath.Join(t.TempDir(), "h1ctl"), Keyring: kr}
	wantState(t, other, StateTampered)
	if err := s.Bind(); err != nil {
		t.Fatal(err)
	}
	saved := mustSave(t, s, Default(), 0)
	if saved.Revision != 1 {
		t.Errorf("revision after the first save = %d, want 1", saved.Revision)
	}
	wantState(t, s, StateVerified)
}

// Review finding: a planted file with revision MaxUint64 made recovery wrap
// the counter to 0, after which deleting the file looked like a first run.
func TestRecoveryCannotBeSteeredByThePlantedRevision(t *testing.T) {
	s, _ := newStore(t)
	stopped := Default()
	stopped.Mode = ModeStopped
	mustSave(t, s, stopped, 0)
	planted := `{"format":"h1ctl-config","alg":"HMAC-SHA256","payload":{"revision":18446744073709551615},"hmac":"00"}`
	if err := os.WriteFile(s.ConfigPath(), []byte(planted), 0o600); err != nil {
		t.Fatal(err)
	}
	wantState(t, s, StateTampered)
	evil := stopped.Clone()
	evil.Revision = ^uint64(0)
	recovered, err := s.Recover(evil)
	if err != nil {
		t.Fatal(err)
	}
	if recovered.Revision != 2 {
		t.Errorf("recovered revision = %d, want 2 (the keychain's 1, plus one)", recovered.Revision)
	}
	if err := os.Remove(s.ConfigPath()); err != nil {
		t.Fatal(err)
	}
	l := wantState(t, s, StateTampered)
	if !strings.Contains(l.Problem, "deleted") {
		t.Errorf("deleting a recovered config must be tampering, got %q", l.Problem)
	}
}

func TestRevisionOverflowIsRefused(t *testing.T) {
	if _, err := nextRevision(^uint64(0)); err == nil {
		t.Fatal("nextRevision wrapped around")
	}
	if n, err := nextRevision(41); err != nil || n != 42 {
		t.Fatalf("nextRevision(41) = %d, %v", n, err)
	}
}
