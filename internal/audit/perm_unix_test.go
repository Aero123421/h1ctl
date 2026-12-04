//go:build !windows

package audit

import (
	"os"
	"path/filepath"
	"testing"
)

func TestFileAndDirectoryAreOwnerOnly(t *testing.T) {
	l := newLog(t)
	mustAppend(t, l, call("reports.get"))

	fi, err := os.Stat(l.Path)
	if err != nil {
		t.Fatal(err)
	}
	if got := fi.Mode().Perm(); got != 0o600 {
		t.Errorf("log file mode = %04o, want 0600", got)
	}
	di, err := os.Stat(filepath.Dir(l.Path))
	if err != nil {
		t.Fatal(err)
	}
	if got := di.Mode().Perm(); got != 0o700 {
		t.Errorf("log directory mode = %04o, want 0700", got)
	}
}

func TestLoosePermissionsAreTightened(t *testing.T) {
	l := newLog(t)
	mustAppend(t, l, call("reports.get"))
	dir := filepath.Dir(l.Path)
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(l.Path, 0o644); err != nil {
		t.Fatal(err)
	}

	mustAppend(t, l, call("reports.get"))
	for path, want := range map[string]os.FileMode{dir: 0o700, l.Path: 0o600} {
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := fi.Mode().Perm(); got != want {
			t.Errorf("%s mode = %04o, want %04o", path, got, want)
		}
	}
}
