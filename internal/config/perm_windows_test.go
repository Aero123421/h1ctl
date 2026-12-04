//go:build windows

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func explicitAccess(mode windows.ACCESS_MODE, mask windows.ACCESS_MASK, sid *windows.SID) windows.EXPLICIT_ACCESS {
	return windows.EXPLICIT_ACCESS{
		AccessPermissions: mask,
		AccessMode:        mode,
		Inheritance:       windows.NO_INHERITANCE,
		Trustee: windows.TRUSTEE{
			TrusteeForm:  windows.TRUSTEE_IS_SID,
			TrusteeType:  windows.TRUSTEE_IS_UNKNOWN,
			TrusteeValue: windows.TrusteeValueFromSID(sid),
		},
	}
}

// setDACL gives path a protected DACL built from entries; no entries
// installs a NULL DACL.
func setDACL(t *testing.T, path string, entries ...windows.EXPLICIT_ACCESS) {
	t.Helper()
	var acl *windows.ACL
	if len(entries) > 0 {
		var err error
		if acl, err = windows.ACLFromEntries(entries, nil); err != nil {
			t.Fatal(err)
		}
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil); err != nil {
		t.Fatal(err)
	}
}

// Review finding M15: CheckPrivate on Windows only checked that the file
// existed, so doctor called every ACL owner-only.
func TestCheckPrivateReadsTheDACL(t *testing.T) {
	path := filepath.Join(t.TempDir(), "probe")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	me := user.User.Sid
	everyone, err := windows.CreateWellKnownSid(windows.WinWorldSid)
	if err != nil {
		t.Fatal(err)
	}
	// Not a group this process belongs to, so denying it leaves the test's
	// own access alone.
	guests, err := windows.CreateWellKnownSid(windows.WinBuiltinGuestsSid)
	if err != nil {
		t.Fatal(err)
	}
	check := func(what string, wantPrivate bool, wantDetail string) {
		t.Helper()
		ok, detail, err := CheckPrivate(path)
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if ok != wantPrivate || !strings.Contains(detail, wantDetail) {
			t.Errorf("%s: CheckPrivate = %v (%s), want %v (%s)", what, ok, detail, wantPrivate, wantDetail)
		}
	}

	check("a new file with the temp directory's inherited ACL", false, "")
	if err := RestrictFile(path); err != nil {
		t.Fatal(err)
	}
	check("after RestrictFile", true, "current user only")
	setDACL(t, path,
		explicitAccess(windows.GRANT_ACCESS, windows.GENERIC_ALL, me),
		explicitAccess(windows.DENY_ACCESS, windows.GENERIC_WRITE, guests))
	check("an extra entry denying Guests", true, "current user only")
	setDACL(t, path,
		explicitAccess(windows.GRANT_ACCESS, windows.GENERIC_ALL, me),
		explicitAccess(windows.GRANT_ACCESS, windows.GENERIC_READ, everyone))
	check("an extra entry granting Everyone read access", false, everyone.String())
	setDACL(t, path)
	check("a NULL DACL", false, "")
}
