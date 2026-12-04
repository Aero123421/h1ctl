//go:build windows

package config

import (
	"errors"
	"fmt"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

// EnsurePrivateDir creates dir (and parents) and replaces its ACL with one
// that grants access to the current user only, inherited by new children.
func EnsurePrivateDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return setOwnerOnlyACL(dir, windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT)
}

// RestrictFile replaces path's ACL with one that grants access to the
// current user only.
func RestrictFile(path string) error { return setOwnerOnlyACL(path, windows.NO_INHERITANCE) }

// CheckPrivate reports whether only the current user can access path. The
// DACL must be protected from inheritance, and every entry that grants
// access must name the current user; entries that deny access are fine.
func CheckPrivate(path string) (bool, string, error) {
	if _, err := os.Stat(path); err != nil {
		return false, "", err
	}
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return false, "", err
	}
	if sd == nil {
		return false, "no security descriptor: everyone has full access", nil
	}
	control, _, err := sd.Control()
	if err != nil {
		return false, "", err
	}
	if control&windows.SE_DACL_PROTECTED == 0 {
		return false, "the ACL inherits entries from the parent directory", nil
	}
	dacl, _, err := sd.DACL()
	switch {
	case errors.Is(err, windows.ERROR_OBJECT_NOT_FOUND):
		return false, "no DACL: everyone has full access", nil
	case err != nil:
		return false, "", err
	case dacl == nil:
		return false, "a NULL DACL: everyone has full access", nil
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return false, "", err
	}
	for i := range uint32(dacl.AceCount) {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return false, "", err
		}
		switch ace.Header.AceType {
		case windows.ACCESS_DENIED_ACE_TYPE:
		case windows.ACCESS_ALLOWED_ACE_TYPE:
			// Only this ACE type is known to hold its SID at SidStart.
			if sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart)); !sid.Equals(user.User.Sid) {
				return false, "the ACL also grants access to " + sid.String(), nil
			}
		default:
			return false, fmt.Sprintf("the ACL has an entry of type %d that doctor cannot check", ace.Header.AceType), nil
		}
	}
	return true, "the ACL grants access to the current user only", nil
}

// setOwnerOnlyACL installs a protected DACL (no inherited entries) granting
// full control to the current user and nobody else.
func setOwnerOnlyACL(path string, inheritance uint32) error {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	acl, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{{
		AccessPermissions: windows.GENERIC_ALL,
		AccessMode:        windows.GRANT_ACCESS,
		Inheritance:       inheritance,
		Trustee: windows.TRUSTEE{
			TrusteeForm:  windows.TRUSTEE_IS_SID,
			TrusteeType:  windows.TRUSTEE_IS_USER,
			TrusteeValue: windows.TrusteeValueFromSID(user.User.Sid),
		},
	}}, nil)
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, acl, nil)
}

// syncDir is a no-op: Windows cannot fsync a directory handle, and
// MoveFileEx (used by os.Rename) is already durable enough for our needs.
func syncDir(string) error { return nil }
