package sanitize

import (
	"strings"
	"testing"
)

func TestStringFieldOffset(t *testing.T) {
	// Short strings (<= MaxFieldLength) stay untouched so IDs and handles are
	// never wiped out by --field-offset.
	short, cut := String("13011", Options{Level: Strict, MaxFieldLength: 10, FieldOffset: 10})
	if short != "13011" || cut {
		t.Fatalf("short field = %q, cut=%v, want unchanged", short, cut)
	}

	// Long ASCII string sliced cleanly across 3 windows with exact next offset.
	long := strings.Repeat("a", 10) + strings.Repeat("b", 10) + strings.Repeat("c", 5)
	s0, cut0 := String(long, Options{Level: Strict, MaxFieldLength: 10, FieldOffset: 0})
	if !cut0 || s0 != strings.Repeat("a", 10)+" [...truncated 15 chars]" {
		t.Fatalf("offset 0 = %q cut=%v", s0, cut0)
	}
	s1, cut1 := String(long, Options{Level: Strict, MaxFieldLength: 10, FieldOffset: 10})
	if !cut1 || s1 != "[...from offset 10] "+strings.Repeat("b", 10)+" [...truncated 5 chars; next --field-offset 20]" {
		t.Fatalf("offset 10 = %q cut=%v", s1, cut1)
	}
	s2, cut2 := String(long, Options{Level: Strict, MaxFieldLength: 10, FieldOffset: 20})
	if cut2 || s2 != "[...from offset 20] "+strings.Repeat("c", 5) {
		t.Fatalf("offset 20 = %q cut=%v", s2, cut2)
	}
	s3, cut3 := String(long, Options{Level: Strict, MaxFieldLength: 10, FieldOffset: 30})
	if cut3 || s3 != "[...offset 30 past end of 25-char field]" {
		t.Fatalf("offset 30 = %q cut=%v", s3, cut3)
	}

	// Escape token straddling boundaries reports true actualStart & exact next
	// --field-offset so sequential slicing never drops characters or escapes.
	withEsc := "1234\x1ba\xffXYZ" // escaped: "1234\u{001B}a\x{FF}XYZ" (4 + 8 + 1 + 6 + 3 = 22)
	c0, cut := String(withEsc, Options{Level: Strict, MaxFieldLength: 10, FieldOffset: 0})
	if !cut || c0 != "1234 [...truncated 6 chars]" {
		t.Fatalf("esc chunk 0 = %q cut=%v", c0, cut)
	}
	c1, cut := String(withEsc, Options{Level: Strict, MaxFieldLength: 10, FieldOffset: 10})
	want1 := `[...from offset 4] \u{001B}a [...truncated 4 chars; next --field-offset 13]`
	if !cut || c1 != want1 {
		t.Fatalf("esc chunk 1 = %q cut=%v, want %q", c1, cut, want1)
	}
	c2, cut := String(withEsc, Options{Level: Strict, MaxFieldLength: 10, FieldOffset: 13})
	want2 := `[...from offset 13] \x{FF}XYZ`
	if cut || c2 != want2 {
		t.Fatalf("esc chunk 2 = %q cut=%v, want %q", c2, cut, want2)
	}

	// Empty slice when limit < maxEscape does not emit a double space.
	emptyBody, cut := String("aaaaa\x1b", Options{Level: Strict, MaxFieldLength: 5, FieldOffset: 5})
	if !cut || strings.Contains(emptyBody, "  ") {
		t.Fatalf("small limit empty slice = %q cut=%v", emptyBody, cut)
	}
}

func TestValueFieldOffsetKeepsKeysAndShortFields(t *testing.T) {
	in := map[string]any{
		"id":     "99",
		"policy": strings.Repeat("x", 10) + "TAIL",
	}
	out := Value(in, Options{Level: Strict, MaxFieldLength: 10, FieldOffset: 10}).(map[string]any)
	if out["id"] != "99" {
		t.Errorf("id = %v, want 99", out["id"])
	}
	if out["policy"] != "[...from offset 10] TAIL" {
		t.Errorf("policy = %v", out["policy"])
	}
	if HasTruncated(out) {
		t.Error("HasTruncated = true after reading final slice, want false")
	}
}
