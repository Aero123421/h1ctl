package sanitize

import (
	"slices"
	"unicode"
)

// span is an inclusive range of code points that String escapes.
type span struct {
	lo, hi rune
	// strictOnly spans are escaped at Strict but kept at Standard.
	strictOnly bool
}

// spans lists the escaped code points above the ASCII range, sorted and
// non-overlapping so escapes can binary-search them. C0 controls are handled
// by byte in classify; Unicode Cf and the per-plane noncharacters U+xFFFE and
// U+xFFFF are handled in escapes. Together with Cf, Strict covers every
// Default_Ignorable_Code_Point of Unicode 17 (DerivedCoreProperties.txt).
var spans = [...]span{
	{0x007F, 0x009F, false},    // DEL and C1 controls, including 8-bit CSI and OSC
	{0x00AD, 0x00AD, false},    // soft hyphen
	{0x034F, 0x034F, false},    // combining grapheme joiner
	{0x061C, 0x061C, false},    // Arabic letter mark (bidi)
	{0x115F, 0x1160, true},     // Hangul fillers
	{0x17B4, 0x17B5, true},     // Khmer inherent vowels (default ignorable)
	{0x180B, 0x180D, true},     // Mongolian free variation selectors
	{0x180E, 0x180E, false},    // Mongolian vowel separator
	{0x180F, 0x180F, true},     // Mongolian free variation selector four
	{0x200B, 0x200F, false},    // zero-width space, joiners, directional marks
	{0x2028, 0x2029, true},     // line and paragraph separators
	{0x202A, 0x202E, false},    // bidi embeddings and overrides
	{0x2060, 0x206F, false},    // word joiner, invisible operators, bidi isolates
	{0x2800, 0x2800, true},     // braille pattern blank
	{0x3164, 0x3164, true},     // Hangul filler
	{0xE000, 0xF8FF, true},     // private use area
	{0xFDD0, 0xFDEF, true},     // noncharacters
	{0xFE00, 0xFE0F, true},     // variation selectors
	{0xFEFF, 0xFEFF, false},    // zero-width no-break space (BOM)
	{0xFFA0, 0xFFA0, true},     // halfwidth Hangul filler
	{0xFFF0, 0xFFF8, true},     // unassigned specials (default ignorable)
	{0xFFFC, 0xFFFC, true},     // object replacement character
	{0xE0000, 0xE007F, false},  // Unicode tags, used to smuggle invisible ASCII
	{0xE0080, 0xE0FFF, true},   // variation selectors supplement, unassigned tag-plane points
	{0xF0000, 0xFFFFD, true},   // supplementary private use area A
	{0x100000, 0x10FFFD, true}, // supplementary private use area B
}

// escapes reports whether r (not a C0 control or invalid byte) must be escaped.
func escapes(r rune, strict bool) bool {
	i, found := slices.BinarySearchFunc(spans[:], r, func(s span, r rune) int {
		switch {
		case s.hi < r:
			return -1
		case s.lo > r:
			return 1
		}
		return 0
	})
	if found {
		return strict || !spans[i].strictOnly
	}
	return strict && (r&0xFFFE == 0xFFFE || unicode.Is(unicode.Cf, r))
}
