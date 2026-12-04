package sanitize

import (
	"fmt"
	"unicode"
)

// The sets below are transcribed from SPEC section 6 independently of the
// production tables, so the tests check the requirement and not the code.

type runeRange struct{ lo, hi rune }

// standardRanges are escaped at both levels (C0 handled in oracleEscapes).
var standardRanges = []runeRange{
	{0x007F, 0x007F}, // DEL
	{0x0080, 0x009F}, // C1 controls
	{0xE0000, 0xE007F},
	{0x200B, 0x200F},
	{0x2060, 0x206F},
	{0xFEFF, 0xFEFF},
	{0x00AD, 0x00AD},
	{0x034F, 0x034F},
	{0x180E, 0x180E},
	{0x061C, 0x061C},
	{0x202A, 0x202E},
	{0x2066, 0x2069},
}

// strictRanges are escaped additionally at Strict.
var strictRanges = []runeRange{
	{0x2028, 0x2029},
	{0xFE00, 0xFE0F},
	{0xE0100, 0xE01EF},
	{0x180B, 0x180D},
	{0x180F, 0x180F},
	{0xE000, 0xF8FF},
	{0xF0000, 0xFFFFD},
	{0x100000, 0x10FFFD},
	{0xFDD0, 0xFDEF},
	{0x115F, 0x115F},
	{0x1160, 0x1160},
	{0x3164, 0x3164},
	{0xFFA0, 0xFFA0},
	{0x2800, 0x2800},
	{0xFFFC, 0xFFFC},
}

// defaultIgnorable is Default_Ignorable_Code_Point as published in Unicode
// 17.0.0 DerivedCoreProperties.txt (Go's unicode.Version), one entry per line
// of that file. Strict must escape every one of these 4174 code points.
var defaultIgnorable = []runeRange{
	{0x00AD, 0x00AD}, {0x034F, 0x034F}, {0x061C, 0x061C}, {0x115F, 0x1160},
	{0x17B4, 0x17B5}, {0x180B, 0x180D}, {0x180E, 0x180E}, {0x180F, 0x180F},
	{0x200B, 0x200F}, {0x202A, 0x202E}, {0x2060, 0x2064}, {0x2065, 0x2065},
	{0x2066, 0x206F}, {0x3164, 0x3164}, {0xFE00, 0xFE0F}, {0xFEFF, 0xFEFF},
	{0xFFA0, 0xFFA0}, {0xFFF0, 0xFFF8}, {0x1BCA0, 0x1BCA3}, {0x1D173, 0x1D17A},
	{0xE0000, 0xE0000}, {0xE0001, 0xE0001}, {0xE0002, 0xE001F}, {0xE0020, 0xE007F},
	{0xE0080, 0xE00FF}, {0xE0100, 0xE01EF}, {0xE01F0, 0xE0FFF},
}

func inRanges(r rune, rs []runeRange) bool {
	for _, x := range rs {
		if r >= x.lo && r <= x.hi {
			return true
		}
	}
	return false
}

// oracleEscapes reports whether a lone r must not appear in output at level.
// A lone CR counts as escaped; CRLF is covered by dedicated tests.
func oracleEscapes(r rune, level Level) bool {
	if r < 0x20 {
		return r != '\t' && r != '\n'
	}
	if inRanges(r, standardRanges) {
		return true
	}
	if level != Strict {
		return false
	}
	return inRanges(r, strictRanges) || inRanges(r, defaultIgnorable) || unicode.Is(unicode.Cf, r) || r&0xFFFF >= 0xFFFE
}

// oracleEscapesLine is oracleEscapes for SingleLine output, which may not
// contain tab or line feed either.
func oracleEscapesLine(r rune, level Level) bool {
	return r == '\t' || r == '\n' || oracleEscapes(r, level)
}

func oracleEscape(r rune) string { return fmt.Sprintf(`\u{%04X}`, r) }
