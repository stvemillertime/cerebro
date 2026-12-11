package cli

import (
	"strings"
	"testing"
)

// The commands of the code review of 2026-12-07, group 4: a string with characters
// outside ASCII. The input is UTF-8; a step that works on characters has to see é as
// U+00E9, not as the bytes c3 a9.

func wantPattern(t *testing.T, r report, suffix, want string) {
	t.Helper()
	if got := r.pattern(suffix); got != want {
		t.Errorf("%s:\n got  %s\n want %s\n (patterns: %s)", suffix, got, want, r.ids())
	}
}

// B1, the command of the report.
func TestNonASCIITextIsReadAsCharacters(t *testing.T) {
	r := genJSON(t, "café", "utf16le,lenprefix(form=bstr),uesc,vbachr(fn=ChrW)")
	wantPattern(t, r, "_utf16le", "{ 63 00 61 00 66 00 e9 00 }")
	wantPattern(t, r, "_lenprefix_bstr", "{ 08 00 00 00 63 00 61 00 66 00 e9 00 00 00 }")
	wantPattern(t, r, "_uesc", `"\\u0063\\u0061\\u0066\\u00e9"`)
	wantPattern(t, r, "_vbachr_ChrW", `"ChrW(99) & ChrW(97) & ChrW(102) & ChrW(233)"`)
}

func TestNonASCIICharacterSteps(t *testing.T) {
	for _, c := range []struct{ in, pipeline, suffix, want string }{
		{"café", "utf16be | base64x(mode=whole)", "_whole", `"AGMAYQBmAOk="`},
		{"café", "utf32le", "_utf32le", "{ 63 00 00 00 61 00 00 00 66 00 00 00 e9 00 00 00 }"},
		{"café", "utf32be", "_utf32be", "{ 00 00 00 63 00 00 00 61 00 00 00 66 00 00 00 e9 }"},
		// The #US heap: the length 2n+1 for n characters, and the flag is 1 for a character with a high byte.
		{"café", "lenprefix(form=dotnetus)", "_dotnetus", "{ 09 63 00 61 00 66 00 e9 00 00 }"},
		{"Ωmega", "lenprefix(form=dotnetus)", "_dotnetus", "{ 0b a9 03 6d 00 65 00 67 00 61 00 01 }"},
		{"café", "percentu", "_percentu", `"%u0063%u0061%u0066%u00E9"`},
		{"café", "htmlent", "_htmlent", `"&#99;&#97;&#102;&#233;"`},
		{"café", "htmlent(radix=hex)", "_hex", `"&#x63;&#x61;&#x66;&#xe9;"`},
		{"café", "fromcharcode", "_fromcharcode", `"String.fromCharCode(99,97,102,233"`},
		{"café", "pschar", "_pschar", `"[char]99+[char]97+[char]102+[char]233"`},
		{"café", "vbachr", "_vbachr", `"Chr(99) & Chr(97) & Chr(102) & Chr(233)"`},
		// PHP's chr() takes a byte and Python's a character: perl -e 'print join(".", map { "chr(".ord($_).")" } split //, "caf\xc3\xa9")'
		// and python3 -c "print('+'.join('chr(%d)' % ord(c) for c in 'café'))".
		{"café", "chr", "_chr", `"chr(99).chr(97).chr(102).chr(195).chr(169)"`},
		{"café", "chr(op=plus)", "_plus", `"chr(99)+chr(97)+chr(102)+chr(233)"`},
		{"aéb", "shquote", "_shquote", "{ 61 27 27 c3 a9 62 }"},
		{"café", "utf7", "_utf7", `"+AGMAYQBmAO"`},
		{"café", "utf7(mode=std)", "_std", `"caf+AOk"`},
		{"café", "ebcdic", "_ebcdic", "{ 83 81 86 51 }"},
		// A character between the pieces stays whole.
		{"café!", "caret", "_caret", "{ 63 5e 61 5e 66 5e c3 a9 5e 21 }"},
		{"café!", "backtick", "_backtick", "{ 63 61 66 60 c3 a9 60 21 }"}, // `a and `f are escapes, so no tick before a or f
		{"aéb", "split", "_split", "{ 61 22 2b 22 c3 a9 62 }"},
		// Past U+FFFF: a surrogate pair in UTF-16, one number as a code point.
		{"a😀", "utf16le", "_utf16le", "{ 61 00 3d d8 00 de }"},
		{"a😀", "utf32le", "_utf32le", "{ 61 00 00 00 00 f6 01 00 }"},
		{"a😀", "uesc", "_uesc", `"\\u0061\\ud83d\\ude00"`},
		{"a😀", "htmlent", "_htmlent", `"&#97;&#128512;"`},
		{"a😀", "lenprefix(form=bstr)", "_bstr", "{ 06 00 00 00 61 00 3d d8 00 de 00 00 }"},
	} {
		wantPattern(t, genJSON(t, c.in, c.pipeline), c.suffix, c.want)
	}
}

// Chr takes a byte of the ANSI code page, and which byte a character past U+00FF has
// there depends on the code page.
func TestChrRefusesWhatHasNoByte(t *testing.T) {
	r := genJSON(t, "Ωmega", "vbachr")
	if len(r.Patterns) != 0 {
		t.Errorf("patterns: %s", r.ids())
	}
	if n := r.notes("pipeline/apply"); len(n) != 1 || !strings.Contains(n[0], "ChrW") {
		t.Errorf("notes: %q", n)
	}
}

// A hash of the wide name is a hash of its UTF-16LE bytes.
func TestHashWideOfNonASCII(t *testing.T) {
	want := genJSONArgs(t, "hash(ror13)", "--hex", "630061006600e900", "--condition", "all").Patterns
	got := genJSONArgs(t, "hash(ror13,wide=true)", "-s", "café", "--condition", "all").Patterns
	if len(want) != 1 || len(got) != 1 || got[0].Rendered != want[0].Rendered {
		t.Errorf("got %v, want %v", got, want)
	}
}

// Bytes given with --hex are bytes, whatever they would read as.
func TestHexInputStaysBytes(t *testing.T) {
	r := genJSONArgs(t, "utf16le,uesc,wide", "--hex", "636166c3a9")
	wantPattern(t, r, "_utf16le", "{ 63 00 61 00 66 00 c3 00 a9 00 }")
	wantPattern(t, r, "_uesc", `"\\u0063\\u0061\\u0066\\u00c3\\u00a9"`)
	wantPattern(t, r, "_wide", `"caf\xc3\xa9" wide`)
	for _, d := range r.Diagnostics {
		if strings.HasPrefix(d.Code, "input/") || d.Code == "pipeline/bytes-as-characters" {
			t.Errorf("bytes given as hex need no remark: %s: %s", d.Code, d.Message)
		}
	}
}

// Text that is not UTF-8 (a word list saved in a code page) is taken byte by byte, each
// byte a character, and the run says so once for the input.
func TestInvalidUTF8IsBytesAndSaid(t *testing.T) {
	_, out, _ := run("caf\xe9\n", "gen", "-t", "utf16le,uesc", "--validate", "none", "--format", "json")
	r := parse(t, out)
	wantPattern(t, r, "_utf16le", "{ 63 00 61 00 66 00 e9 00 }")
	wantPattern(t, r, "_uesc", `"\\u0063\\u0061\\u0066\\u00e9"`)
	n := r.notes("input/not-utf8")
	if len(n) != 1 || !strings.HasPrefix(n[0], "warning: ") {
		t.Errorf("want one warning input/not-utf8, got %q", n)
	}
}

// One remark for an input with characters outside ASCII: how it is read, and that a
// program holding it in a code page has other bytes.
func TestNonASCIIInputIsRemarkedOnce(t *testing.T) {
	r := genJSON(t, "café", "utf16le,uesc,reverse")
	n := r.notes("input/non-ascii")
	if len(n) != 1 || !strings.HasPrefix(n[0], "info: ") || !strings.Contains(n[0], "UTF-8") || !strings.Contains(n[0], "--hex") {
		t.Errorf("want one note input/non-ascii, got %q", n)
	}
	if n := genJSON(t, "cafe", "utf16le").notes("input/non-ascii"); len(n) != 0 {
		t.Errorf("an ASCII input needs no remark: %q", n)
	}
}

// YARA-X's wide modifier puts a zero after every byte of the literal, which for é gives
// c3 00 a9 00: text no program holds. The pattern is the UTF-16LE text itself.
func TestWideModifierOnNonASCII(t *testing.T) {
	const wide = "63 00 61 00 66 00 e9 00"
	wantPattern(t, genJSON(t, "café", "wide"), "_wide", "{ "+wide+" }")
	wantPattern(t, genJSON(t, "café", "wide | xor(1-255)"), "_wide_xor", `"c\x00a\x00f\x00\xe9\x00" xor(1-255)`)
	wantPattern(t, genJSON(t, "café", "wide | base64"), "_wide_base64", `"c\x00a\x00f\x00\xe9\x00" base64`)
	wantPattern(t, genJSON(t, "café", "nocase | wide"), "_nocase_wide", `"c\x00a\x00f\x00\xe9\x00" nocase`)
	// A step that leaves the characters as characters does not hide them from wide.
	wantPattern(t, genJSON(t, "café", "rot13 | wide"), "_rot13_wide", "{ 70 00 6e 00 73 00 e9 00 }")
	// base64 | wide is the base64 text widened, and that text is ASCII.
	wantPattern(t, genJSON(t, "café", "base64 | wide"), "_base64_wide", `"caf\xc3\xa9" base64wide`)
	// An ASCII input keeps the modifier.
	wantPattern(t, genJSON(t, "cafe", "wide"), "_wide", `"cafe" wide`)
}

// ascii | wide is two texts for such an input, so two patterns.
func TestAsciiWideOnNonASCIIIsTwoPatterns(t *testing.T) {
	r := genJSON(t, "café", "ascii | wide")
	if len(r.Patterns) != 2 {
		t.Fatalf("patterns: %s", r.ids())
	}
	wantPattern(t, r, "_ascii_wide", "{ 63 61 66 c3 a9 }")
	wantPattern(t, r, "_ascii_wide_utf16", "{ 63 00 61 00 66 00 e9 00 }")
}

// fullword on the UTF-16LE bytes checks single bytes: the byte before the text is the
// zero half of the character before it, so only the end is checked.
func TestFullwordWideOnNonASCIIWarns(t *testing.T) {
	r := genJSON(t, "café", "fullword | wide")
	wantPattern(t, r, "_fullword_wide", `"c\x00a\x00f\x00\xe9\x00" fullword`)
	if n := r.notes("pipeline/wide-fullword"); len(n) != 1 || !strings.HasPrefix(n[0], "warning: ") {
		t.Errorf("want one warning pipeline/wide-fullword, got %q", n)
	}
}

// A step that moves or changes bytes leaves no characters behind: what follows takes the
// bytes one by one, and says so.
func TestBytesTakenAsCharactersIsSaid(t *testing.T) {
	r := genJSON(t, "café", "reverse | utf16le")
	wantPattern(t, r, "_reverse_utf16le", "{ a9 00 c3 00 66 00 61 00 63 00 }")
	if n := r.notes("pipeline/bytes-as-characters"); len(n) != 1 {
		t.Errorf("want one note pipeline/bytes-as-characters, got %q", n)
	}
	r = genJSON(t, "café", "reverse | wide")
	wantPattern(t, r, "_reverse_wide", `"\xa9\xc3fac" wide`)
	if n := r.notes("pipeline/bytes-as-characters"); len(n) != 1 {
		t.Errorf("want one note pipeline/bytes-as-characters, got %q", n)
	}
	// ASCII bytes are the same either way.
	if n := genJSON(t, "cafe", "reverse | utf16le | base64").notes("pipeline/bytes-as-characters"); len(n) != 0 {
		t.Errorf("notes: %q", n)
	}
}

// genJSONArgs runs one pipeline over the input the extra arguments give.
func genJSONArgs(t *testing.T, pipeline string, args ...string) report {
	t.Helper()
	_, out, _ := run("", append([]string{"gen", "-t", pipeline, "--validate", "none", "--format", "json"}, args...)...)
	return parse(t, out)
}
