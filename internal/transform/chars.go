package transform

import (
	"unicode/utf16"
	"unicode/utf8"
)

// Chars is a string as a step that works on characters sees it. Text given as UTF-8 is
// its code points: é is U+00E9, whatever bytes it came in as. Bytes that are not text
// (given with --hex, not valid UTF-8, or already changed by a step before) are one
// character a byte, as a conversion from a single-byte code page reads them.
type Chars struct {
	points []rune
	raw    [][]byte // the bytes each character came in as
}

// charsNote ends the description of a step that works on characters.
const charsNote = " Text outside ASCII is read as UTF-8 and written by its characters (é is U+00E9); bytes given with --hex, bytes that are not UTF-8 and the output of a step that changes bytes are taken one byte a character."

// TextChars reads valid UTF-8 as its characters.
func TextChars(in []byte) Chars {
	var c Chars
	for i := 0; i < len(in); {
		r, n := utf8.DecodeRune(in[i:])
		c.points = append(c.points, r)
		c.raw = append(c.raw, in[i:i+n])
		i += n
	}
	return c
}

// ByteChars reads every byte as one character.
func ByteChars(in []byte) Chars {
	c := Chars{points: make([]rune, len(in)), raw: make([][]byte, len(in))}
	for i, b := range in {
		c.points[i], c.raw[i] = rune(b), in[i:i+1]
	}
	return c
}

// Len is the number of characters.
func (c Chars) Len() int { return len(c.points) }

// Points returns the code points.
func (c Chars) Points() []rune { return c.points }

// Units returns the UTF-16 code units: a character past U+FFFF is two of them.
func (c Chars) Units() []uint16 { return utf16.Encode(c.points) }

// Raw returns the bytes characters i up to j came in as.
func (c Chars) Raw(i, j int) []byte {
	var out []byte
	for _, r := range c.raw[i:j] {
		out = append(out, r...)
	}
	return out
}

// Bytes returns the bytes the string came in as.
func (c Chars) Bytes() []byte { return c.Raw(0, len(c.raw)) }

// utf16Bytes writes code units as bytes, the low byte first or the high byte first.
func utf16Bytes(units []uint16, big bool) []byte {
	out := make([]byte, 0, 2*len(units)+3)
	for _, u := range units {
		if big {
			out = append(out, byte(u>>8), byte(u))
		} else {
			out = append(out, byte(u), byte(u>>8))
		}
	}
	return out
}

// utf32Bytes writes code points as four bytes each.
func utf32Bytes(points []rune, big bool) []byte {
	out := make([]byte, 0, 4*len(points))
	for _, r := range points {
		if big {
			out = append(out, byte(r>>24), byte(r>>16), byte(r>>8), byte(r))
		} else {
			out = append(out, byte(r), byte(r>>8), byte(r>>16), byte(r>>24))
		}
	}
	return out
}

// eachUnit maps every UTF-16 code unit to text and joins the pieces.
func eachUnit(c Chars, sep string, f func(v int) string) []byte {
	return eachOf(c.Units(), sep, f)
}

func eachOf[T ~uint16 | ~int32](vs []T, sep string, f func(v int) string) []byte {
	var out []byte
	for i, v := range vs {
		if i > 0 {
			out = append(out, sep...)
		}
		out = append(out, f(int(v))...)
	}
	return out
}

// CharLevel reports whether the step, with these parameters, works on characters: its
// output for text outside ASCII depends on which characters the bytes are.
func (t *Transform) CharLevel(p Params) bool {
	return t.Chars != nil && (t.CharsIf == nil || t.CharsIf(p))
}

// ApplyText is Apply for an input that is text in UTF-8: a step that works on characters
// gets the characters. Any other step, and any input that is not valid UTF-8, goes
// through Apply.
func (t *Transform) ApplyText(in []byte, p Params) ([]Variant, error) {
	if t.CharLevel(p) && utf8.Valid(in) {
		return t.Chars(TextChars(in), p)
	}
	return t.Apply(in, p)
}

// NonASCII reports whether b has a byte outside ASCII.
func NonASCII(b []byte) bool {
	for _, c := range b {
		if c >= 0x80 {
			return true
		}
	}
	return false
}

// UTF16LE is text as UTF-16LE.
func UTF16LE(text []byte) []byte { return utf16Bytes(TextChars(text).Units(), false) }
