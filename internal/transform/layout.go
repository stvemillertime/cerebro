package transform

import "fmt"

// Stored strings: the string as a file format or a runtime lays it out, with its length
// in front. The length ties the pattern to the whole string.

// varint is the base-128 length of Protocol Buffers and of .NET's BinaryWriter: 7 bits a
// byte, low group first, the top bit set on every byte but the last.
func varint(n int) []byte {
	var out []byte
	for n >= 0x80 {
		out = append(out, byte(n)|0x80)
		n >>= 7
	}
	return append(out, byte(n))
}

// usFlag is the final byte of a string in the #US heap of .NET metadata: 1 when a
// character has a non-zero high byte or is one of the listed low values (ECMA-335, II.24.2.4).
func usFlag(units []uint16) byte {
	for _, b := range units {
		if b > 0xff || (b >= 0x01 && b <= 0x08) || (b >= 0x0e && b <= 0x1f) || b == 0x27 || b == 0x2d || b == 0x7f {
			return 1
		}
	}
	return 0
}

func init() {
	tooLong := func(form string, max int) error {
		return SkipError(fmt.Sprintf("the %s form holds at most %d bytes, skipped", form, max))
	}
	register(&Transform{ID: "lenprefix", Family: "layout", Kind: Bytes, Label: "length-prefixed string", Align: AlignStart, MinLen: 1, CaseSensitive: true,
		Refs:      []string{refPascal},
		ValueRefs: map[string]string{"varint": refVarint, "bstr": refBSTR, "dotnetus": refECMA335, "javautf8": refJVMS},
		Desc: "The string with its length in front, as a format stores it. pascal: one length byte. u16le, u16be, u32le, u32be: the byte count as a 2- or 4-byte integer. " +
			"varint: the byte count in base 128 (Protocol Buffers, .NET BinaryWriter); for fewer than 128 bytes it is the pascal form. " +
			"bstr: a COM BSTR, the byte count as 4 bytes, the string as UTF-16LE, and 00 00. dotnetus: a string of the #US heap of .NET metadata, the compressed length 2n+1, UTF-16LE, and the final flag byte. " +
			"javautf8: a CONSTANT_Utf8 entry of a Java class file, 01, the length as 2 bytes big-endian, and the bytes. " +
			"The integer forms count the bytes they are given: put utf16le first for a byte count of wide text. For bstr and dotnetus:" + charsNote,
		Limits: "Matches only when the input is the whole stored string: the length in front is the length of the input, so a longer string that contains it has another length and does not match. The pattern does not check what follows, so text that merely starts with the input matches when the right length byte happens to stand before it.",
		Params: []ParamSpec{enum("form", "How the length is written", "pascal", "pascal", "u16le", "u16be", "u32le", "u32be", "varint", "bstr", "dotnetus", "javautf8")},
		Examples: []Example{{"lenprefix", "Hi!", "\x03Hi!"}, {"lenprefix(form=u16le)", "Hi!", "\x03\x00Hi!"}, {"lenprefix(form=u16be)", "Hi!", "\x00\x03Hi!"},
			{"lenprefix(form=u32le)", "Hi!", "\x03\x00\x00\x00Hi!"}, {"lenprefix(form=u32be)", "Hi!", "\x00\x00\x00\x03Hi!"}, {"lenprefix(form=varint)", "Hi!", "\x03Hi!"},
			{"lenprefix(form=bstr)", "Hi!", "\x06\x00\x00\x00H\x00i\x00!\x00\x00\x00"}, {"lenprefix(form=dotnetus)", "Hi!", "\x07H\x00i\x00!\x00\x00"}, {"lenprefix(form=javautf8)", "Hi!", "\x01\x00\x03Hi!"}},
		CharsIf: func(p Params) bool { return p.Str("form") == "bstr" || p.Str("form") == "dotnetus" },
		Chars: func(c Chars, p Params) ([]Variant, error) {
			in := c.Bytes()
			n := len(in)
			le := func(v, size int) []byte {
				b := make([]byte, size)
				for i := range b {
					b[i] = byte(v >> (8 * i))
				}
				return b
			}
			be := func(v, size int) []byte {
				b := le(v, size)
				for i, j := 0, size-1; i < j; i, j = i+1, j-1 {
					b[i], b[j] = b[j], b[i]
				}
				return b
			}
			form := p.Str("form")
			switch form {
			case "pascal":
				if n > 255 {
					return nil, tooLong(form, 255)
				}
				return one(append([]byte{byte(n)}, in...))
			case "u16le", "u16be", "javautf8":
				if n > 65535 {
					return nil, tooLong(form, 65535)
				}
				switch form {
				case "u16le":
					return one(append(le(n, 2), in...))
				case "u16be":
					return one(append(be(n, 2), in...))
				}
				for _, b := range in {
					if b == 0 || b >= 0xf0 {
						return nil, SkipError("a Java class file writes a zero byte and a character past U+FFFF in its own modified UTF-8, not as these bytes, skipped")
					}
				}
				return one(append(append([]byte{1}, be(n, 2)...), in...))
			case "u32le":
				return one(append(le(n, 4), in...))
			case "u32be":
				return one(append(be(n, 4), in...))
			case "varint":
				return one(append(varint(n), in...))
			case "bstr":
				units := c.Units()
				return one(append(append(le(2*len(units), 4), utf16Bytes(units, false)...), 0, 0))
			default: // dotnetus
				units := c.Units()
				size := 2*len(units) + 1
				var head []byte
				switch { // the compressed unsigned integer of ECMA-335, II.23.2
				case size < 0x80:
					head = []byte{byte(size)}
				case size < 0x4000:
					head = be(size|0x8000, 2)
				case size < 0x20000000:
					head = be(size|0xc0000000, 4)
				default:
					return nil, tooLong(form, 0x1fffffff/2)
				}
				return one(append(append(head, utf16Bytes(units, false)...), usFlag(units)))
			}
		}})
}

const (
	refPascal  = "https://en.wikipedia.org/wiki/String_(computer_science)#Length-prefixed"
	refVarint  = "https://protobuf.dev/programming-guides/encoding/"
	refBSTR    = "https://learn.microsoft.com/en-us/previous-versions/windows/desktop/automat/bstr"
	refECMA335 = "https://www.ecma-international.org/wp-content/uploads/ECMA-335_6th_edition_june_2012.pdf"
	refJVMS    = "https://docs.oracle.com/javase/specs/jvms/se21/html/jvms-4.html#jvms-4.4.7"
)
