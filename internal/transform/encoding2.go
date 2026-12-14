package transform

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/stvemillertime/cerebro/internal/ir"
)

const (
	b45Alphabet = digits + upper + " $%*+-./:"
	b91Alphabet = upper + lower + digits + "!#$%&()*+,./:;<=>?@[]^_`{|}~\""
)

// b45 encodes pairs of bytes as three characters, lowest digit first, and a last single
// byte as two (RFC 9285).
func b45(in []byte) []byte {
	var out []byte
	for i := 0; i < len(in); i += 2 {
		if i+1 == len(in) {
			out = append(out, b45Alphabet[in[i]%45], b45Alphabet[in[i]/45])
			break
		}
		n := int(in[i])<<8 | int(in[i+1])
		out = append(out, b45Alphabet[n%45], b45Alphabet[n/45%45], b45Alphabet[n/2025])
	}
	return out
}

// b91 is basE91: 13 or 14 bits at a time become two characters. With flush false the
// characters for the bits left over at the end are not written.
func b91(in []byte, flush bool) []byte {
	var out []byte
	acc, n := 0, 0
	for _, c := range in {
		acc |= int(c) << n
		n += 8
		if n > 13 {
			v := acc & 8191
			if v > 88 {
				acc >>= 13
				n -= 13
			} else {
				v = acc & 16383
				acc >>= 14
				n -= 14
			}
			out = append(out, b91Alphabet[v%91], b91Alphabet[v/91])
		}
	}
	if flush && n > 0 {
		out = append(out, b91Alphabet[acc%91])
		if n > 7 || acc > 90 {
			out = append(out, b91Alphabet[acc/91])
		}
	}
	return out
}

// uuLines writes the uuencode line format: a length character, the encoded bytes, a
// newline, 45 bytes to a line.
func uuLines(in []byte, alphabet string) []byte {
	var out []byte
	for i := 0; i < len(in); i += 45 {
		chunk := in[i:min(i+45, len(in))]
		out = append(out, alphabet[len(chunk)])
		out = append(out, bitChars(chunk, 6, alphabet, 0, (len(chunk)+2)/3*4)...)
		out = append(out, '\n')
	}
	return out
}

// utf7Direct are the characters UTF-7 leaves as they are (RFC 2152 set D, and space).
const utf7Direct = upper + lower + digits + "'(),-./:? "

// utf7Optional are the characters RFC 2152 lets an encoder leave as they are or shift
// (set O), with the line breaks and tab: Python and Perl leave them, iconv shifts them.
const utf7Optional = "!\"#$%&*;<=>@[]^_`{|}\t\r\n"

// utf7Text writes the string in UTF-7 as one encoder does: every character of direct as
// it is, the rest in base64 runs. closeAll ends every run with -; without it a run is
// ended only before a character that would otherwise be read as part of it, a base64
// character or a -, and not at the end of the string, where what follows is not known.
func utf7Text(in []uint16, direct string, closeAll bool) []byte {
	var out []byte
	var run []uint16
	flush := func(next uint16, more bool) {
		if len(run) == 0 {
			return
		}
		out = append(append(out, '+'), utf7Run(run)...)
		if closeAll || (more && (next == '-' || next < 0x80 && strings.IndexByte(ir.StdBase64, byte(next)) >= 0)) {
			out = append(out, '-')
		}
		run = nil
	}
	for _, c := range in {
		switch {
		case c == '+':
			flush(c, true)
			out = append(out, "+-"...)
		case c < 0x80 && strings.IndexByte(direct, byte(c)) >= 0:
			flush(c, true)
			out = append(out, byte(c))
		default:
			run = append(run, c)
		}
	}
	flush(0, false)
	return out
}

// utf7Std lists the forms of the string in UTF-7 that differ between encoders, each with
// the encoders that write it. A form that holds another one whole is left out: the
// shorter pattern finds it.
func utf7Std(units []uint16, in []byte) []Variant {
	forms := []struct {
		name, who string
		text      []byte
	}{
		{"iconv", "iconv", utf7Text(units, utf7Direct, false)},
		{"python", "Python", utf7Text(units, utf7Direct+utf7Optional, false)},
		{"perl", "Perl's Encode", utf7Text(units, utf7Direct+utf7Optional, true)},
		{"closed", "an encoder that shifts all punctuation and ends every run with -", utf7Text(units, utf7Direct, true)},
	}
	type kept struct {
		name string
		who  []string
		text []byte
	}
	var keep []*kept
	for _, f := range forms {
		var in0 *kept
		for _, k := range keep {
			// The string itself is no pattern, so it stands in for no other form.
			if bytes.Equal(k.text, f.text) || (bytes.Contains(f.text, k.text) && !bytes.Equal(k.text, in)) {
				in0 = k
				break
			}
		}
		if in0 != nil {
			in0.who = append(in0.who, f.who)
			continue
		}
		for _, k := range keep { // a later form can be the shorter one
			if bytes.Contains(k.text, f.text) && !bytes.Equal(f.text, in) {
				k.text, k.who = f.text, append(k.who, f.who)
				in0 = k
				break
			}
		}
		if in0 == nil {
			keep = append(keep, &kept{f.name, []string{f.who}, f.text})
		}
	}
	out := make([]Variant, len(keep))
	for i, k := range keep {
		who := k.who[0]
		if n := len(k.who); n > 1 {
			who = strings.Join(k.who[:n-1], ", ") + " and " + k.who[n-1]
		}
		out[i] = Variant{Bytes: k.text, Limit: "only at the start of the encoded data; the form written by " + who}
		if len(keep) > 1 {
			out[i].Name = k.name
		}
	}
	return out
}

func utf7Run(run []uint16) []byte {
	return bitChars(utf16Bytes(run, true), 6, ir.StdBase64, 0, (16*len(run)+5)/6)
}

func decodeTable(h string) []byte {
	b, err := hex.DecodeString(h)
	if err != nil || len(b) != 256 {
		panic("bad table")
	}
	return b
}

// Latin-1 to EBCDIC, from the cp037 and cp500 codecs of Python 3's standard library.
var ebcdicTables = map[string][]byte{
	"037": decodeTable("00010203372d2e2f1605250b0c0d0e0f101112133c3d322618193f271c1d1e1f405a7f7b5b6c507d4d5d5c4e6b604b61f0f1f2f3f4f5f6f7f8f97a5e4c7e6e6f7cc1c2c3c4c5c6c7c8c9d1d2d3d4d5d6d7d8d9e2e3e4e5e6e7e8e9bae0bbb06d79818283848586878889919293949596979899a2a3a4a5a6a7a8a9c04fd0a107202122232415061728292a2b2c090a1b30311a333435360838393a3b04143eff41aa4ab19fb26ab5bdb49a8a5fcaafbc908feafabea0b6b39dda9b8bb7b8b9ab6465626663679e687471727378757677ac69edeeebefecbf80fdfefbfcadae594445424643479c4854515253585556578c49cdcecbcfcce170dddedbdc8d8edf"),
	"500": decodeTable("00010203372d2e2f1605250b0c0d0e0f101112133c3d322618193f271c1d1e1f404f7f7b5b6c507d4d5d5c4e6b604b61f0f1f2f3f4f5f6f7f8f97a5e4c7e6e6f7cc1c2c3c4c5c6c7c8c9d1d2d3d4d5d6d7d8d9e2e3e4e5e6e7e8e94ae05a5f6d79818283848586878889919293949596979899a2a3a4a5a6a7a8a9c0bbd0a107202122232415061728292a2b2c090a1b30311a333435360838393a3b04143eff41aab0b19fb26ab5bdb49a8abacaafbc908feafabea0b6b39dda9b8bb7b8b9ab6465626663679e687471727378757677ac69edeeebefecbf80fdfefbfcadae594445424643479c4854515253585556578c49cdcecbcfcce170dddedbdc8d8edf"),
}

func init() {
	bn := func(t *Transform) *Transform { t.Family, t.Kind, t.CaseSensitive = "basen", Bytes, true; return t }
	whole := func(what string) string {
		return what + " of the whole value, read as one big number; each leading zero byte becomes the zero digit. It has no fixed alignment, so this only matches when the string is the entire encoded value."
	}
	register(
		bn(&Transform{ID: "base62", Label: "base62 (0-9A-Za-z)", Align: AlignStart, Desc: whole("Base62"),
			Refs:     []string{"https://en.wikipedia.org/wiki/Base62"},
			Examples: []Example{{"base62", "Hi", "4oz"}, {"base62", "hello world", "AAwf93rvy4aWQVw"}},
			Apply:    func(in []byte, _ Params) ([]Variant, error) { return one(baseX(in, digits+upper+lower)) }}),
		&Transform{ID: "base36", Family: "basen", Kind: Bytes, Rewrites: true, Label: "base36 (0-9a-z)", Align: AlignStart, Desc: whole("Base36") + " Add nocase to match capitals too.",
			Refs:     []string{"https://en.wikipedia.org/wiki/Base36"},
			Examples: []Example{{"base36", "Hi", "eax"}, {"base36", "hello world", "fuvrsivvnfrbjwajo"}},
			Apply:    func(in []byte, _ Params) ([]Variant, error) { return one(baseX(in, digits+lower)) }},
		bn(&Transform{ID: "base45", Label: "base45 (RFC 9285, 2 offsets)", Refs: []string{"https://www.rfc-editor.org/rfc/rfc9285"},
			Desc:     "Base45, the encoding of QR-code payloads: two bytes become three characters. One pattern for each of the two alignments, keeping only whole pairs.",
			Params:   []ParamSpec{enum("mode", "offsets: one pattern per alignment (2), matches inside longer encoded data. whole: the value encoded on its own", "offsets", "offsets", "whole")},
			MinLen:   2,
			Examples: []Example{{"base45(mode=whole)", "AB", "BB8"}, {"base45(mode=whole)", "Hello!!", "%69 VD92EX0"}, {"base45(mode=whole)", "base-45", "UJCLQE7W581"}, {"base45", "Hello!!", "%69 VD92E"}},
			Apply: func(in []byte, p Params) ([]Variant, error) {
				if p.Str("mode") == "whole" {
					return one(b45(in))
				}
				var out []Variant
				for o := 0; o < 2; o++ {
					if n := (len(in) - o) / 2 * 2; n > 0 {
						out = append(out, Variant{Bytes: b45(in[o : o+n]), Name: fmt.Sprintf("o%d", o)})
					}
				}
				return out, nil
			}}),
		bn(&Transform{ID: "base91", Label: "basE91", Align: AlignStart, MinLen: 2, Refs: []string{"https://web.archive.org/web/20230731182205/https://base91.sourceforge.net/"},
			Desc: "basE91 packs 13 or 14 bits into two characters, so what a byte becomes depends on everything before it: this only matches when the string starts the encoded data. " +
				"mode prefix leaves off the last characters, which depend on what follows; whole is the string encoded on its own.",
			Params:   []ParamSpec{enum("mode", "prefix or whole", "prefix", "prefix", "whole")},
			Examples: []Example{{"base91(mode=whole)", "test", "fPNKd"}, {"base91(mode=whole)", "Hello World!", ">OwJh>Io0Tv!8PE"}, {"base91", "Hello World!", ">OwJh>Io0Tv!8P"}},
			Apply:    func(in []byte, p Params) ([]Variant, error) { return one(b91(in, p.Str("mode") == "whole")) }}),
	)

	line := func(id, label, name, desc string, zero bool, refs []string, ex ...Example) *Transform {
		params := []ParamSpec{enum("mode", "offsets: one pattern per alignment (3), matches inside a longer encoded line. whole: the string encoded on its own, as lines with their length character and newline", "offsets", "offsets", "whole")}
		if zero {
			params = append(params, enum("zero", "The character for a zero: backtick (`) or space", "backtick", "backtick", "space"))
		}
		return bn(&Transform{ID: id, Label: label, Desc: desc, Refs: refs, Params: params, Examples: ex,
			Apply: func(in []byte, p Params) ([]Variant, error) {
				a := ResolveAlphabet(name)
				if p.Str("zero") == "space" {
					a = " " + a[1:]
				}
				if p.Str("mode") == "whole" {
					return one(uuLines(in, a))
				}
				if len(in) > 45 {
					return nil, SkipError("a line holds 45 bytes, so a longer string is never on one line; skipped (mode=whole writes the lines out)")
				}
				return bitOffsets(in, 6, 3, a), nil
			}})
	}
	for _, id := range []string{"hex", "xesc", "decimal", "octal", "binary", "bytearray", "percentu", "htmlent", "uesc", "fromcharcode", "vbachr", "pschar"} {
		t, ok := registry[id]
		if !ok {
			panic("no transform " + id)
		}
		t.Rewrites = true
	}
	enc := func(t *Transform) *Transform { t.Family, t.Kind = "encoding", Bytes; return t }
	register(
		line("uuencode", "uuencode (3 offsets)", "uu", "Uuencoded text: base64's arithmetic over the characters space (or `) to _. A line holds 45 bytes: a string that runs across a line break is not matched, and one longer than 45 bytes is skipped.", true,
			[]string{"https://pubs.opengroup.org/onlinepubs/9799919799/utilities/uuencode.html"},
			Example{"uuencode", "VirtualAlloc", "5FER='5A;$%L;&]C"}, Example{"uuencode(mode=whole)", "Cat", "#0V%T\n"}, Example{"uuencode(mode=whole,zero=space)", "Hi", "\"2&D \n"}),
		line("xxencode", "xxencode (3 offsets)", "xx", "Xxencoded text: uuencode with the alphabet +-0-9A-Za-z. In offsets mode this is what base64(xx) does in one pattern; use this step for whole lines or when another step follows.", false,
			[]string{"https://en.wikipedia.org/wiki/Xxencoding"},
			Example{"xxencode", "VirtualAlloc", "JaZmR5JVP23gP4xX"}, Example{"xxencode(mode=whole)", "Cat", "1Eq3o\n"}),

		enc(&Transform{ID: "qp", Label: "quoted-printable", Refs: []string{"https://www.rfc-editor.org/rfc/rfc2045#section-6.7"},
			Desc: "MIME quoted-printable. mode std writes = and bytes outside printable ASCII as =XX and leaves the rest alone, TAB and space included (RFC 2045 rule 3), so plain text comes out unchanged; " +
				"mode all writes every byte as =XX, which decoders accept just the same. Soft line breaks (= at the end of a line) are not modelled.",
			Params:   []ParamSpec{enum("mode", "std or all", "std", "std", "all")},
			Examples: []Example{{"qp", "a=b\xff c", "a=3Db=FF c"}, {"qp", "a\tb=c", "a\tb=3Dc"}, {"qp(mode=all)", "Hi", "=48=69"}},
			Apply: func(in []byte, p Params) ([]Variant, error) {
				return one(each(in, "", func(b byte) string {
					if p.Str("mode") == "std" && (b >= 0x20 && b <= 0x7e && b != '=' || b == '\t') {
						return string(b)
					}
					return "=" + hx(int(b), true, 2)
				}))
			}}),
		enc(&Transform{ID: "utf7", Label: "UTF-7", Align: AlignStart, Refs: []string{"https://www.rfc-editor.org/rfc/rfc2152"}, CaseSensitive: true,
			Desc: "UTF-7. mode shifted writes the whole string as one base64 run (+AGsAZQ…), the form used to hide text from filters; it matches when the string starts a run, and the last characters, which depend on what follows, are left off. " +
				"For a string in the middle of a run use utf16be | base64, which also matches little-endian wide text in base64 one byte along. mode std shifts only what must be shifted, and encoders differ in two things, so it writes one pattern for each form that differs: " +
				"iconv leaves letters, digits, space and '(),-./:? as they are and ends a run with - only before a character that could continue it; Python does that too and also leaves !\"#$%&*;<=>@[]^_`{|} as they are; " +
				"Perl's Encode leaves the same characters as Python and ends every run with -; and the form that shifts all punctuation and ends every run with -, which RFC 2152 allows and every decoder reads. " +
				"A form that is the string itself gives no pattern, and a - that depends on what follows the string is left off.",
			Params:   []ParamSpec{enum("mode", "shifted or std", "shifted", "shifted", "std")},
			Examples: []Example{{"utf7", "ker", "+AGsAZQBy"}, {"utf7", "Hi", "+AEgAa"}, {"utf7(mode=std)", "a<b+c", "a+ADw-b+-c"}, {"utf7(mode=std)", "k\xe9", "k+AOk"}},
			Chars: func(c Chars, p Params) ([]Variant, error) {
				units := c.Units()
				if p.Str("mode") == "shifted" {
					return one(append([]byte("+"), utf7Run(units)[:16*len(units)/6]...))
				}
				return utf7Std(units, c.Bytes()), nil
			}}),
		enc(&Transform{ID: "ebcdic", Label: "EBCDIC", Refs: []string{"https://docs.python.org/3/library/codecs.html#standard-encodings"}, CaseSensitive: true,
			Desc:     "The string in an EBCDIC code page, as on IBM mainframes: 037 (US) or 500 (international). The two differ only in a few punctuation marks ([ ] ! ^ |). Characters up to U+00FF are those of Latin-1; a string with a character past that is skipped." + charsNote,
			Params:   []ParamSpec{enum("cp", "Code page", "037", "037", "500")},
			Examples: []Example{{"ebcdic", "Hi!", "\xc8\x89\x5a"}, {"ebcdic(cp=500)", "Hi!", "\xc8\x89\x4f"}},
			Chars: func(c Chars, p Params) ([]Variant, error) {
				t := ebcdicTables[p.Str("cp")]
				out := make([]byte, c.Len())
				for i, r := range c.Points() {
					if r > 0xff {
						return nil, SkipError(fmt.Sprintf("code page %s has no byte for %q (U+%04X), skipped", p.Str("cp"), r, r))
					}
					out[i] = t[r]
				}
				return one(out)
			}}),
		enc(&Transform{ID: "bcd", Label: "packed decimal (BCD)", CaseSensitive: true, Refs: []string{"https://en.wikipedia.org/wiki/Binary-coded_decimal"},
			Desc:     "Each byte's decimal value as four binary-coded decimal digits in two bytes: 107 becomes 01 07. This is one layout of several; there is no single standard for text held as BCD.",
			Examples: []Example{{"bcd", "k\xff", "\x01\x07\x02\x55"}},
			Apply: func(in []byte, _ Params) ([]Variant, error) {
				out := make([]byte, 0, 2*len(in))
				for _, b := range in {
					out = append(out, b/100, b/10%10<<4|b%10)
				}
				return one(out)
			}}),
		enc(&Transform{ID: "nibbles", Label: "one nibble per byte", NamedIdents: true, Rewrites: true, Refs: []string{"https://en.wikipedia.org/wiki/Nibble"},
			Desc: "Each byte split into its two halves, one per output byte, with base added to each: base 0 gives 06 0b for k, base 97 the letters a-p (gl), base 65 A-P. " +
				"A common home-made stand-in for hex. Add nocase to match either letter case.",
			Params: []ParamSpec{{Name: "base", Type: "int", Desc: "Added to each half, 0-240", Default: 0, Bounded: true, Min: 0, Max: 240},
				enum("order", "hi: high half first. lo: low half first", "hi", "hi", "lo")},
			Examples: []Example{{"nibbles", "k", "\x06\x0b"}, {"nibbles(base=97)", "kern", "glgfhcgo"}, {"nibbles(base=65,order=lo)", "k", "LG"}},
			Apply: func(in []byte, p Params) ([]Variant, error) {
				out, base := make([]byte, 0, 2*len(in)), byte(p.Int("base"))
				for _, b := range in {
					hi, lo := base+b>>4, base+b&15
					if p.Str("order") == "lo" {
						hi, lo = lo, hi
					}
					out = append(out, hi, lo)
				}
				return one(out)
			}}),
		&Transform{ID: "utf32be", Family: "rearrange", Kind: Bytes, Label: "UTF-32BE as bytes", Refs: []string{"https://www.unicode.org/faq/utf_bom.html#UTF32"}, Desc: "The text as UTF-32BE: for ASCII, each byte preceded by three 00 bytes." + charsNote,
			Examples: []Example{{"utf32be", "Hi", "\x00\x00\x00H\x00\x00\x00i"}},
			Chars:    func(c Chars, _ Params) ([]Variant, error) { return one(utf32Bytes(c.Points(), true)) }},
	)
}
