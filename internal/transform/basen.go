package transform

import (
	"fmt"
	"strings"

	"github.com/stvemillertime/cerebro/internal/ir"
)

// bitChars encodes characters [from, to) of data viewed as a bit stream of `bits`-bit groups.
func bitChars(data []byte, bits int, alphabet string, from, to int) []byte {
	out := make([]byte, 0, to-from)
	for i := from; i < to; i++ {
		v := 0
		for k := 0; k < bits; k++ {
			bit := i*bits + k
			var b byte
			if bit>>3 < len(data) {
				b = data[bit>>3]
			}
			v = v<<1 | int(b>>(7-bit&7))&1
		}
		out = append(out, alphabet[v])
	}
	return out
}

// bitOffsets gives one variant per alignment of the value inside a longer encoded buffer,
// keeping only the characters the value fully determines.
func bitOffsets(in []byte, bits, groupBytes int, alphabet string) []Variant {
	var out []Variant
	for o := 0; o < groupBytes; o++ {
		data := append(make([]byte, o), in...)
		from := (8*o + bits - 1) / bits
		to := 8 * (o + len(in)) / bits
		if to > from {
			out = append(out, Variant{Bytes: bitChars(data, bits, alphabet, from, to), Name: fmt.Sprintf("o%d", o)})
		}
	}
	return out
}

// Base64Offsets returns the value encoded in base64 at each of the three alignments it
// can have inside a longer buffer, keeping only the characters the value fully determines:
// the strings the YARA-X base64 modifier searches for.
func Base64Offsets(in []byte, alphabet string) [][]byte {
	var out [][]byte
	for _, v := range bitOffsets(in, 6, 3, alphabet) {
		out = append(out, v.Bytes)
	}
	return out
}

func bitWhole(in []byte, bits, groupChars int, alphabet string, pad byte) []byte {
	s := bitChars(in, bits, alphabet, 0, (8*len(in)+bits-1)/bits)
	for len(s)%groupChars != 0 {
		s = append(s, pad)
	}
	return s
}

const (
	a85Std = "!\"#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstu"
	a85Z   = digits + lower + upper + ".-:+=^!/*?&<>()[]{}@%$#"
	a85RFC = digits + upper + lower + "!#$%&()*+-;<=>?@^_`{|}~"
)

// a85Whole encodes 4-byte groups as 5 characters; zero says whether an all-zero group
// is shortened to "z", as Ascii85 does.
func a85Whole(in []byte, alphabet string, zero bool) []byte {
	var out []byte
	for i := 0; i < len(in); i += 4 {
		var g [4]byte
		n := copy(g[:], in[i:])
		v := uint32(g[0])<<24 | uint32(g[1])<<16 | uint32(g[2])<<8 | uint32(g[3])
		if zero && n == 4 && v == 0 {
			out = append(out, 'z')
			continue
		}
		var c [5]byte
		for j := 4; j >= 0; j-- {
			c[j] = alphabet[v%85]
			v /= 85
		}
		out = append(out, c[:n+1]...)
	}
	return out
}

const b58Bitcoin = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

// baseX converts the whole value as one big number (base58 and friends); each leading
// zero byte becomes the alphabet's zero character.
func baseX(in []byte, alphabet string) []byte {
	base := len(alphabet)
	var digits []int
	for _, b := range in {
		carry := int(b)
		for i := range digits {
			carry += digits[i] << 8
			digits[i] = carry % base
			carry /= base
		}
		for carry > 0 {
			digits = append(digits, carry%base)
			carry /= base
		}
	}
	var out []byte
	for i := 0; i < len(in) && in[i] == 0; i++ {
		out = append(out, alphabet[0])
	}
	for i := len(digits) - 1; i >= 0; i-- {
		out = append(out, alphabet[digits[i]])
	}
	return out
}

// a85 encodes whole 4-byte groups: in offsets mode one variant for each alignment of the
// string in the encoded data, made of the groups that hold nothing but the string. A short
// string has no such group at some alignments, or at none.
func a85(in []byte, p Params, alphabet string, zero bool) ([]Variant, error) {
	if p.Str("mode") == "whole" {
		return one(a85Whole(in, alphabet, zero))
	}
	if len(in) < 4 {
		return nil, SkipError(fmt.Sprintf("a pattern is made of whole 4-byte groups of the string, and it has %d: needs at least 4 bytes (mode=whole encodes a shorter string on its own), skipped", len(in)))
	}
	var out []Variant
	var missing []string
	for o := 0; o < 4; o++ {
		start := (4 - o) % 4
		if n := (len(in) - start) / 4 * 4; start <= len(in) && n > 0 {
			out = append(out, Variant{Bytes: a85Whole(in[start:start+n], alphabet, zero), Name: fmt.Sprintf("o%d", o)})
		} else {
			missing = append(missing, fmt.Sprintf("o%d", o))
		}
	}
	if len(missing) > 0 {
		out = append(out, Variant{Note: fmt.Sprintf("no pattern for %d of the 4 alignments (%s): there the string fills no whole 4-byte group, and it is not found when it sits at such a position; every alignment needs 7 bytes",
			len(missing), strings.Join(missing, ", "))})
	}
	return out, nil
}

var base32Alphabets = map[string]string{
	"rfc4648": upper + "234567", "hex": digits + "ABCDEFGHIJKLMNOPQRSTUV", "zbase32": "ybndrfg8ejkmcpqxot1uwisza345h769", "crockford": digits + "ABCDEFGHJKMNPQRSTVWXYZ",
}

var base58Alphabets = map[string]string{
	"bitcoin": b58Bitcoin, "ripple": "rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz", "flickr": "123456789abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ",
}

func init() {
	bn := func(t *Transform) *Transform { t.Family, t.Kind, t.CaseSensitive = "basen", Bytes, true; return t }
	mode := func(n int) ParamSpec {
		return enum("mode", fmt.Sprintf("offsets: one pattern per alignment (%d), matches inside longer encoded data. whole: the value encoded on its own, with padding", n), "offsets", "offsets", "whole")
	}
	register(
		bn(&Transform{ID: "base64x", Label: "base64 written out (3 offsets)",
			Desc:     "Base64 as explicit text: one pattern per alignment, trimmed to the characters the value fully determines. Use it when another step must follow; otherwise prefer the base64 modifier.",
			Params:   []ParamSpec{mode(3), func() ParamSpec { a := alphabetParam(); a.Default = ir.StdBase64; return a }()},
			Refs:     []string{refRFC4648 + "#section-4"},
			Examples: []Example{{"base64x", "VirtualAlloc", "VmlydHVhbEFsbG9j"}, {"base64x(mode=whole)", "Hi", "SGk="}, {"base64x(alphabet=binhex)", "VirtualAlloc", "9QPbG(9KE%&XE'pM"}},
			Apply: func(in []byte, p Params) ([]Variant, error) {
				a := ResolveAlphabet(p.Str("alphabet"))
				if err := checkAlphabet(a); err != nil {
					return nil, err
				}
				if p.Str("mode") == "whole" {
					return one(bitWhole(in, 6, 4, a, alphabetPad(p.Str("alphabet"))))
				}
				return bitOffsets(in, 6, 3, a), nil
			}}),
		bn(&Transform{ID: "base32", Label: "base32 (RFC 4648, 5 offsets)", Desc: "Base32 text, one pattern per alignment. alphabet: rfc4648 (A-Z2-7), hex (RFC 4648 base32hex, 0-9A-V), zbase32, crockford. Only rfc4648 and hex are padded with = in whole mode.",
			Refs:      []string{refRFC4648 + "#section-6"},
			ValueRefs: map[string]string{"zbase32": "https://philzimmermann.com/docs/human-oriented-base-32-encoding.txt", "crockford": "https://www.crockford.com/base32.html"},
			Params:    []ParamSpec{mode(5), enum("alphabet", "Which 32 characters", "rfc4648", "rfc4648", "hex", "zbase32", "crockford")},
			Examples: []Example{{"base32", "VirtualAlloc", "KZUXE5DVMFWEC3DMN5R"}, {"base32(mode=whole)", "Hi", "JBUQ===="}, {"base32(mode=whole,alphabet=hex)", "Hi", "91KG===="},
				{"base32(alphabet=zbase32)", "VirtualAlloc", "k3wzr7dicfsrn5dcp7t"}, {"base32(alphabet=crockford)", "VirtualAlloc", "ASMQ4X3NC5P42V3CDXH"}},
			Apply: func(in []byte, p Params) ([]Variant, error) {
				a := base32Alphabets[p.Str("alphabet")]
				if p.Str("mode") == "whole" {
					if s := p.Str("alphabet"); s == "zbase32" || s == "crockford" {
						return one(bitChars(in, 5, a, 0, (8*len(in)+4)/5))
					}
					return one(bitWhole(in, 5, 8, a, '='))
				}
				return bitOffsets(in, 5, 5, a), nil
			}}),
		bn(&Transform{ID: "ascii85", Label: "Ascii85 (4 offsets)", Refs: []string{"https://en.wikipedia.org/wiki/Ascii85"}, Desc: "Ascii85 text without <~ ~> delimiters, one pattern per alignment; only whole 4-byte groups are kept.", Params: []ParamSpec{mode(4)},
			Examples: []Example{{"ascii85", "VirtualAlloc", `<bZSrF^])PCi"$"`}, {"ascii85(mode=whole)", "Hi", "88/"}, {"ascii85(mode=whole)", "\x00\x00\x00\x00ab", "z@:B"}},
			Apply: func(in []byte, p Params) ([]Variant, error) {
				return a85(in, p, a85Std, true)
			}}),
		bn(&Transform{ID: "z85", Label: "Z85 (4 offsets)", Refs: []string{"https://rfc.zeromq.org/spec/32/"}, Params: []ParamSpec{mode(4)},
			Desc:     "ZeroMQ's base85: the Ascii85 arithmetic with an alphabet that is safe in source code. One pattern per alignment; only whole 4-byte groups are kept.",
			Examples: []Example{{"z85(mode=whole)", "\x86\x4f\xd2\x6f\xb5\x59\xf7\x5b", "HelloWorld"}},
			Apply:    func(in []byte, p Params) ([]Variant, error) { return a85(in, p, a85Z, false) }}),
		bn(&Transform{ID: "base85", Label: "base85 (RFC 1924 alphabet, 4 offsets)", Refs: []string{"https://www.rfc-editor.org/rfc/rfc1924", "https://docs.python.org/3/library/base64.html#base64.b85encode"}, Params: []ParamSpec{mode(4)},
			Desc:     "The base85 of git binary patches and Python's b85encode: the Ascii85 arithmetic with the RFC 1924 alphabet. One pattern per alignment; only whole 4-byte groups are kept.",
			Examples: []Example{{"base85", "VirtualAlloc", "R%vo{bzy8lY;131"}, {"base85(mode=whole)", "Hi", "NNE"}},
			Apply:    func(in []byte, p Params) ([]Variant, error) { return a85(in, p, a85RFC, false) }}),
		bn(&Transform{ID: "base58", Label: "base58", Align: AlignStart,
			Desc:      "Base58 of the whole value, read as one big number. It has no fixed alignment, so this only matches when the string is the entire encoded value. alphabet: bitcoin, ripple or flickr.",
			Refs:      []string{"https://datatracker.ietf.org/doc/html/draft-msporny-base58-03"},
			ValueRefs: map[string]string{"ripple": "https://github.com/gchq/CyberChef/blob/master/src/core/lib/Base58.mjs", "flickr": "https://www.flickr.com/services/api/misc.urls.html"},
			Params:    []ParamSpec{enum("alphabet", "Which 58 characters", "bitcoin", "bitcoin", "ripple", "flickr")},
			Examples: []Example{{"base58", "Hi", "6Wc"}, {"base58", "hello world", "StV1DL6CwTryKyV"}, {"base58", "\x00\x00Hi", "116Wc"},
				{"base58(alphabet=ripple)", "hello world", "StVrDLaUATiyKyV"}, {"base58(alphabet=flickr)", "hello world", "rTu1dk6cWsRYjYu"}},
			Apply: func(in []byte, p Params) ([]Variant, error) {
				return one(baseX(in, base58Alphabets[p.Str("alphabet")]))
			}}),
	)
}
