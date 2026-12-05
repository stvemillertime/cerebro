package transform

import (
	"fmt"
	"strings"

	"github.com/stvemillertime/Cerebro-NG/internal/ir"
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

func bitWhole(in []byte, bits, groupChars int, alphabet string) []byte {
	s := bitChars(in, bits, alphabet, 0, (8*len(in)+bits-1)/bits)
	for len(s)%groupChars != 0 {
		s = append(s, '=')
	}
	return s
}

func a85Whole(in []byte) []byte {
	var out []byte
	for i := 0; i < len(in); i += 4 {
		var g [4]byte
		n := copy(g[:], in[i:])
		v := uint32(g[0])<<24 | uint32(g[1])<<16 | uint32(g[2])<<8 | uint32(g[3])
		if n == 4 && v == 0 {
			out = append(out, 'z')
			continue
		}
		var c [5]byte
		for j := 4; j >= 0; j-- {
			c[j] = byte(33 + v%85)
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

func init() {
	bn := func(t *Transform) *Transform { t.Family, t.Kind, t.CaseSensitive = "basen", Bytes, true; return t }
	mode := func(n int) ParamSpec {
		return enum("mode", fmt.Sprintf("offsets: one pattern per alignment (%d), matches inside longer encoded data. whole: the value encoded on its own, with padding", n), "offsets", "offsets", "whole")
	}
	register(
		bn(&Transform{ID: "base64x", Label: "base64 written out (3 offsets)",
			Desc:     "Base64 as explicit text: one pattern per alignment, trimmed to the characters the value fully determines. Use it when another step must follow; otherwise prefer the base64 modifier.",
			Params:   []ParamSpec{mode(3), {Name: "alphabet", Type: "string", Desc: "Custom 64-character alphabet (default: standard)", Default: ir.StdBase64}},
			Examples: []Example{{"base64x", "VirtualAlloc", "VmlydHVhbEFsbG9j"}, {"base64x(mode=whole)", "Hi", "SGk="}},
			Apply: func(in []byte, p Params) ([]Variant, error) {
				a := p.Str("alphabet")
				if len(a) != 64 || strings.ContainsFunc(a, func(r rune) bool { return strings.Count(a, string(r)) != 1 }) {
					return nil, fmt.Errorf("alphabet must be 64 distinct characters")
				}
				if p.Str("mode") == "whole" {
					return one(bitWhole(in, 6, 4, a))
				}
				return bitOffsets(in, 6, 3, a), nil
			}}),
		bn(&Transform{ID: "base32", Label: "base32 (RFC 4648, 5 offsets)", Desc: "Base32 text, one pattern per alignment.", Params: []ParamSpec{mode(5)},
			Examples: []Example{{"base32", "VirtualAlloc", "KZUXE5DVMFWEC3DMN5R"}, {"base32(mode=whole)", "Hi", "JBUQ===="}},
			Apply: func(in []byte, p Params) ([]Variant, error) {
				const a = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
				if p.Str("mode") == "whole" {
					return one(bitWhole(in, 5, 8, a))
				}
				return bitOffsets(in, 5, 5, a), nil
			}}),
		bn(&Transform{ID: "ascii85", Label: "Ascii85 (4 offsets)", Desc: "Ascii85 text without <~ ~> delimiters, one pattern per alignment; only whole 4-byte groups are kept.", Params: []ParamSpec{mode(4)},
			Examples: []Example{{"ascii85", "VirtualAlloc", `<bZSrF^])PCi"$"`}, {"ascii85(mode=whole)", "Hi", "88/"}, {"ascii85(mode=whole)", "\x00\x00\x00\x00ab", "z@:B"}},
			Apply: func(in []byte, p Params) ([]Variant, error) {
				if p.Str("mode") == "whole" {
					return one(a85Whole(in))
				}
				var out []Variant
				for o := 0; o < 4; o++ {
					start := (4 - o) % 4
					if n := (len(in) - start) / 4 * 4; start <= len(in) && n > 0 {
						out = append(out, Variant{Bytes: a85Whole(in[start : start+n]), Name: fmt.Sprintf("o%d", o)})
					}
				}
				return out, nil
			}}),
		bn(&Transform{ID: "base58", Label: "base58 (Bitcoin alphabet)", Align: AlignStart,
			Desc:     "Base58 of the whole value. Base58 has no fixed alignment, so this only matches when the string is the entire encoded value.",
			Examples: []Example{{"base58", "Hi", "6Wc"}, {"base58", "hello world", "StV1DL6CwTryKyV"}, {"base58", "\x00\x00Hi", "116Wc"}},
			Apply:    func(in []byte, _ Params) ([]Variant, error) { return one(baseX(in, b58Bitcoin)) }}),
	)
}
