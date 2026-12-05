package transform

import (
	"encoding/hex"
	"fmt"
	"math/bits"
	"strings"
)

// Decoded strings: byte-wise schemes a decoding loop undoes at run time, after FLOSS's
// "decoded strings". Each is here only because no YARA-X modifier can express it.

var keyRange = ParamSpec{Name: "k", Type: "range", Desc: "Starting key or range of keys, 0-255", Required: true, Bounded: true, Min: 0, Max: 255}

// rolling builds a transform whose key changes with the position of the byte.
func rolling(id, label, desc string, ex Example, f func(b byte, k, i int) byte) *Transform {
	return &Transform{ID: id, Family: "decoded", Kind: Bytes, Label: label, Desc: desc, CaseSensitive: true, Refs: []string{refFloss},
		Params: []ParamSpec{keyRange}, Examples: []Example{ex},
		Apply: func(in []byte, p Params) ([]Variant, error) {
			var out []Variant
			for _, k := range p.Expand("k") {
				b := make([]byte, len(in))
				for i, c := range in {
					b[i] = f(c, k.V, i)
				}
				out = append(out, Variant{Bytes: b, Name: k.Name})
			}
			return out, nil
		}}
}

// ParseKey reads a key parameter: text, or hex digits after "hex:".
func ParseKey(s string) ([]byte, error) {
	if h, ok := strings.CutPrefix(s, "hex:"); ok {
		b, err := hex.DecodeString(strings.NewReplacer(" ", "", ":", "").Replace(h))
		if err != nil {
			return nil, fmt.Errorf("key: bad hex after hex: (%v)", err)
		}
		s = string(b)
	}
	if s == "" {
		return nil, fmt.Errorf("key is empty")
	}
	return []byte(s), nil
}

// phases gives one variant for each distinct result of f over the starting positions
// 0 … n-1 of a repeating key, or only the first when all is false.
func phases(n int, all bool, f func(phase int) []byte) []Variant {
	if !all {
		n = 1
	}
	var out []Variant
	seen := map[string]bool{}
	for ph := 0; ph < n; ph++ {
		b := f(ph)
		if !seen[string(b)] {
			seen[string(b)] = true
			out = append(out, Variant{Bytes: b, Name: fmt.Sprintf("p%d", ph)})
		}
	}
	if len(out) == 1 {
		out[0].Name = ""
	}
	return out
}

var phaseParam = enum("phase", "all: one pattern for each position of the key the string can start at. first: the string starts where the key starts", "all", "all", "first")

func init() {
	single := func(id, label, desc string, ex Example, f func(byte) byte) *Transform {
		return &Transform{ID: id, Family: "arith", Kind: Bytes, Label: label, Desc: desc, CaseSensitive: true, Examples: []Example{ex},
			Apply: func(in []byte, _ Params) ([]Variant, error) { return one(mapBytes(in, f)) }}
	}
	register(
		single("neg", "byte negated", "Every byte negated (0 - b, mod 256). Follow with the xor modifier to cover negate-then-xor.",
			Example{"neg", "\x01A\x00", "\xff\xbf\x00"}, func(b byte) byte { return -b }),
		single("nibswap", "nibbles swapped", "The two halves of every byte swapped (0x6b becomes 0xb6). The same as rol(4).",
			Example{"nibswap", "k\x0f", "\xb6\xf0"}, func(b byte) byte { return b<<4 | b>>4 }),
		single("bitrev", "bits reversed", "The bits of every byte in reverse order (0x01 becomes 0x80).",
			Example{"bitrev", "\x01k", "\x80\xd6"}, bits.Reverse8),

		rolling("xorinc", "XOR with a rising key", "Byte i XORed with k+i (mod 256): the key goes up by one for each byte. A string further into the buffer just has a different k, so the full range 0-255 matches at any offset.",
			Example{"xorinc(1)", "AAAA", "@CBE"}, func(b byte, k, i int) byte { return b ^ byte(k+i) }),
		rolling("xordec", "XOR with a falling key", "Byte i XORed with k-i (mod 256): the key goes down by one for each byte. The full range 0-255 matches at any offset.",
			Example{"xordec(4)", "AAAA", "EBC@"}, func(b byte, k, i int) byte { return b ^ byte(k-i) }),
		rolling("addinc", "add a rising key", "k+i added to byte i (mod 256). The full range 0-255 matches at any offset.",
			Example{"addinc(0)", "AAAA", "ABCD"}, func(b byte, k, i int) byte { return b + byte(k+i) }),
		rolling("subinc", "subtract a rising key", "k+i subtracted from byte i (mod 256); with the full range this also covers adding a falling key. Matches at any offset.",
			Example{"subinc(0)", "DDDD", "DCBA"}, func(b byte, k, i int) byte { return b - byte(k+i) }),

		&Transform{ID: "xorprev", Family: "decoded", Kind: Bytes, Label: "XOR with the previous plain byte", MinLen: 2, CaseSensitive: true, Refs: []string{refFloss},
			Desc:     "Each byte XORed with the plain byte before it (or after it: the bytes are the same). The first byte depends on a seed or on the neighbouring data, so it is left out; the rest needs no key and matches at any offset.",
			Examples: []Example{{"xorprev", "ABCD", "\x03\x01\x07"}},
			Apply: func(in []byte, _ Params) ([]Variant, error) {
				out := make([]byte, len(in)-1)
				for i := range out {
					out[i] = in[i] ^ in[i+1]
				}
				return one(out)
			}},
		&Transform{ID: "xorchain", Family: "decoded", Kind: Bytes, Label: "XOR with the previous encoded byte", CaseSensitive: true, Refs: []string{refFloss},
			Desc:     "Each byte XORed with the encoded byte before it, starting from the seed k (cipher feedback one byte wide). Inside a longer buffer the seed is whatever encoded byte comes before the string, so the full range 0-255 matches at any offset.",
			Params:   []ParamSpec{keyRange},
			Examples: []Example{{"xorchain(0)", "ABC", "A\x03@"}},
			Apply: func(in []byte, p Params) ([]Variant, error) {
				var out []Variant
				for _, k := range p.Expand("k") {
					b, prev := make([]byte, len(in)), byte(k.V)
					for i, c := range in {
						prev ^= c
						b[i] = prev
					}
					out = append(out, Variant{Bytes: b, Name: k.Name})
				}
				return out, nil
			}},
		&Transform{ID: "xorkey", Family: "decoded", Kind: Bytes, Label: "XOR with a repeating key", CaseSensitive: true, Refs: []string{refFloss},
			Desc: "XOR with a known key of several bytes, repeated. The string can start at any position of the key, so there is one pattern for each. " +
				"A key of one byte, or of one byte repeated, is refused: that is what the xor modifier does.",
			Params: []ParamSpec{{Name: "key", Type: "string", Desc: "The key: text, or hex digits after hex: (hex:deadbeef)", Required: true}, phaseParam},
			Check: func(p Params) error {
				key, err := ParseKey(p.Str("key"))
				if err != nil {
					return err
				}
				if strings.Count(string(key), string(key[:1])) == len(key) {
					return fmt.Errorf("a key of the single byte 0x%02x is plain single-byte XOR, which YARA-X does itself in one pattern: use the modifier xor(0x%02x)", key[0], key[0])
				}
				return nil
			},
			Examples: []Example{{"xorkey(AB)", "AAAA", "\x00\x03\x00\x03"}, {"xorkey(key=hex:0102,phase=first)", "AAAA", "@C@C"}},
			Apply: func(in []byte, p Params) ([]Variant, error) {
				key, err := ParseKey(p.Str("key"))
				if err != nil {
					return nil, err
				}
				return phases(len(key), p.Str("phase") == "all", func(ph int) []byte {
					out := make([]byte, len(in))
					for i, c := range in {
						out[i] = c ^ key[(i+ph)%len(key)]
					}
					return out
				}), nil
			}},
	)
}
