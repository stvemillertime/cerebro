package transform

import (
	"encoding/hex"
	"fmt"
	"math/bits"
	"strings"
)

// Decoded strings: byte-wise schemes a decoding loop undoes at run time, after FLOSS's
// "decoded strings". Each is here only because no YARA-X modifier can express it.

// Adding 128 to a key flips the top bit of every byte, which is XOR with 0x80.
const halfRange = "Keys k and k+128 differ by XOR 0x80, so k=0-127 followed by the modifier xor(0-255) covers every key in half the patterns."

var keyRange = ParamSpec{Name: "k", Type: "range", Desc: "Starting key or range of keys, 0-255", Required: true, Bounded: true, Min: 0, Max: 255}

var stepParam = ParamSpec{Name: "step", Type: "int", Desc: "How far the key moves from one byte to the next, 1-255", Default: 1, Bounded: true, Min: 1, Max: 255, Named: true}

const stepNote = " step=n moves the key by n for each byte in place of 1; the same holds for it."

// rolling builds a transform whose key changes with the position of the byte: f gets the
// key and how far it has moved, which is the position times the step.
func rolling(id, label, desc string, exs []Example, f func(b byte, k, i int) byte) *Transform {
	return &Transform{ID: id, Family: "decoded", Kind: Bytes, Label: label, Desc: desc + stepNote, CaseSensitive: true, Refs: []string{refFloss, refKeyStep},
		Params: []ParamSpec{keyRange, stepParam}, Examples: exs,
		Apply: func(in []byte, p Params) ([]Variant, error) {
			var out []Variant
			step := p.Int("step")
			for _, k := range p.Expand("k") {
				b := make([]byte, len(in))
				for i, c := range in {
					b[i] = f(c, k.V, i*step)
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
		return &Transform{ID: id, Family: "arith", Kind: Bytes, Label: label, Desc: desc, CaseSensitive: true, SamePos: true, Examples: []Example{ex}, Refs: []string{refFloss},
			Apply: func(in []byte, _ Params) ([]Variant, error) { return one(mapBytes(in, f)) }}
	}
	register(
		single("neg", "byte negated", "Every byte negated (0 - b, mod 256). Follow with the xor modifier to cover negate-then-xor.",
			Example{"neg", "\x01A\x00", "\xff\xbf\x00"}, func(b byte) byte { return -b }),
		single("nibswap", "nibbles swapped", "The two halves of every byte swapped (0x6b becomes 0xb6). The same as rol(4).",
			Example{"nibswap", "k\x0f", "\xb6\xf0"}, func(b byte) byte { return b<<4 | b>>4 }),
		single("bitrev", "bits reversed", "The bits of every byte in reverse order (0x01 becomes 0x80).",
			Example{"bitrev", "\x01k", "\x80\xd6"}, bits.Reverse8),

		rolling("xorinc", "XOR with a rising key", "Byte i XORed with k+i (mod 256): the key goes up by one for each byte. A string further into the buffer just has a different k, so the full range matches at any offset. "+halfRange,
			[]Example{{"xorinc(1)", "AAAA", "@CBE"}, {"xorinc(k=1,step=3)", "AAAA", "@EFK"}}, func(b byte, k, i int) byte { return b ^ byte(k+i) }),
		rolling("xordec", "XOR with a falling key", "Byte i XORed with k-i (mod 256): the key goes down by one for each byte. The full range matches at any offset. "+halfRange,
			[]Example{{"xordec(4)", "AAAA", "EBC@"}, {"xordec(k=9,step=3)", "AAAA", "HGBA"}}, func(b byte, k, i int) byte { return b ^ byte(k-i) }),
		rolling("addinc", "add a rising key", "k+i added to byte i (mod 256). The full range matches at any offset. "+halfRange,
			[]Example{{"addinc(0)", "AAAA", "ABCD"}, {"addinc(k=0,step=2)", "AAAA", "ACEG"}}, func(b byte, k, i int) byte { return b + byte(k+i) }),
		rolling("subinc", "subtract a rising key", "k+i subtracted from byte i (mod 256); with the full range this also covers adding a falling key. Matches at any offset. "+halfRange,
			[]Example{{"subinc(0)", "DDDD", "DCBA"}, {"subinc(k=0,step=2)", "HHHH", "HFDB"}}, func(b byte, k, i int) byte { return b - byte(k+i) }),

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
			Desc: "Each byte XORed with the encoded byte before it (cipher feedback one byte wide), here from a seed of zero. Any other seed, and inside a longer buffer the encoded byte before the string, " +
				"is the same value XORed into every byte: follow with the modifier xor(0-255) to match under any seed and at any offset, in one pattern.",
			Examples: []Example{{"xorchain", "ABC", "A\x03@"}},
			Apply: func(in []byte, _ Params) ([]Variant, error) {
				b, prev := make([]byte, len(in)), byte(0)
				for i, c := range in {
					prev ^= c
					b[i] = prev
				}
				return one(b)
			}},
		&Transform{ID: "xorkey", Family: "decoded", Kind: Bytes, Label: "XOR with a repeating key", CaseSensitive: true, Refs: []string{refFloss}, Positional: true, SamePos: true,
			Desc: "XOR with a known key of several bytes, repeated. The string can start at any position of the key, so there is one pattern for each. " +
				"An input that declares its own position in the data (--at, or an @ line of a wordlist) starts at one known position of the key and gets one pattern for each key. " +
				"A key of one byte, or of one byte repeated, is refused: that is what the xor modifier does. " +
				"keys= takes a set of keys in place of one, the sets the ciphers take (see `cerebro list`): seq and ascii, counting sequences and typed-in text at 4, 8 and 16 bytes; common, the common passwords, placeholder words and filler constants at their own length; " +
				"default, seq and ascii together; all, default and common together; or file, the keys of --keys-file. Keys from --keys-file are added to any set. About 330 patterns for keys=all, one for each position of each key.",
			Params: []ParamSpec{{Name: "key", Type: "string", Desc: "The key: text, or hex digits after hex: (hex:deadbeef)"}, phaseParam,
				{Name: "keys", Type: "enum", Desc: "A set of keys to try when no key is given, one group of patterns for each. In a pattern identifier each key has a tag (seq1_32 for the 4-byte key 01 02 03 04, password, deadbeef, or f3 for line 3 of the keys file)", Values: XorKeySets}},
			Check: func(p Params) error {
				_, err := xorkeyKeys(p)
				return err
			},
			Examples: []Example{{"xorkey(AB)", "AAAA", "\x00\x03\x00\x03"}, {"xorkey(key=hex:0102,phase=first)", "AAAA", "@C@C"}},
			Apply: func(in []byte, p Params) ([]Variant, error) {
				keys, err := xorkeyKeys(p)
				if err != nil {
					return nil, err
				}
				at, placed := p.Pos()
				var out []Variant
				for _, k := range keys {
					key := k.Bytes
					xored := func(ph int) []byte {
						b := make([]byte, len(in))
						for i, c := range in {
							b[i] = c ^ key[(i+ph)%len(key)]
						}
						return b
					}
					if placed { // the position in the data says where in the key the string starts
						limit := "only at the start of the data the key is run over"
						if at > 0 {
							limit = fmt.Sprintf("only at position %d of the data the key is run over", at)
						}
						out = append(out, Variant{Bytes: xored(at % len(key)), Name: k.Tag, Limit: limit})
						continue
					}
					for _, v := range phases(len(key), p.Str("phase") == "all", xored) {
						v.Name = tags(k.Tag, v.Name)
						out = append(out, v)
					}
				}
				return out, nil
			}},
	)
}

// xorkeyKeys lists the keys of an xorkey step: the one given, or those of a key set.
func xorkeyKeys(p Params) ([]Key, error) {
	_, given := p["key"]
	set := p.Str("keys")
	switch {
	case given && set != "":
		return nil, fmt.Errorf("give either key or keys, not both")
	case !given && set == "":
		return nil, fmt.Errorf("give a key (xorkey(s3cr3t), xorkey(key=hex:deadbeef)) or a key set (keys=common, keys=all, keys=file)")
	case !given:
		return xorKeys(set, p.fileKeys())
	}
	key, err := ParseKey(p.Str("key"))
	if err != nil {
		return nil, err
	}
	if strings.Count(string(key), string(key[:1])) == len(key) {
		return nil, fmt.Errorf("a key of the single byte 0x%02x is plain single-byte XOR, which YARA-X does itself in one pattern: use the modifier xor(0x%02x)", key[0], key[0])
	}
	return []Key{{Tag: "", Bytes: key}}, nil
}
