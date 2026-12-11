package transform

import "fmt"

// More decoded strings: byte-wise schemes with no key or a one-byte key, and RC4 under a
// known key, each here because no YARA-X modifier and no chain of the simpler steps can
// express it.

// perKey gives one variant for each value of a key parameter. f returns nil for a key
// that needs no pattern.
func perKey(p Params, name string, f func(k int) []byte) []Variant {
	var out []Variant
	for _, k := range p.Expand(name) {
		if b := f(k.V); b != nil {
			out = append(out, Variant{Bytes: b, Name: k.Name})
		}
	}
	return out
}

func init() {
	dec := func(t *Transform) *Transform {
		t.Family, t.Kind, t.CaseSensitive = "decoded", Bytes, true
		t.Refs = append([]string{refFloss}, t.Refs...)
		return t
	}
	register(
		dec(&Transform{ID: "xorskip", Label: "XOR that skips zero and the key", Refs: []string{refXorSkip},
			Desc: "Every byte XORed with k, except a zero byte and a byte equal to k, which stay as they are: the loop that keeps the terminator of a string and never writes a new one. " +
				"skip=zero leaves only zero bytes alone. A key for which nothing in the input is skipped is plain XOR, which the xor modifier covers in one pattern, so it gets none here: " +
				"text with no zero byte gives one pattern for each distinct byte in it. After utf16le every key gives one, with the zero half of each character kept.",
			Params: []ParamSpec{{Name: "k", Type: "range", Desc: "Key or range of keys, 1-255", Required: true, Bounded: true, Min: 1, Max: 255},
				enum("skip", "Which bytes are left alone: zero bytes and bytes equal to the key, or zero bytes only", "both", "both", "zero")},
			Examples: []Example{{"xorskip(0x41)", "AB\x00C", "A\x03\x00\x02"}, {"xorskip(k=0x41,skip=zero)", "AB\x00C", "\x00\x03\x00\x02"}},
			Apply: func(in []byte, p Params) ([]Variant, error) {
				both := p.Str("skip") == "both"
				out := perKey(p, "k", func(k int) []byte {
					b, skipped := make([]byte, len(in)), false
					for i, c := range in {
						if c == 0 || (both && c == byte(k)) {
							b[i], skipped = c, true
						} else {
							b[i] = c ^ byte(k)
						}
					}
					if !skipped {
						return nil
					}
					return b
				})
				if len(out) == 0 {
					return nil, SkipError("no byte of this input is skipped, so this is plain XOR, which the xor modifier covers (xor(1-255)), skipped")
				}
				return out, nil
			}}),
		dec(&Transform{ID: "xoralt", Label: "every second byte XORed", Refs: []string{refXorTwoByte},
			Desc: "The bytes at odd positions XORed with d, the others unchanged. On its own that is the two-byte key 00, d. Followed by the modifier xor(0-255) it is every two-byte repeating key: " +
				"the key k0, k1 is this step with d = k0 XOR k1, XORed with k0, and a string that starts on the second byte of the key is the same with k1. " +
				"So xoralt(1-255) | xor(0-255) covers all 65,280 two-byte keys at any offset in 255 patterns.",
			Params:   []ParamSpec{{Name: "d", Type: "range", Desc: "XOR of the two key bytes, or a range, 1-255", Required: true, Bounded: true, Min: 1, Max: 255}},
			Examples: []Example{{"xoralt(1)", "AAAA", "A@A@"}},
			Apply: func(in []byte, p Params) ([]Variant, error) {
				return perKey(p, "d", func(d int) []byte {
					b := append([]byte(nil), in...)
					for i := 1; i < len(b); i += 2 {
						b[i] ^= byte(d)
					}
					return b
				}), nil
			}}),
		dec(&Transform{ID: "xorsum", Label: "XOR with a key that adds up the plain bytes",
			Desc:     "Byte i XORed with k plus the sum of the plain bytes before it (mod 256): the decoder adds each byte it has decoded to its key. Whatever comes before the string only changes k, so the full range matches at any offset. " + halfRange,
			Params:   []ParamSpec{keyRange},
			Examples: []Example{{"xorsum(1)", "ABC", "@\x00\xc7"}},
			Apply: func(in []byte, p Params) ([]Variant, error) {
				return perKey(p, "k", func(k int) []byte {
					b, key := make([]byte, len(in)), byte(k)
					for i, c := range in {
						b[i] = c ^ key
						key += c
					}
					return b
				}), nil
			}}),
		dec(&Transform{ID: "seedadd", Label: "key that adds up the encoded bytes", Refs: []string{refSeedAdd},
			Desc: "Each byte combined with a seed s (XOR by default; op=add or op=sub adds or subtracts it), after which the encoded byte is added to s: the decoder feeds every byte it reads back into its key. The cited Poison Ivy loop is of this kind with a four-byte key; this is the one-byte form. " +
				"Whatever comes before the string only changes the seed it starts with, so the full range matches at any offset. Keys k and k+128 do not share a pattern here, so the range cannot be halved.",
			Params:   []ParamSpec{keyRange, enum("op", "How the seed is applied to a byte", "xor", "xor", "add", "sub")},
			Examples: []Example{{"seedadd(1)", "ABC", "@\x03\x07"}, {"seedadd(k=1,op=add)", "ABC", "B\x85\x0b"}, {"seedadd(k=1,op=sub)", "ABC", "@\x01\x01"}},
			Apply: func(in []byte, p Params) ([]Variant, error) {
				op := p.Str("op")
				return perKey(p, "k", func(k int) []byte {
					b, s := make([]byte, len(in)), byte(k)
					for i, c := range in {
						switch op {
						case "add":
							b[i] = c + s
						case "sub":
							b[i] = c - s
						default:
							b[i] = c ^ s
						}
						s += b[i]
					}
					return b
				}), nil
			}}),
		dec(&Transform{ID: "subprev", Label: "difference from the previous plain byte", MinLen: 2, Refs: []string{refDelta},
			Desc:     "Each byte minus the plain byte before it (mod 256): delta encoding, undone by a running sum. The first byte depends on a seed or on the neighbouring data, so it is left out; the rest needs no key and matches at any offset. After utf16le it is the byte-wise delta of wide text.",
			Examples: []Example{{"subprev", "ABCA", "\x01\x01\xfe"}},
			Apply: func(in []byte, _ Params) ([]Variant, error) {
				out := make([]byte, len(in)-1)
				for i := range out {
					out[i] = in[i+1] - in[i]
				}
				return one(out)
			}}),
		dec(&Transform{ID: "addchain", Label: "running sum", Refs: []string{refDelta},
			Desc: "Each byte replaced by the sum of the plain bytes up to and including it (mod 256), here from a seed of zero: undone by subtracting the encoded byte before. Any other seed, and inside a longer buffer the sum of what comes before the string, " +
				"is the same value added to every byte: follow with add(1-255) to match under any seed and at any offset, or with add(1-127) | xor(0-255), which covers the same in half the patterns.",
			Examples: []Example{{"addchain", "\x01\x02\x03A", "\x01\x03\x06G"}},
			Apply: func(in []byte, _ Params) ([]Variant, error) {
				b, sum := make([]byte, len(in)), byte(0)
				for i, c := range in {
					sum += c
					b[i] = sum
				}
				return one(b)
			}}),
		dec(&Transform{ID: "addxorinc", Label: "add key and position, XOR position", Align: AlignStart, Refs: []string{refKe3chang},
			Desc:     "Byte i has k and i added to it (mod 256) and is then XORed with i: how the BS2005 and Ketrican backdoors of the Ke3chang group encode what they send, with a constant that differs from sample to sample (0x27, 0x7c; a sample that subtracts 0x10 is the key 0xf0). " + halfRange,
			Limits:   "Matches only when the string starts where the decoding loop starts counting: the position goes into every byte twice, by addition and by XOR, and no single key makes up for a different starting position.",
			Params:   []ParamSpec{keyRange},
			Examples: []Example{{"addxorinc(1)", "AAAA", "BBFF"}},
			Apply: func(in []byte, p Params) ([]Variant, error) {
				return perKey(p, "k", func(k int) []byte {
					b := make([]byte, len(in))
					for i, c := range in {
						b[i] = (c + byte(k) + byte(i)) ^ byte(i)
					}
					return b
				}), nil
			}}),
		dec(&Transform{ID: "rc4", Label: "RC4 under a known key", Align: AlignStart, Refs: []string{refRC4},
			Desc: "The input XORed with the RC4 keystream of a key that is known, from the first byte of the stream: a string the sample encrypts on its own, with the key set up afresh for it " +
				"(an entry of a table of encrypted strings, a configuration value). offset=n starts n bytes into the stream, for a string at a known place in a longer encrypted buffer, " +
				"and takes a range, with one pattern for each offset. A cipher that throws away the first n bytes of the stream (RC4-drop[n]) is offset=n. " +
				"In no set: the key is one sample's or one family's, read from it.",
			Limits: "Matches only when the string starts at the stated byte of the keystream, the first unless offset says another: RC4 is a stream cipher, so the same string further into an encrypted buffer is other bytes. " +
				"Give offset=N, or a range of offsets, for a string inside a buffer.",
			Params: []ParamSpec{{Name: "key", Type: "string", Desc: "The key, 1 to 256 bytes: text, or hex digits after hex: (hex:0102030405)", Required: true},
				{Name: "offset", Type: "range", Desc: "How many bytes of the keystream come before the string, 0-65535, or a range of offsets", Default: 0, Bounded: true, Min: 0, Max: 65535, Named: true}},
			Check: func(p Params) error {
				_, err := rc4Key(p)
				return err
			},
			Examples: []Example{{"rc4(Key)", "Plaintext", "\xbb\xf3\x16\xe8\xd9\x40\xaf\x0a\xd3"}, {"rc4(key=hex:0102030405,offset=16)", "\x00\x00\x00\x00", "\x69\x82\x94\x4f"}},
			Apply: func(in []byte, p Params) ([]Variant, error) {
				key, err := rc4Key(p)
				if err != nil {
					return nil, err
				}
				offsets := p.Expand("offset")
				stream := rc4Stream(key, offsets[len(offsets)-1].V+len(in))
				out := make([]Variant, 0, len(offsets))
				for _, o := range offsets {
					b := make([]byte, len(in))
					for i, c := range in {
						b[i] = c ^ stream[o.V+i]
					}
					// The offset is named in decimal, as it is written: a range's own names are in hex, which suits a key.
					v := Variant{Bytes: b, Limit: "only at the start of the RC4 stream"}
					if o.V > 0 {
						v.Limit = fmt.Sprintf("only at offset %d of the RC4 stream", o.V)
					}
					if len(offsets) > 1 {
						v.Name = fmt.Sprintf("offset%d", o.V)
					}
					out = append(out, v)
				}
				return out, nil
			}}),
	)
}

// rc4Key reads the key of rc4, which the cipher takes at 1 to 256 bytes.
func rc4Key(p Params) ([]byte, error) {
	key, err := ParseKey(p.Str("key"))
	if err != nil {
		return nil, err
	}
	if len(key) > 256 {
		return nil, fmt.Errorf("key is %d bytes: RC4 takes at most 256", len(key))
	}
	return key, nil
}

// rc4Stream is the first n bytes of the RC4 keystream of key: the key schedule, then the
// output of the generator.
func rc4Stream(key []byte, n int) []byte {
	var s [256]byte
	for i := range s {
		s[i] = byte(i)
	}
	j := byte(0)
	for i := range s {
		j += s[i] + key[i%len(key)]
		s[i], s[j] = s[j], s[i]
	}
	out := make([]byte, n)
	var i byte
	j = 0
	for k := range out {
		i++
		j += s[i]
		s[i], s[j] = s[j], s[i]
		out[k] = s[s[i]+s[j]]
	}
	return out
}

// Sources of the schemes above.
const (
	refXorSkip    = "https://pabdj.github.io/posts/malwarefunctionality_dataencoding/data-encoding"
	refXorTwoByte = "https://hiddenillusion.github.io/2014/03/12/bruteforcing-xor-with-yara"
	refSeedAdd    = "https://www.nccgroup.com/research/poison-ivy-string-decryption/"
	refDelta      = "https://en.wikipedia.org/wiki/Delta_encoding"
	refKe3chang   = "https://www.welivesecurity.com/wp-content/uploads/2019/07/ESET_Okrum_and_Ketrican.pdf"
	refKeyStep    = "https://intezer.com/blog/unraveling-malware-encryption-secrets"
	refMachete    = "https://www.welivesecurity.com/wp-content/uploads/2019/08/ESET_Machete.pdf"
	refRC4        = "https://www.rfc-editor.org/rfc/rfc6229"
)
