package transform

import (
	"crypto/cipher"
	"fmt"
)

// Modes and IVs of the block ciphers. An IV is meant to be different for every message;
// code written in a hurry gives it a value that never changes: all zero, the key over
// again, a counting sequence or a line of typed-in text. Under such an IV the ciphertext
// of a string is as fixed as it is in ECB. CTR and OFB with a fixed IV are a stream
// cipher: the keystream depends on nothing but the key, so a string can be matched at any
// known position of the plaintext, as with RC4.

// IVChoice describes one value of the iv parameter of a block cipher.
type IVChoice struct {
	Name string `json:"name"`
	Desc string `json:"description"`
}

// IVChoices lists the values the iv parameter of a block cipher takes.
var IVChoices = []IVChoice{
	{"zero", "Every IV byte zero (the default). With kdf=evp, the IV that derivation gives with the key instead."},
	{"key", "The key over again: its first block, as code that passes one buffer for both does (tag ivkey)."},
	{"seq", "The counting sequences of the key set seq, one pattern for each (tags ivseq0, ivseq1, ivnib, ivrep)."},
	{"ascii", "The typed-in text of the key set ascii, one pattern for each (tags ivhexlc, ivhexuc, ivdig1, ivdig0, ivalpha)."},
	{"all", "zero, key, seq and ascii together: eleven IVs for every key, and for an example key of the common set the IV published with it."},
	{"TEXT, hex:…", "One IV of exactly one block: text, or hex digits after hex: (iv=hex:000102030405060708090a0b0c0d0e0f)."},
}

var modeParam = enum("mode", "ecb: each block on its own. cbc: chained to the block before. ctr, ofb: the cipher run as a stream cipher, its keystream XORed with the string; the string can be at any known position (offset=). "+
	"cfb, cfb8: the ciphertext fed back, a block or a byte at a time (cfb8 is what CryptoAPI and .NET do when asked for CFB); the string must start the plaintext. Every mode but ecb takes an IV: all zero unless iv= says otherwise",
	"ecb", "ecb", "cbc", "ctr", "ofb", "cfb", "cfb8")

var ivParam = ParamSpec{Name: "iv", Type: "string", Default: "zero", Desc: "The IV, for every mode but ecb. zero: all zero. key: the key over again (its first block). seq, ascii: the counting sequences and the typed-in text of those key sets, one pattern each. " +
	"all: every one of these, for every key. Or one IV of exactly one block, as text or as hex digits after hex:. With kdf=evp, zero stands for the IV that derivation gives. In a pattern identifier the IV follows the key (null_128_ivkey, seq0_ivhexlc)"}

var counterParam = enum("counter", "mode=ctr: how the counter block counts up from the IV. big: as one big-endian number, as SP 800-38A, OpenSSL and CryptoAPI NG do. little: as one little-endian number. "+
	"The first block of keystream is the same under both", "big", "big", "little")

// chained reports whether a mode takes an IV.
func chained(mode string) bool { return mode != "" && mode != "ecb" }

// streamed reports whether a mode XORs the string with bytes that need no padding: the
// keystream modes and the feedback ones.
func streamed(mode string) bool {
	return mode == "ctr" || mode == "ofb" || mode == "cfb" || mode == "cfb8"
}

// keystreamed reports whether the keystream of a mode depends on the key and IV alone.
func keystreamed(mode string) bool { return mode == "ctr" || mode == "ofb" }

// iv is one IV to try with a key.
type iv struct {
	tag   string
	bytes []byte
	with  string // how the comment of a pattern names it
}

// literalIV parses an iv= value that is no named choice.
func literalIV(s string, bs int) ([]byte, error) {
	b, err := ParseKey(s)
	if err != nil {
		return nil, fmt.Errorf("iv: %v", err)
	}
	if len(b) != bs {
		return nil, fmt.Errorf("iv must be zero, key, seq, ascii, all, or one IV of exactly %d bytes (text, or hex digits after hex:); %q is %d bytes", bs, s, len(b))
	}
	return b, nil
}

// ivsFor lists the IVs a step tries with one key.
func ivsFor(choice string, k Key, bs int) ([]iv, error) {
	zero := iv{"", make([]byte, bs), "with a zero IV"}
	if k.IV != nil {
		zero = iv{"", k.IV, "with the IV OpenSSL derives with the key"}
	}
	own := iv{tag: "ivkey", bytes: make([]byte, bs), with: "with the key as the IV"}
	if copy(own.bytes, k.Bytes); len(k.Bytes) > bs {
		own.with = fmt.Sprintf("with the first %d bytes of the key as the IV", bs)
	}
	set := func(name string) []iv {
		var out []iv
		for _, g := range generated(name, bs) {
			out = append(out, iv{"iv" + g.Tag, g.Bytes, fmt.Sprintf("with the IV %x", g.Bytes)})
		}
		return out
	}
	switch choice {
	case "", "zero":
		return []iv{zero}, nil
	case "key":
		return []iv{own}, nil
	case "seq", "ascii":
		return set(choice), nil
	case "all":
		out := append(append([]iv{zero, own}, set("seq")...), set("ascii")...)
		if len(k.Published) == bs {
			out = append(out, iv{"ivpub", k.Published, fmt.Sprintf("with the IV %q published with the key", k.Published)})
		}
		return out, nil
	}
	b, err := literalIV(choice, bs)
	if err != nil {
		return nil, err
	}
	return []iv{{"", b, fmt.Sprintf("with the IV %x", b)}}, nil
}

// keystream returns the first n bytes of the keystream of CTR or OFB under an IV. In CTR
// the whole block is the counter.
func keystream(blk cipher.Block, mode string, little bool, iv []byte, n int) []byte {
	bs := blk.BlockSize()
	reg := append([]byte(nil), iv...)
	out := make([]byte, 0, n+bs)
	buf := make([]byte, bs)
	for len(out) < n {
		blk.Encrypt(buf, reg)
		out = append(out, buf...)
		switch {
		case mode == "ofb":
			copy(reg, buf)
		case little:
			for i := 0; i < bs; i++ {
				if reg[i]++; reg[i] != 0 {
					break
				}
			}
		default:
			for i := bs - 1; i >= 0; i-- {
				if reg[i]++; reg[i] != 0 {
					break
				}
			}
		}
	}
	return out[:n]
}

// cfbEncrypt encrypts in CFB with a feedback of seg bytes: a block, or one byte for CFB8.
func cfbEncrypt(blk cipher.Block, iv, plain []byte, seg int) []byte {
	bs := blk.BlockSize()
	reg := append([]byte(nil), iv...)
	out := make([]byte, len(plain))
	buf := make([]byte, bs)
	for i := 0; i < len(plain); i += seg {
		blk.Encrypt(buf, reg)
		end := min(i+seg, len(plain))
		for j := i; j < end; j++ {
			out[j] = plain[j] ^ buf[j-i]
		}
		if end-i == seg {
			copy(reg, reg[seg:])
			copy(reg[bs-seg:], out[i:end])
		}
	}
	return out
}

// checkMode refuses the parameters that mean nothing in the mode asked for.
func checkMode(p Params, bs int) error {
	mode := p.Str("mode")
	lo, hi := p.Int("offset"), p.Int("offset")
	if r, ok := p["offset"].(Range); ok {
		lo, hi = r.Min, r.Max
	}
	switch {
	case !chained(mode) && hi >= bs:
		return fmt.Errorf("offset is the position within a %d-byte block in ECB, 0-%d; a position in the whole plaintext needs mode=ctr or ofb", bs, bs-1)
	case chained(mode) && !keystreamed(mode) && (lo != 0 || hi != 0):
		return fmt.Errorf("offset needs mode=ecb, ctr or ofb: in %s every block depends on all the plaintext before it, so only a string at the start can be matched", mode)
	case !chained(mode) && p.Str("iv") != "" && p.Str("iv") != "zero":
		return fmt.Errorf("iv needs a mode that takes one (cbc, ctr, ofb, cfb, cfb8): ECB has no IV")
	case streamed(mode) && p.Str("pad") != "" && p.Str("pad") != "auto":
		return fmt.Errorf("pad is for ecb and cbc: %s encrypts a string of any length as it is", mode)
	case mode != "ctr" && p.Str("counter") == "little":
		return fmt.Errorf("counter needs mode=ctr")
	}
	_, err := ivsFor(p.Str("iv"), Key{}, bs)
	return err
}

// applyStreamed is a block cipher in CTR, OFB, CFB or CFB8.
func applyStreamed(blk cipher.Block, k Key, in []byte, p Params, seen map[string]bool) ([]Variant, error) {
	mode, bs := p.Str("mode"), blk.BlockSize()
	ivs, err := ivsFor(p.Str("iv"), k, bs)
	if err != nil {
		return nil, err
	}
	offsets := p.Expand("offset")
	last := offsets[len(offsets)-1].V
	var out []Variant
	for _, v := range ivs {
		var stream []byte
		if keystreamed(mode) {
			stream = keystream(blk, mode, p.Str("counter") == "little", v.bytes, last+len(in))
		}
		for _, o := range offsets {
			var ct []byte
			switch mode {
			case "cfb":
				ct = cfbEncrypt(blk, v.bytes, in, bs)
			case "cfb8":
				ct = cfbEncrypt(blk, v.bytes, in, 1)
			default:
				ct = make([]byte, len(in))
				for i, x := range in {
					ct[i] = x ^ stream[o.V+i]
				}
			}
			if seen[string(ct)] {
				continue
			}
			seen[string(ct)] = true
			limit := "only at the very start of the plaintext, " + v.with
			if o.V > 0 {
				limit = fmt.Sprintf("only at position %d of the plaintext, %s", o.V, v.with)
			}
			if mode != "cfb8" && o.V+len(in) <= bs {
				limit += "; inside the first block CTR, OFB and CFB give the same bytes"
			}
			out = append(out, Variant{Bytes: ct, Name: tags(k.Tag, v.tag, offsetTag(o)), Limit: limit})
		}
	}
	return out, nil
}
