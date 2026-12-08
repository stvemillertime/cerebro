package transform

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/rc4"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"golang.org/x/crypto/blowfish"
	"golang.org/x/crypto/chacha20"
	"golang.org/x/crypto/salsa20/salsa"
	"golang.org/x/crypto/tea"
	"golang.org/x/crypto/xtea"
)

// Simple encryption: a string encrypted with a standard cipher under a key that needs no
// guessing (all zero, a counting sequence, a typed-in default) or one the caller knows.
// The output is the ciphertext as a plain byte pattern. A cipher hides where a string
// sits far better than an encoding does, so every transform here says exactly when its
// pattern can match; none of them finds a string at an arbitrary place under an
// arbitrary key.

const modesNote = " Every mode but ECB takes an IV, and the ones tried are the ones that never change: all zero by default, and with iv= the key over again, a counting sequence or typed-in text (see `cerebro list`)."

const keysNote = " Without a key it tries the all-zero key; keys= picks a set of default keys (see `cerebro list`), key= gives one, and --keys-file adds your own. kdf= derives the key from a password instead: the digest of the password, CryptDeriveKey or OpenSSL's EVP_BytesToKey. shape= tries the text keys as a coding slip leaves them: in UTF-16, with the terminating zero, filled with spaces or with the text over again, or cut to the size of a pointer."

// raw turns hex digits into the bytes they stand for, for the examples.
func raw(s string) string {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return string(b)
}

// tags joins the non-empty parts of a variant name.
func tags(parts ...string) string {
	var out []string
	for _, p := range parts {
		if p != "" {
			out = append(out, p)
		}
	}
	return strings.Join(out, "_")
}

// ---- stream ciphers ----

type streamCipher struct {
	id, label, desc string
	ks              keySizes
	refs            []string
	examples        []Example
	extra           []ParamSpec
	nonce           bool                                    // the cipher takes a nonce, which is assumed to be all zero
	stream          func(key []byte, n int) ([]byte, error) // the first n bytes of keystream
}

func (c streamCipher) limits() string {
	other := "A different key gives unrelated bytes."
	if c.nonce {
		other = "A different key or a non-zero nonce gives unrelated bytes."
	}
	return "Matches only when the string starts at the given position of the keystream: by default position 0, the first bytes encrypted under that key. " +
		"Anything encrypted before the string moves it to another position, where this pattern will not match; offset=a-b writes one pattern for each position in a range. " + other
}

var offsetParam = ParamSpec{Name: "offset", Type: "range", Desc: "Position of the string in the encrypted data, or a range of positions (one pattern each)", Default: 0, Bounded: true, Min: 0, Max: 65535}

func (c streamCipher) transform() *Transform {
	c.ks.nonce = c.nonce
	return &Transform{ValueRefs: kdfRefs(), ID: c.id, Family: "crypto", Kind: Bytes, Label: c.label, Desc: c.desc + keysNote, Limits: c.limits(), Align: AlignStart, CaseSensitive: true, NamedIdents: true,
		Refs: c.refs, Examples: c.examples, MinLen: 4, // fewer bytes of ciphertext than that match everywhere
		Params:       append(append(append([]ParamSpec(nil), keyParams...), offsetParam), c.extra...),
		Check:        func(p Params) error { _, err := resolveKeys(p, c.id, c.ks); return err },
		FileKeyNotes: func(p Params) []string { return cipherKeyNotes(p, c.id, c.ks) },
		Apply: func(in []byte, p Params) ([]Variant, error) {
			keys, err := resolveKeys(p, c.id, c.ks)
			if err != nil {
				return nil, err
			}
			base := p.Int("drop") + 64*p.Int("counter")
			offsets := p.Expand("offset")
			last := offsets[len(offsets)-1].V
			var out []Variant
			for _, k := range keys {
				stream, err := c.stream(k.Bytes, base+last+len(in))
				if err != nil {
					return nil, err
				}
				for _, o := range offsets {
					b := make([]byte, len(in))
					for i, x := range in {
						b[i] = x ^ stream[base+o.V+i]
					}
					// drop= and counter= move the keystream, not the string: with offset 0 the
					// string is still the start of the encrypted data.
					limit := "only at the start of the encrypted data"
					if o.V > 0 {
						limit = fmt.Sprintf("only at position %d of the encrypted data", o.V)
					}
					if base > 0 {
						limit += fmt.Sprintf(", with the first %d keystream bytes skipped", base)
					}
					out = append(out, Variant{Bytes: b, Name: tags(k.Tag, offsetTag(o)), Limit: limit})
				}
			}
			return out, nil
		}}
}

func offsetTag(o Keyed) string {
	if o.Name == "" {
		return ""
	}
	return fmt.Sprintf("o%d", o.V)
}

func rc4Stream(key []byte, n int) ([]byte, error) {
	c, err := rc4.NewCipher(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, n)
	c.XORKeyStream(out, out)
	return out, nil
}

func chachaStream(key []byte, n int) ([]byte, error) {
	c, err := chacha20.NewUnauthenticatedCipher(key, make([]byte, chacha20.NonceSize))
	if err != nil {
		return nil, err
	}
	out := make([]byte, n)
	c.XORKeyStream(out, out)
	return out, nil
}

func salsaStream(key []byte, n int) ([]byte, error) {
	var k [32]byte
	var counter [16]byte // 8 bytes of nonce, then the block counter
	copy(k[:], key)
	out := make([]byte, n)
	salsa.XORKeyStream(out, out, &counter, &k)
	return out, nil
}

// ---- block ciphers ----

type blockCipher struct {
	id, label, desc string
	bs              int
	ks              keySizes
	refs            []string
	examples        []Example
	extra           []ParamSpec
	new             func(key []byte, p Params) (cipher.Block, error)
}

func blockLimits(bs int) string {
	return fmt.Sprintf("ECB: matches only when the string starts on a %d-byte block boundary of the plaintext, and only whole blocks of it are matched; with offset=0-%d there is one pattern for each position in a block, each without the leading bytes that share a block with unknown data; a position that leaves no whole block gets no pattern unless pad= names a padded form, and then only if at least 4 bytes of the string are in the padded block. "+
		"CBC: matches only when the string is the very start of the plaintext and the IV is the one tried: all zero, or what iv= names. "+
		"In ECB and CBC a string shorter than one block can match only as the end of the plaintext with its padding (pkcs7; nulpkcs7 when its terminating zero byte was encrypted with it), or followed by zero bytes up to the block boundary (zero, nul); pad=auto writes pkcs7 and zero for it, and pad=all or pad=nulpkcs7 the form with the terminator. "+
		"CTR, OFB: the string at the given position of the plaintext (offset=, by default the start), whatever its length and whatever follows it; anything encrypted before it under the same IV moves it to another position. "+
		"CFB, CFB8: only when the string is the very start of the plaintext, whatever follows it. Inside the first block CTR, OFB and CFB give the same bytes, so one pattern finds all three. "+
		"Each pattern's comment in the rule file says which case it is. A different key, IV or mode gives unrelated bytes.", bs, bs-1)
}

// modeRefs adds the document that defines the modes to the sources of a block cipher.
func modeRefs(refs []string) []string {
	for _, r := range refs {
		if r == refSP80038A {
			return refs
		}
	}
	return append(append([]string(nil), refs...), refSP80038A)
}

type padForm struct {
	name  string
	plain []byte
	limit string // what must follow the string
}

const (
	limitPKCS7 = ", and only as the end of the plaintext with PKCS#7 padding"
	limitZero  = ", and only when zero bytes follow it to the end of the block"
	limitNul   = ", and only when a zero byte and zeros to the end of the block follow it"
	limitNul7  = ", and only as the end of the plaintext with its terminating zero byte and PKCS#7 padding"
)

// padForms lists the plaintexts to encrypt for one string: its whole blocks alone (it may
// be followed by anything), or the string as the end of the plaintext with padding.
func padForms(body []byte, bs int, pad string) []padForm {
	whole := body[:len(body)/bs*bs]
	n := bs - len(body)%bs
	fill := func(b []byte) []byte { // zero bytes up to the next block boundary
		return append(append([]byte(nil), b...), make([]byte, (bs-len(b)%bs)%bs)...)
	}
	pkcs7 := append(append([]byte(nil), body...), bytes.Repeat([]byte{byte(n)}, n)...)
	zero := fill(body)
	nul := fill(append(append([]byte(nil), body...), 0))
	// The string with its terminator, then PKCS#7: strlen(s) + 1 given as the length to
	// CryptEncrypt or EVP_EncryptUpdate. A string that fills its block with the terminator
	// gets a whole block of padding after it.
	m := bs - (len(body)+1)%bs
	nul7 := append(append(append([]byte(nil), body...), 0), bytes.Repeat([]byte{byte(m)}, m)...)
	switch pad {
	case "none":
		if len(whole) > 0 {
			return []padForm{{"", whole, ""}}
		}
	case "pkcs7":
		return []padForm{{"", pkcs7, limitPKCS7}}
	case "zero":
		return []padForm{{"", zero, limitZero}}
	case "nul":
		return []padForm{{"", nul, limitNul}}
	case "nulpkcs7":
		return []padForm{{"", nul7, limitNul7}}
	case "auto":
		if len(whole) > 0 {
			return []padForm{{"blk", whole, ""}}
		}
		return []padForm{{"pkcs7", pkcs7, limitPKCS7}, {"zero", zero, limitZero}}
	case "all":
		out := []padForm{{"pkcs7", pkcs7, limitPKCS7}, {"zero", zero, limitZero}, {"nul", nul, limitNul}, {"nulpkcs7", nul7, limitNul7}}
		if len(whole) > 0 {
			out = append([]padForm{{"blk", whole, ""}}, out...)
		}
		return out
	}
	return nil
}

// minTail is the fewest bytes of the string a padded block must hold when the bytes
// before them went into an earlier block: the same four the stream modes ask for.
const minTail = 4

// encryptBlocks encrypts whole blocks, in CBC under the IV.
func encryptBlocks(blk cipher.Block, mode string, plain, iv []byte) []byte {
	out := make([]byte, len(plain))
	if mode == "cbc" {
		cipher.NewCBCEncrypter(blk, iv).CryptBlocks(out, plain)
		return out
	}
	for i := 0; i < len(plain); i += blk.BlockSize() {
		blk.Encrypt(out[i:], plain[i:])
	}
	return out
}

func (c blockCipher) sizes(p Params) keySizes {
	ks := c.ks
	if b := p.Str("bits"); b != "" && b != "all" {
		n, _ := strconv.Atoi(b) // one of the sizes the parameter lists: checked when the step was resolved
		ks.every, ks.fixed = ks.fixed, []int{n / 8}
	}
	if chained(p.Str("mode")) {
		ks.iv = c.bs
	}
	return ks
}

func (c blockCipher) transform() *Transform {
	params := append([]ParamSpec(nil), keyParams...)
	params = append(params, modeParam, ivParam,
		enum("pad", "ECB and CBC: what is encrypted. none: the whole blocks of the string, whatever follows it. pkcs7, zero, nul, nulpkcs7: the string as the end of the plaintext, padded (nul: a zero byte, then zeros; "+
			"nulpkcs7: the terminating zero byte, then PKCS#7 padding, as code that encrypts strlen + 1 bytes with CryptEncrypt or EVP gives). "+
			"auto: none when the string fills a block, else pkcs7 and zero (at offset 0 only). all: every form", "auto", "auto", "none", "pkcs7", "zero", "nul", "nulpkcs7", "all"),
		ParamSpec{Name: "offset", Type: "range", Desc: fmt.Sprintf("ECB: position of the string within a block, 0-%d. CTR, OFB: its position in the plaintext. Or a range (one pattern each)", c.bs-1), Default: 0, Bounded: true, Min: 0, Max: 65535},
		counterParam)
	params = append(params, c.extra...)
	return &Transform{ValueRefs: kdfRefs(), ID: c.id, Family: "crypto", Kind: Bytes, Label: c.label, Desc: c.desc + modesNote + keysNote, Limits: blockLimits(c.bs), Align: AlignBlock, CaseSensitive: true, NamedIdents: true,
		Refs: modeRefs(c.refs), Examples: c.examples, MinLen: 1, Params: params,
		Check: func(p Params) error {
			if err := checkMode(p, c.bs); err != nil {
				return err
			}
			_, err := resolveKeys(p, c.id, c.sizes(p))
			return err
		},
		FileKeyNotes: func(p Params) []string { return cipherKeyNotes(p, c.id, c.sizes(p)) },
		Apply: func(in []byte, p Params) ([]Variant, error) {
			keys, err := resolveKeys(p, c.id, c.sizes(p))
			if err != nil {
				return nil, err
			}
			mode := p.Str("mode")
			if streamed(mode) && len(in) < 4 {
				return nil, SkipError(fmt.Sprintf("%s gives as many bytes as the string has, and fewer than 4 match everywhere, skipped", mode))
			}
			var out []Variant
			short := false // a position was passed over because too little of the string is in its padded block
			for _, k := range keys {
				blk, err := c.new(k.Bytes, p)
				if err != nil {
					return nil, err
				}
				seen := map[string]bool{}
				if streamed(mode) {
					vs, err := applyStreamed(blk, k, in, p, seen)
					if err != nil {
						return nil, err
					}
					out = append(out, vs...)
					continue
				}
				ivs := []iv{{}}
				if mode == "cbc" {
					if ivs, err = ivsFor(p.Str("iv"), k, c.bs); err != nil {
						return nil, err
					}
				}
				for _, o := range p.Expand("offset") {
					skip := (c.bs - o.V) % c.bs // bytes that share a block with whatever precedes the string
					if skip >= len(in) || (p.Str("pad") == "auto" && o.V != 0 && len(in)-skip < c.bs) {
						continue // nothing whole to match here; the padded forms are for a string that starts its block
					}
					if skip > 0 && len(in)-skip < minTail {
						short = true
						continue // a padded block with this little of the string in it is the ciphertext of any string that ends the same way
					}
					where := fmt.Sprintf("only on a %d-byte block boundary of the plaintext", c.bs)
					if o.V != 0 {
						where = fmt.Sprintf("only at position %d of a %d-byte block; its first %d bytes are not matched", o.V, c.bs, skip)
					}
					for _, v := range ivs {
						if mode == "cbc" {
							where = "only at the very start of the plaintext, " + v.with
						}
						for _, f := range padForms(in[skip:], c.bs, p.Str("pad")) {
							ct := encryptBlocks(blk, mode, f.plain, v.bytes)
							if !seen[string(ct)] {
								seen[string(ct)] = true
								out = append(out, Variant{Bytes: ct, Name: tags(k.Tag, v.tag, offsetTag(o), f.name), Limit: where + f.limit})
							}
						}
					}
				}
			}
			if len(out) == 0 && short {
				return nil, SkipError(fmt.Sprintf("at this position fewer than %d bytes of the string are in the block that is padded, and that block is the same for every string ending in them, skipped", minTail))
			}
			if len(out) == 0 {
				return nil, SkipError(fmt.Sprintf("no whole %d-byte block of the string to encrypt at this position (use pad=pkcs7, zero or nul if the string is the entire plaintext), skipped", c.bs))
			}
			return out, nil
		}}
}

// wordSwapped turns a cipher that reads its block as big-endian 32-bit words into the
// little-endian form, which is what the reference C code does on x86 and ARM.
type wordSwapped struct{ b cipher.Block }

func swapWords(dst, src []byte) {
	for i := 0; i+4 <= len(src); i += 4 {
		dst[i], dst[i+1], dst[i+2], dst[i+3] = src[i+3], src[i+2], src[i+1], src[i]
	}
}

func (w wordSwapped) BlockSize() int { return w.b.BlockSize() }
func (w wordSwapped) Encrypt(dst, src []byte) {
	var t [8]byte
	swapWords(t[:], src[:8])
	w.b.Encrypt(t[:], t[:])
	swapWords(dst, t[:])
}
func (w wordSwapped) Decrypt(dst, src []byte) {
	var t [8]byte
	swapWords(t[:], src[:8])
	w.b.Decrypt(t[:], t[:])
	swapWords(dst, t[:])
}

var endianParam = enum("endian", "Byte order of the 32-bit words of key and data. little: the reference C code on x86, x64 and ARM. big: network order, and big-endian processors", "little", "little", "big")

// teaLike builds a TEA-family block cipher in either byte order.
func teaLike(new func(key []byte) (cipher.Block, error)) func([]byte, Params) (cipher.Block, error) {
	return func(key []byte, p Params) (cipher.Block, error) {
		if p.Str("endian") == "big" {
			return new(key)
		}
		k := make([]byte, len(key))
		swapWords(k, key)
		b, err := new(k)
		return wordSwapped{b}, err
	}
}

// ---- XXTEA ----

// xxtea encrypts v in place with the Corrected Block TEA of Wheeler and Needham (1998).
func xxtea(v []uint32, k [4]uint32) {
	const delta = 0x9e3779b9
	n := len(v)
	var sum uint32
	z := v[n-1]
	for rounds := 6 + 52/n; rounds > 0; rounds-- {
		sum += delta
		e := sum >> 2 & 3
		for p := 0; p < n; p++ {
			y := v[(p+1)%n]
			v[p] += ((z>>5 ^ y<<2) + (y>>3 ^ z<<4)) ^ ((sum ^ y) + (k[uint32(p)&3^e] ^ z))
			z = v[p]
		}
	}
}

func xxteaApply(in []byte, p Params) ([]Variant, error) {
	keys, err := resolveKeys(p, "xxtea", keySizes{fixed: []int{16}})
	if err != nil {
		return nil, err
	}
	var order interface {
		binary.ByteOrder
		binary.AppendByteOrder
	} = binary.LittleEndian
	if p.Str("endian") == "big" {
		order = binary.BigEndian
	}
	padded := append(append([]byte(nil), in...), make([]byte, (4-len(in)%4)%4)...)
	if p.Bool("length") {
		padded = order.AppendUint32(padded, uint32(len(in)))
	}
	if len(padded) < 8 {
		return nil, SkipError("XXTEA needs at least two 32-bit words: a string of 5 bytes or more, or length=true, skipped")
	}
	var out []Variant
	for _, key := range keys {
		var k [4]uint32
		for i := range k {
			k[i] = order.Uint32(key.Bytes[4*i:])
		}
		v := make([]uint32, len(padded)/4)
		for i := range v {
			v[i] = order.Uint32(padded[4*i:])
		}
		xxtea(v, k)
		b := make([]byte, 0, len(padded))
		for _, w := range v {
			b = order.AppendUint32(b, w)
		}
		out = append(out, Variant{Bytes: b, Name: key.Tag, Limit: "only as the entire plaintext"})
	}
	return out, nil
}

const (
	refRFC6229   = "https://www.rfc-editor.org/rfc/rfc6229"
	refRFC8439   = "https://www.rfc-editor.org/rfc/rfc8439"
	refSalsa     = "https://cr.yp.to/snuffle/spec.pdf"
	refFIPS197   = "https://csrc.nist.gov/pubs/fips/197/final"
	refFIPS46    = "https://csrc.nist.gov/files/pubs/fips/46-3/final/docs/fips46-3.pdf"
	refSP80067   = "https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-67r2.pdf"
	refBlowfish  = "https://www.schneier.com/academic/blowfish/"
	refBlowfishV = "https://www.schneier.com/wp-content/uploads/2015/12/vectors-2.txt"
	refTEA       = "https://www.cix.co.uk/~klockstone/tea.pdf"
	refXTEA      = "https://www.cix.co.uk/~klockstone/xtea.pdf"
	refXXTEA     = "https://www.cix.co.uk/~klockstone/xxtea.pdf"
	refTEAVect   = "http://www.cix.co.uk/~klockstone/teavect.htm"
	refECRYPT    = "https://www.ecrypt.eu.org/stream/salsa20pf.html"
)

func init() {
	bitsParam := enum("bits", "Key size: 128, 192, 256, or all three. Of the key sets and of keys shorter than a key size it leaves the ones of that size; a key given with key= is padded to it", "all", "all", "128", "192", "256")
	register(
		streamCipher{id: "rc4", examples: []Example{{"rc4(key=Key)", "Plaintext", raw("bbf316e8d940af0ad3")}, {"rc4", "kernel32.dll", raw("b57dfb2fc65b6e08a462720b")}}, label: "RC4", ks: keySizes{min: 1, max: 256, nominal: 16}, refs: []string{refRFC6229}, stream: rc4Stream,
			desc: "The string encrypted with RC4. RC4 has no nonce: the same key always gives the same keystream, so a string that is the first thing encrypted under a default key always comes out as the same bytes. " +
				"drop=n is RC4-drop[n], which throws away the first n keystream bytes (768, 3072 and 4096 are usual). Generated keys are 16 bytes long; an all-zero or all-0xff key gives the same output at any length.",
			extra: []ParamSpec{{Name: "drop", Type: "int", Desc: "Keystream bytes thrown away before encrypting (RC4-drop[n])", Default: 0, Bounded: true, Min: 0, Max: 65536}},
		}.transform(),
		streamCipher{id: "chacha20", examples: []Example{{"chacha20", "kernel32.dll", raw("1ddd92c3c59d0ea26e390689")}}, label: "ChaCha20, all-zero nonce", ks: keySizes{fixed: []int{32}, exact: true}, refs: []string{refRFC8439}, stream: chachaStream, nonce: true,
			desc: "The string encrypted with ChaCha20 (20 rounds, 256-bit key) under an all-zero nonce, from block counter 0. With a zero nonce and counter the original 64-bit-nonce form and the RFC 8439 96-bit-nonce form are the same. " +
				"counter=1 starts one 64-byte block in, which is where ChaCha20-Poly1305 begins encrypting. Only 256-bit keys: the 128-bit form sets the cipher up differently, so a shorter key is refused, not padded, and the text keys of the common set are left out.",
			extra: []ParamSpec{{Name: "counter", Type: "int", Desc: "Starting block counter; each block is 64 bytes of keystream", Default: 0, Bounded: true, Min: 0, Max: 1023}},
		}.transform(),
		streamCipher{id: "salsa20", examples: []Example{{"salsa20", "kernel32.dll", raw("f1f28435fe204129b86e0b4d")}}, label: "Salsa20, all-zero nonce", ks: keySizes{fixed: []int{32}, exact: true}, refs: []string{refSalsa, refECRYPT}, stream: salsaStream, nonce: true,
			desc:  "The string encrypted with Salsa20/20 (256-bit key) under an all-zero 64-bit nonce, from block counter 0. Only 256-bit keys: the 128-bit form sets the cipher up differently, so a shorter key is refused, not padded, and the text keys of the common set are left out. XSalsa20 is not covered.",
			extra: []ParamSpec{{Name: "counter", Type: "int", Desc: "Starting block counter; each block is 64 bytes of keystream", Default: 0, Bounded: true, Min: 0, Max: 1023}},
		}.transform(),

		blockCipher{id: "aes", examples: []Example{{"aes(bits=128,pad=pkcs7)", "kernel32.dll", raw("e7e669b303359431049c4971bd3d07f6")}, {`aes(key="YELLOW SUBMARINE",pad=none)`, "VirtualAllocEx!!", raw("2e42bf348892d71bcfd3b73df899ea3c")}}, label: "AES, in ECB, CBC, CTR, OFB or CFB", bs: 16, ks: keySizes{fixed: []int{16, 24, 32}}, refs: []string{refFIPS197, refSP80038A}, extra: []ParamSpec{bitsParam},
			desc: "The string encrypted with AES-128, AES-192 and AES-256. The generated key sets (null, ff, seq, ascii) are tried at all three key sizes unless bits= names one. A key given with key=, in a keys file or in the common set that is 16, 24 or 32 bytes long is a key of that size and is tried at no other; " +
				"a key of any other length, a password, is padded with zero bytes to each size that holds it. key= with bits= pads the key to that one size.",
			new: func(key []byte, _ Params) (cipher.Block, error) { return aes.NewCipher(key) },
		}.transform(),
		blockCipher{id: "des", examples: []Example{{"des(pad=none)", "kernel32.dll", raw("dffc770b44ba3b89")}}, label: "DES, in ECB, CBC, CTR, OFB or CFB", bs: 8, ks: keySizes{fixed: []int{8}}, refs: []string{refFIPS46},
			desc: "The string encrypted with single DES. DES ignores the lowest bit of every key byte, so the all-zero key is also 01 01 01 … and all-0xff is also fe fe fe ….",
			new:  func(key []byte, _ Params) (cipher.Block, error) { return des.NewCipher(key) },
		}.transform(),
		blockCipher{id: "des3", examples: []Example{{"des3(key=hex:0123456789abcdeffedcba9876543210,pad=none)", "kernel32.dll", raw("0f1958a30b4586f8")}}, label: "Triple DES, in ECB, CBC, CTR, OFB or CFB", bs: 8, ks: keySizes{fixed: []int{16, 24}, canon: func(k []byte) []byte { return append(append([]byte(nil), k...), k[:24-len(k)]...)[:24] }}, refs: []string{refSP80067},
			desc: "The string encrypted with Triple DES (encrypt, decrypt, encrypt): a 24-byte key, or a 16-byte key used as K1 K2 K1. When the three parts are equal, as in an all-zero key, Triple DES is single DES and the pattern is the same as the des one.",
			new: func(key []byte, _ Params) (cipher.Block, error) {
				if len(key) == 16 {
					key = append(append([]byte(nil), key...), key[:8]...)
				}
				return des.NewTripleDESCipher(key)
			},
		}.transform(),
		blockCipher{id: "blowfish", examples: []Example{{"blowfish(pad=none)", "kernel32.dll", raw("5086ab11a510e4d9")}}, label: "Blowfish, in ECB, CBC, CTR, OFB or CFB", bs: 8, ks: keySizes{min: 1, max: 56, nominal: 16}, refs: []string{refBlowfish, refBlowfishV},
			desc: "The string encrypted with Blowfish (16 rounds; each block read as two big-endian 32-bit words, as OpenSSL and most libraries do; code that loads the words little-endian is not covered). Keys can be 1 to 56 bytes; generated keys are 16 bytes long, and an all-zero or all-0xff key gives the same output at any length.",
			new:  func(key []byte, _ Params) (cipher.Block, error) { return blowfishCipher(key) },
		}.transform(),
		blockCipher{id: "tea", examples: []Example{{"tea(pad=none)", "kernel32.dll", raw("91469247f7e95c81")}, {"tea(pad=none,endian=big)", "kernel32.dll", raw("b845f90686b23d1d")}}, label: "TEA, in ECB, CBC, CTR, OFB or CFB", bs: 8, ks: keySizes{fixed: []int{16}}, refs: []string{refTEA, refTEAVect}, extra: []ParamSpec{endianParam},
			desc: "The string encrypted with the Tiny Encryption Algorithm (32 cycles, 128-bit key). Modified round counts or constants, which are common in malware, give unrelated bytes.",
			new:  teaLike(tea.NewCipher),
		}.transform(),
		blockCipher{id: "xtea", examples: []Example{{"xtea(pad=none)", "kernel32.dll", raw("9b8c77a2cb0ffcbf")}}, label: "XTEA, in ECB, CBC, CTR, OFB or CFB", bs: 8, ks: keySizes{fixed: []int{16}}, refs: []string{refXTEA}, extra: []ParamSpec{endianParam},
			desc: "The string encrypted with XTEA (32 cycles, 128-bit key). Modified round counts or constants give unrelated bytes.",
			new:  teaLike(func(key []byte) (cipher.Block, error) { return xtea.NewCipher(key) }),
		}.transform(),

		&Transform{ValueRefs: kdfRefs(), ID: "xxtea", Family: "crypto", Kind: Bytes, Label: "XXTEA over the whole string", Align: AlignStart, CaseSensitive: true, NamedIdents: true, MinLen: 1, Refs: []string{refXXTEA},
			Examples: []Example{{"xxtea", "kernel32.dll", raw("87ff7c2bb7c78eee337a9636")}, {"xxtea(length=true)", "kernel32.dll", raw("ee8f90f08fb7b72725f1e28bdeddc67d")}},
			Desc: "The string encrypted with XXTEA (Corrected Block TEA, 128-bit key). XXTEA treats the whole message as one block, so the string must be the entire plaintext: " +
				"it is padded with zero bytes to a multiple of 4, and with length=true its length is appended as one more word, which is what the widespread xxtea libraries do." + keysNote,
			Limits: "Matches only when the string is the entire plaintext: every output byte depends on every input byte, so a string inside a longer message cannot be matched at all. A different key gives unrelated bytes.",
			Params: append(append([]ParamSpec(nil), keyParams...), endianParam,
				ParamSpec{Name: "length", Type: "bool", Desc: "Append the length of the string as a final 32-bit word before encrypting", Default: false}),
			Check:        func(p Params) error { _, err := resolveKeys(p, "xxtea", keySizes{fixed: []int{16}}); return err },
			FileKeyNotes: func(p Params) []string { return cipherKeyNotes(p, "xxtea", keySizes{fixed: []int{16}}) },
			Apply:        xxteaApply},
	)
}

// blowfishBuilt counts the Blowfish key schedules built.
var blowfishBuilt atomic.Int64

// blowfishKept is how many key schedules are remembered: 4 KB each. The keys of the
// shipped sets are a few hundred; a run with more distinct keys than this starts over.
const blowfishKept = 2048

var (
	blowfishMu   sync.Mutex
	blowfishKeys = map[string]cipher.Block{}
)

// blowfishCipher is blowfish.NewCipher, remembering the result. The key schedule is 521
// block encryptions, far more than encrypting a string under it, and the same keys are
// tried on every input and in every mode. A scheduled cipher is not changed by use.
func blowfishCipher(key []byte) (cipher.Block, error) {
	blowfishMu.Lock()
	defer blowfishMu.Unlock()
	if blk, ok := blowfishKeys[string(key)]; ok {
		return blk, nil
	}
	blk, err := blowfish.NewCipher(key)
	if err != nil {
		return nil, err
	}
	blowfishBuilt.Add(1)
	if len(blowfishKeys) >= blowfishKept {
		clear(blowfishKeys)
	}
	blowfishKeys[string(key)] = blk
	return blk, nil
}
