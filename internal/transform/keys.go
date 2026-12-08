package transform

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"strings"
)

// Keys for the cipher transforms. Nobody can guess a real key, so these are the keys
// that need no guessing: all zero, all 0xff, counting sequences, the ASCII strings people
// type into sample code, and a short list of well-known passwords and published example
// keys. A caller with a real key passes it as key=, or many of them with --keys-file.

// Key is one key to try, with the tag that names it in a pattern identifier.
type Key struct {
	Tag   string
	Bytes []byte
	IV    []byte // the IV a derivation gives with the key, for CBC; nil for the all-zero one
	// Published is the IV published with an example key: iv=all tries it with that key.
	Published []byte
}

// KeySet describes one named set of keys.
type KeySet struct {
	Name string `json:"name"`
	Desc string `json:"description"`
}

// KeySets lists the values the keys parameter of a cipher takes.
var KeySets = []KeySet{
	{"null", "Every key byte zero."},
	{"ff", "Every key byte 0xff."},
	{"seq", "Counting sequences. seq0: 00 01 02 …; seq1: 01 02 03 …; nib: 01 23 45 67 89 ab cd ef fe dc ba 98 76 54 32 10; rep: 00 11 22 … ff."},
	{"ascii", "Typed-in text keys, each repeated or cut to the key size. hexlc: 0123456789abcdef; hexuc: 0123456789ABCDEF; dig1: 1234567890…; dig0: 0123456789…; alpha: abcdefgh…"},
	{"common", "A short list of very common passwords, placeholder words, filler constants (DEADBEEF, for rc4 and xorkey), and example keys from widely copied documentation and code, some with the IV published with them, which iv=all tries (see `cerebro list`). Text keys are padded with zero bytes to the key size, and to each key size where a cipher has several; a published key is tried at the size it has. With kdf= the passwords and placeholder words of this set are the ones a key is derived from."},
	{"rand", "Keys filled from the C library's rand() with no srand() before it, one byte from the low 8 bits of each call (key[i] = rand() % 256): the same bytes on every run. msvc: the Microsoft C runtime, 29 23 be 84 e1 6c d6 ae …; glibc: the GNU C library, 67 c6 69 73 51 ff 4a ec …. In neither default nor all: ask for it by name."},
	{"default", "null, ff, seq and ascii together."},
	{"all", "default and common together."},
	{"file", "Only the keys read from --keys-file."},
}

// asciiTexts is the typed-in text of the set ascii, as somebody types it before it is
// repeated or cut to a key size.
var asciiTexts = []struct{ tag, text string }{
	{"hexlc", "0123456789abcdef"},
	{"hexuc", "0123456789ABCDEF"},
	{"dig1", "1234567890"},
	{"dig0", "0123456789"},
	{"alpha", "abcdefghijklmnopqrstuvwxyz"},
}

func cycle(src string, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = src[i%len(src)]
	}
	return out
}

func count(n int, f func(i int) byte) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = f(i)
	}
	return out
}

// generated returns the keys of one of the generated sets at one key size.
func generated(set string, n int) []Key {
	switch set {
	case "null":
		return []Key{{Tag: "null", Bytes: make([]byte, n)}}
	case "ff":
		return []Key{{Tag: "ff", Bytes: bytes.Repeat([]byte{0xff}, n)}}
	case "seq":
		return []Key{
			{Tag: "seq0", Bytes: count(n, func(i int) byte { return byte(i) })},
			{Tag: "seq1", Bytes: count(n, func(i int) byte { return byte(i + 1) })},
			{Tag: "nib", Bytes: cycle("\x01\x23\x45\x67\x89\xab\xcd\xef\xfe\xdc\xba\x98\x76\x54\x32\x10", n)},
			{Tag: "rep", Bytes: count(n, func(i int) byte { return byte(i%16) * 0x11 })},
		}
	case "ascii":
		out := make([]Key, len(asciiTexts))
		for i, a := range asciiTexts {
			out[i] = Key{Tag: a.tag, Bytes: cycle(a.text, n)}
		}
		return out
	case "rand":
		return []Key{
			{Tag: "msvc", Bytes: randBytes(msvcRand(), n)},
			{Tag: "glibc", Bytes: randBytes(glibcRand(), n)},
		}
	}
	return nil
}

// CommonKey is one entry of the common set.
type CommonKey struct {
	Tag    string `json:"tag"`
	Key    string `json:"key"`            // text, or hex digits after hex:
	Source string `json:"source"`         // where the key is published
	Only   string `json:"only,omitempty"` // the steps the key is for, separated by commas; every step when empty
	// Password marks a word somebody types as a password: with kdf= a key is derived from
	// it. An example key or a filler constant is key bytes, and nobody hashes those.
	Password bool `json:"password,omitempty"`
	// IV is the IV published with an example key, text or hex digits after hex:; iv=all
	// tries it with that key, next to the IVs it tries with every key.
	IV string `json:"iv,omitempty"`
}

// For reports whether the key is tried by the step with this identifier.
func (c CommonKey) For(step string) bool {
	if c.Only == "" {
		return true
	}
	for _, id := range strings.Split(c.Only, ",") {
		if id == step {
			return true
		}
	}
	return false
}

// streamOnly is for the filler constants: values that end up as the key of an RC4 or a
// repeating XOR, and that as the key of a block cipher would be one more guess for each
// of some twenty pipelines.
const streamOnly = "rc4,xorkey"

const (
	refCommonPasswords = "https://en.wikipedia.org/wiki/List_of_the_most_common_passwords"
	refSP80038A        = "https://csrc.nist.gov/pubs/sp/800/38/a/final"
	refCryptopals      = "https://cryptopals.com/sets/1/challenges/7"
	refPyCryptodome    = "https://pycryptodome-master.readthedocs.io/en/latest/src/cipher/aes.html"
	refHexspeak        = "https://en.wikipedia.org/wiki/Hexspeak"
	refSecLists2025    = "https://github.com/danielmiessler/SecLists/blob/master/Passwords/Common-Credentials/2025-199_most_used_passwords.txt"
	refPyCrypto        = "https://github.com/pycrypto/pycrypto/blob/master/README"
	refGoCipher        = "https://go.dev/src/crypto/cipher/example_test.go"
	refJavaAESAnswer   = "https://stackoverflow.com/a/22445878"
	ownChoice          = "placeholder word, our own choice"
	ownFiller          = "filler constant, our own choice"
)

// CommonKeys is the common set. Every entry names where it is published. The rule for
// this set and for every generated one: nothing in them is the key of one malware family.
// A key belongs here when anybody might have typed it: a password, a placeholder, a
// constant that programmers fill memory with.
var CommonKeys = []CommonKey{
	{"password", "password", refCommonPasswords, "", true, ""},
	{"p123456", "123456", refCommonPasswords, "", true, ""},
	{"p12345678", "12345678", refCommonPasswords, "", true, ""},
	{"p123456789", "123456789", refCommonPasswords, "", true, ""},
	{"qwerty", "qwerty", refCommonPasswords, "", true, ""},
	{"abc123", "abc123", refCommonPasswords, "", true, ""},
	{"p111111", "111111", refCommonPasswords, "", true, ""},
	{"admin", "admin", refCommonPasswords, "", true, ""},
	{"letmein", "letmein", refCommonPasswords, "", true, ""},
	// The rest of the top ten of the most used passwords of 2025.
	{"p12345", "12345", refSecLists2025, "", true, ""},
	{"aa123456", "Aa123456", refSecLists2025, "", true, ""},
	{"p1234567890", "1234567890", refSecLists2025, "", true, ""},
	{"pass123", "Pass@123", refSecLists2025, "", true, ""},
	{"admin123", "admin123", refSecLists2025, "", true, ""},
	{"secret", "secret", ownChoice, "", true, ""},
	{"key", "key", ownChoice, "", true, ""},
	{"test", "test", ownChoice, "", true, ""},
	{"changeme", "changeme", ownChoice, "", true, ""},
	{"deadbeef", "hex:deadbeef", refHexspeak, streamOnly, false, ""},
	{"cafebabe", "hex:cafebabe", refHexspeak, streamOnly, false, ""},
	{"abcd", "hex:abcd", ownFiller, streamOnly, false, ""},
	{"yellowsub", "YELLOW SUBMARINE", refCryptopals, "", false, ""},
	{"sixteen", "Sixteen byte key", refPyCryptodome, "", false, ""},
	// Example AES keys that code copies from where they are published, with the IV published
	// with them. 1234567890123456 with the IV abcdefghijklmnop (seen in the Tycoon 2FA kit and
	// a Nimbus Manticore stager) and the OpenSSL wiki's key and IV are typed-in text keys and
	// IVs already (dig1, dig0 in the set ascii).
	{"pycrypto", "This is a key123", refPyCrypto, "aes", false, "This is an IV456"},
	{"gochange", "change this pass", refGoCipher, "aes", false, ""},
	{"gochange256", "change this password to a secret", refGoCipher, "aes", false, ""},
	{"bar12345", "Bar12345Bar12345", refJavaAESAnswer, "aes", false, ""},
	{"sp800a128", "hex:2b7e151628aed2a6abf7158809cf4f3c", refSP80038A, "aes", false, ""},
	{"sp800a192", "hex:8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b", refSP80038A, "aes", false, ""},
	{"sp800a256", "hex:603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4", refSP80038A, "aes", false, ""},
}

// fileKeysParam is where a step's parameters carry the keys read from --keys-file. No
// parameter that can be written in a pipeline has this name.
const fileKeysParam = "\x00keys-file"

// SetFileKeys gives a step the keys of --keys-file. They are tried by every cipher step
// that uses a key set, and alone by keys=file. The keys belong to the run that read them,
// not to the process: two runs side by side each see their own.
func (p Params) SetFileKeys(keys []Key) {
	if len(keys) > 0 {
		p[fileKeysParam] = keys
	}
}

func (p Params) fileKeys() []Key { k, _ := p[fileKeysParam].([]Key); return k }

// ReadKeys reads a keys file: one key per line, as text or as hex digits after hex:.
// Blank lines and lines that start with # are skipped; spaces inside or at the end of a
// text key are part of the key. Tags are f<line number>.
func ReadKeys(r io.Reader) ([]Key, error) {
	var out []Key
	sc := bufio.NewScanner(r)
	sc.Buffer(nil, 1<<20)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimRight(sc.Text(), "\r")
		if n == 1 {
			line = strings.TrimPrefix(line, "\ufeff") // a byte-order mark, as Windows editors write
		}
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
			continue
		}
		b, err := ParseKey(line)
		if err != nil {
			return nil, fmt.Errorf("line %d: %v", n, err)
		}
		out = append(out, Key{Tag: fmt.Sprintf("f%d", n), Bytes: b})
	}
	if err := sc.Err(); err == bufio.ErrTooLong {
		return nil, fmt.Errorf("a line is longer than 1 MB: a keys file has one key per line")
	} else if err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no keys found")
	}
	return out, nil
}

// keySizes says what key lengths a cipher takes.
type keySizes struct {
	fixed    []int                   // the allowed lengths, ascending; nil when any length from min to max will do
	every    []int                   // all the lengths the cipher has, when the step asks for some of them (bits=); nil when fixed is all of them
	min, max int                     // for a cipher with a key of any length
	nominal  int                     // the length of the generated keys for such a cipher
	exact    bool                    // a shorter key is not padded: the cipher treats short keys differently, in a way not covered here
	canon    func(key []byte) []byte // the key as the cipher uses it, when two different keys can be the same key
	iv       int                     // the length of the IV when the step encrypts in a mode that takes one, where a derivation may give one; 0 otherwise
	nonce    bool                    // the cipher takes a nonce, assumed all zero: a derivation that would give one is left out
}

func (ks keySizes) String() string {
	if ks.fixed == nil {
		return fmt.Sprintf("%d to %d bytes", ks.min, ks.max)
	}
	parts := make([]string, len(ks.fixed))
	for i, n := range ks.fixed {
		parts[i] = fmt.Sprint(n)
	}
	return strings.Join(parts, ", ") + " bytes"
}

// fit makes a key the cipher can take: as it is when the length is allowed, padded with
// zero bytes to the next allowed length when it is shorter. ok is false when it is too long.
func (ks keySizes) fit(b []byte) (key []byte, ok bool) {
	if ks.fixed == nil {
		return b, len(b) >= ks.min && len(b) <= ks.max
	}
	for _, n := range ks.fixed {
		if len(b) == n || (len(b) < n && !ks.exact) {
			return append(append(make([]byte, 0, n), b...), make([]byte, n-len(b))...), true
		}
	}
	return nil, false
}

// fits lists the keys the cipher takes for a key as somebody wrote it down. A key of one
// of the cipher's own lengths is that key and no other: YELLOW SUBMARINE is an AES-128
// key, and filled with zero bytes to 24 it is a key nobody uses. Any other key is a
// password copied into a zeroed buffer, and the buffer can be the key of any size that
// holds it: one key for each allowed length above its own.
func (ks keySizes) fits(b []byte) [][]byte {
	if ks.fixed == nil {
		if len(b) >= ks.min && len(b) <= ks.max {
			return [][]byte{b}
		}
		return nil
	}
	own := ks.every
	if own == nil {
		own = ks.fixed
	}
	for _, n := range own {
		if len(b) != n {
			continue
		}
		for _, m := range ks.fixed {
			if m == n {
				return [][]byte{append([]byte(nil), b...)}
			}
		}
		return nil
	}
	if ks.exact {
		return nil
	}
	var out [][]byte
	for _, n := range ks.fixed {
		if len(b) < n {
			out = append(out, append(append(make([]byte, 0, n), b...), make([]byte, n-len(b))...))
		}
	}
	return out
}

// sized names each key of fits: the tag alone for one key, the tag and the key size in
// bits when the key was filled to several sizes.
func sized(tag string, keys [][]byte) []Key {
	out := make([]Key, len(keys))
	for i, k := range keys {
		out[i] = Key{Tag: tag, Bytes: k}
		if len(keys) > 1 {
			out[i].Tag = tags(tag, fmt.Sprint(len(k)*8))
		}
	}
	return out
}

var keyParams = []ParamSpec{
	{Name: "key", Type: "string", Desc: "One key: text, or hex digits after hex: (hex:00112233). A key shorter than the cipher takes is padded with zero bytes, as code that copies a password into a zeroed buffer does; " +
		"where the cipher has several key sizes it is padded to each one above its length, one pattern for each (tags 128, 192, 256), and a key that has one of those sizes already is used at that size alone"},
	{Name: "keys", Type: "enum", Desc: "A set of keys to try when no key is given, one pattern for each (null when left out). Keys from --keys-file are added to any set. In a pattern identifier each key has a tag (null, seq0, hexlc, password, f3 for line 3 of the keys file), followed by the key size in bits when the cipher has several",
		Values: []string{"null", "ff", "seq", "ascii", "common", "rand", "default", "all", "file"}},
	{Name: "kdf", Type: "enum", Desc: "Derive the key from a password, as code that hashes a password before it encrypts does (see `cerebro list`). md5, sha1, sha256: the digest, cut to the key size, and to each key size it fills where a cipher has several. capi: Windows CryptDeriveKey over MD5 and SHA-1. " +
		"evp: OpenSSL EVP_BytesToKey without salt over MD5 and SHA-256, with its IV in every mode that takes one. all: every one. The passwords are the empty one, the passwords of the common set (keys=common or all), the keys of --keys-file, or the one given with key=; a set that holds no passwords (null, ff, seq, ascii, rand, default) is refused; " +
		"the keys themselves are then not tried, which the step without kdf does. In a pattern identifier the derivation follows the password (password_md5, empty_capisha1)",
		Default: "none", Values: kdfNames()},
	{Name: "shape", Type: "enum", Desc: "Try text keys in the shapes a coding slip gives them, in place of the keys as they are (see `cerebro list`). utf16: the text as UTF-16LE. utf16nul, nul: with its terminating zero, as sizeof counts it. " +
		"repeat, space: filled to the key size with the text over again or with spaces, where the step alone fills with zero bytes. ptr: cut to the 4 or 8 bytes of sizeof(pointer). all: every one. " +
		"The text keys are the one given with key=, the passwords of the common set, the typed-in text of the set ascii, and the keys of --keys-file. With kdf= the shaped password is what gets hashed (utf16, utf16nul, nul, ptr). " +
		"In a pattern identifier the shape follows the key (password_u16, hexlc_ptr4, password_sp_128, password_u16_md5)",
		Default: "none", Values: shapeNames()},
}

// password is one password a key is derived from.
type password struct {
	tag   string
	bytes []byte
}

// derivedKeys lists the keys a cipher step tries under kdf=: every password under every
// derivation asked for that fits the cipher.
func derivedKeys(p Params, cipherID string, ks keySizes) ([]Key, error) {
	var pws []password
	set := p.Str("keys")
	if _, given := p["key"]; given {
		if set != "" {
			return nil, fmt.Errorf("give either key or keys, not both")
		}
		b, err := ParseKey(p.Str("key"))
		if err != nil {
			return nil, err
		}
		pws = []password{{"", b}}
	} else {
		switch set {
		case "file":
			if len(p.fileKeys()) == 0 {
				return nil, fmt.Errorf("keys=file needs a keys file: pass --keys-file FILE")
			}
		case "", "common", "all":
		default:
			// These sets hold key bytes; nobody hashes those. Taken with kdf= each of them
			// gave the empty password alone, under its own name.
			return nil, fmt.Errorf("keys=%s holds keys, not passwords, and kdf= derives the key from a password: with kdf= take keys=common or all for the passwords of the common set, keys=file, one password with key=, or leave keys out for the empty password alone", set)
		}
		if set != "file" {
			pws = append(pws, password{"empty", nil})
		}
		if set == "common" || set == "all" {
			for _, c := range CommonKeys {
				if c.Password && c.For(cipherID) {
					b, _ := ParseKey(c.Key)
					pws = append(pws, password{c.Tag, b})
				}
			}
		}
		for _, k := range p.fileKeys() {
			pws = append(pws, password{k.Tag, k.Bytes})
		}
	}
	kdf := p.Str("kdf")
	if shape := p.Str("shape"); shape != "" && shape != "none" {
		if shape == "repeat" || shape == "space" {
			return nil, fmt.Errorf("shape=%s fills a key to its size, and with kdf= the password is hashed at its own length: the shapes of a password are utf16, utf16nul, nul and ptr", shape)
		}
		if pws = shapedPasswords(pws, shape); len(pws) == 0 {
			return nil, fmt.Errorf("shape=%s changes none of the passwords: each is the password as it is, which the step without shape tries", shape)
		}
	}
	several := len(ks.fixed) > 1
	var out []Key
	for _, pw := range pws {
		seen := map[string]bool{}
		for _, d := range derivations {
			if (kdf != "all" && kdf != d.group) || !d.covers(cipherID) || (ks.nonce && d.group == "evp") {
				continue
			}
			for _, n := range d.sizes(ks) {
				key, iv := d.derive(cipherID, pw.bytes, n, ks.iv)
				if key == nil {
					continue
				}
				id := key
				if ks.canon != nil {
					id = ks.canon(key)
				}
				if seen[string(id)+"|"+string(iv)] {
					continue
				}
				seen[string(id)+"|"+string(iv)] = true
				tag := tags(pw.tag, d.tag)
				if several {
					tag += fmt.Sprintf("_%d", n*8)
				}
				out = append(out, Key{Tag: tag, Bytes: key, IV: iv})
			}
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("kdf=%s gives no key for %s, which takes keys of %s (see `cerebro list` for what each derivation is for)", kdf, cipherID, ks)
	}
	return out, nil
}

// fileKeyNotes names the keys of --keys-file a step leaves out, and why. The keys file
// serves the whole run, so a key written down for one cipher reaches every other cipher
// step too: leaving it out there is right, and saying nothing about it is not.
func fileKeyNotes(p Params, takes func([]byte) bool, why string) []string {
	var out []string
	for _, k := range p.fileKeys() {
		if !takes(k.Bytes) {
			out = append(out, fmt.Sprintf("%s (line %s, %d bytes)", k.Tag, strings.TrimPrefix(k.Tag, "f"), len(k.Bytes)))
		}
	}
	if len(out) == 0 {
		return nil
	}
	return []string{fmt.Sprintf("--keys-file: %s left out: %s", strings.Join(out, ", "), why)}
}

// cipherKeyNotes is fileKeyNotes for a cipher step, which tries the file's keys whenever
// it tries a set of keys as they are (not with key=, kdf= or shape=).
func cipherKeyNotes(p Params, cipherID string, ks keySizes) []string {
	if _, given := p["key"]; given {
		return nil
	}
	for _, name := range []string{"kdf", "shape"} {
		if v := p.Str(name); v != "" && v != "none" {
			return nil
		}
	}
	return fileKeyNotes(p, func(b []byte) bool { return len(ks.fits(b)) > 0 }, fmt.Sprintf("%s takes keys of %s", cipherID, ks))
}

// resolveKeys lists the keys a cipher step tries, each fitted to the cipher.
func resolveKeys(p Params, cipherID string, ks keySizes) ([]Key, error) {
	if kdf := p.Str("kdf"); kdf != "" && kdf != "none" {
		return derivedKeys(p, cipherID, ks)
	}
	if shape := p.Str("shape"); shape != "" && shape != "none" {
		return shapedKeys(p, cipherID, ks)
	}
	if _, given := p["key"]; given {
		s := p.Str("key")
		if p.Str("keys") != "" {
			return nil, fmt.Errorf("give either key or keys, not both")
		}
		b, err := ParseKey(s)
		if err != nil {
			return nil, err
		}
		if ks.every != nil { // a size asked for by name (bits=): the key is filled to it, whatever its own length
			k, ok := ks.fit(b)
			if !ok {
				return nil, fmt.Errorf("a key of %d bytes does not fit: %s takes %s here", len(b), cipherID, ks)
			}
			return []Key{{Tag: "", Bytes: k}}, nil
		}
		keys := sized("", ks.fits(b))
		if len(keys) == 0 {
			return nil, fmt.Errorf("a key of %d bytes does not fit: %s takes %s", len(b), cipherID, ks)
		}
		return keys, nil
	}
	set := p.Str("keys")
	if set == "" {
		set = "null"
	}
	var names []string
	switch set {
	case "default":
		names = []string{"null", "ff", "seq", "ascii"}
	case "all":
		names = []string{"null", "ff", "seq", "ascii", "common"}
	case "file":
		if len(p.fileKeys()) == 0 {
			return nil, fmt.Errorf("keys=file needs a keys file: pass --keys-file FILE")
		}
	default:
		names = []string{set}
	}
	sizes := ks.fixed
	if sizes == nil {
		sizes = []int{ks.nominal}
	}
	var out []Key
	seen := map[string]bool{}
	add := func(tag string, b []byte) {
		id := b
		if ks.canon != nil {
			id = ks.canon(b)
		}
		if !seen[string(id)] {
			seen[string(id)] = true
			out = append(out, Key{Tag: tag, Bytes: b})
		}
	}
	for _, name := range names {
		if name == "common" {
			for _, c := range CommonKeys {
				if !c.For(cipherID) {
					continue
				}
				b, _ := ParseKey(c.Key)
				var pub []byte
				if c.IV != "" {
					pub, _ = ParseKey(c.IV)
				}
				for _, k := range sized(c.Tag, ks.fits(b)) {
					add(k.Tag, k.Bytes)
					if pub != nil && len(out) > 0 && out[len(out)-1].Tag == k.Tag {
						out[len(out)-1].Published = pub
					}
				}
			}
			continue
		}
		for _, n := range sizes {
			for _, k := range generated(name, n) {
				tag := k.Tag
				if len(sizes) > 1 {
					tag += fmt.Sprintf("_%d", n*8)
				}
				add(tag, k.Bytes)
			}
		}
	}
	for _, k := range p.fileKeys() { // a key of the wrong length for this cipher is left out
		for _, f := range sized(k.Tag, ks.fits(k.Bytes)) {
			add(f.Tag, f.Bytes)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no key of the set %s fits: %s takes keys of %s", set, cipherID, ks)
	}
	return out, nil
}

// XorKeySets lists the key sets an xorkey step takes: those of the ciphers that hold a
// key of more than one byte value.
var XorKeySets = []string{"seq", "ascii", "common", "rand", "default", "all", "file"}

// xorKeySizes are the lengths, in bytes, of the generated keys an xorkey step tries.
var xorKeySizes = []int{4, 8, 16}

// xorKeys lists the keys an xorkey step tries under a key set: the counting sequences and
// typed-in text of the generated sets and the rand() keys at 4, 8 and 16 bytes, the common keys at their own
// length (XOR repeats a key, so nothing is padded), and the keys of --keys-file under any
// set. A key of one byte, or of one byte repeated, is left out: that is the xor modifier.
func xorKeys(set string, fileKeys []Key) ([]Key, error) {
	var out []Key
	seen := map[string]bool{}
	add := func(tag string, b []byte) {
		if len(b) > 1 && bytes.Count(b, b[:1]) != len(b) && !seen[string(b)] {
			seen[string(b)] = true
			out = append(out, Key{Tag: tag, Bytes: b})
		}
	}
	var names []string
	switch set {
	case "default":
		names = []string{"seq", "ascii"}
	case "all":
		names = []string{"seq", "ascii", "common"}
	case "file":
		if len(fileKeys) == 0 {
			return nil, fmt.Errorf("keys=file needs a keys file: pass --keys-file FILE")
		}
	default:
		names = []string{set}
	}
	for _, name := range names {
		if name == "common" {
			for _, c := range CommonKeys {
				if c.For("xorkey") {
					b, _ := ParseKey(c.Key)
					add(c.Tag, b)
				}
			}
			continue
		}
		for _, n := range xorKeySizes {
			for _, k := range generated(name, n) {
				add(fmt.Sprintf("%s_%d", k.Tag, n*8), k.Bytes)
			}
		}
	}
	for _, k := range fileKeys {
		add(k.Tag, k.Bytes)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no key of the set %s has two different bytes: a key of one byte is the xor modifier", set)
	}
	return out, nil
}
