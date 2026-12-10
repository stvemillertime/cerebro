package transform

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"strings"
)

// Keys for xorkey. Nobody can guess a real key, so these are the keys that need no
// guessing: counting sequences, the ASCII strings people type into sample code, the bytes
// rand() gives with no srand(), and a short list of hexspeak constants and example keys
// from widely copied documentation. A caller with a real key passes it as key=.

// Key is one key to try, with the tag that names it in a pattern identifier.
type Key struct {
	Tag   string
	Bytes []byte
}

// KeySet describes one named set of keys.
type KeySet struct {
	Name string `json:"name"`
	Desc string `json:"description"`
}

// KeySets lists the values the keys parameter of xorkey takes.
var KeySets = []KeySet{
	{"seq", "Counting sequences. seq0: 00 01 02 …; seq1: 01 02 03 …; nib: 01 23 45 67 89 ab cd ef fe dc ba 98 76 54 32 10; rep: 00 11 22 … ff."},
	{"ascii", "Typed-in text keys, each repeated or cut to the key size. hexlc: 0123456789abcdef; hexuc: 0123456789ABCDEF; dig1: 1234567890…; dig0: 0123456789…; alpha: abcdefgh…"},
	{"common", "A short list of hexspeak constants (DEADBEEF, CAFEBABE, BAADF00D, FEEDFACE, …) and example keys from widely copied documentation (see `cerebro list`), each at its own length."},
	{"rand", "Keys filled from the C library's rand() with no srand() before it, one byte from the low 8 bits of each call (key[i] = rand() % 256): the same bytes on every run. msvc: the Microsoft C runtime, 29 23 be 84 e1 6c d6 ae …; glibc: the GNU C library, 67 c6 69 73 51 ff 4a ec …. In neither default nor all: ask for it by name."},
	{"default", "seq and ascii together."},
	{"all", "default and common together."},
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
	Key    string `json:"key"`    // text, or hex digits after hex:
	Source string `json:"source"` // where the key is published
}

const (
	refCryptopals   = "https://cryptopals.com/sets/1/challenges/7"
	refPyCryptodome = "https://pycryptodome-master.readthedocs.io/en/latest/src/cipher/aes.html"
	refHexspeak     = "https://en.wikipedia.org/wiki/Hexspeak"
	ownFiller       = "filler constant, our own choice"
)

// CommonKeys is the common set. Every entry names where it is published. The rule for
// this set and for every generated one: nothing in them is the key of one malware family.
// A key belongs here when anybody might have typed it: a magic number or a constant that
// programmers fill memory with. No passwords or placeholder words: no malware report
// shows one used as a repeating-XOR key.
var CommonKeys = []CommonKey{
	// Hexspeak: magic numbers and fill values that spell words in hex digits.
	{"deadbeef", "hex:deadbeef", refHexspeak},
	{"cafebabe", "hex:cafebabe", refHexspeak},
	{"baadf00d", "hex:baadf00d", refHexspeak},
	{"feedface", "hex:feedface", refHexspeak},
	{"facefeed", "hex:facefeed", refHexspeak},
	{"deadc0de", "hex:deadc0de", refHexspeak},
	{"x8badf00d", "hex:8badf00d", refHexspeak},
	{"cafed00d", "hex:cafed00d", refHexspeak},
	{"deaddead", "hex:deaddead", refHexspeak},
	{"defec8ed", "hex:defec8ed", refHexspeak},
	{"fee1dead", "hex:fee1dead", refHexspeak},
	{"x1badb002", "hex:1badb002", refHexspeak},
	{"abadbabe", "hex:abadbabe", refHexspeak},
	{"abcd", "hex:abcd", ownFiller},
	{"yellowsub", "YELLOW SUBMARINE", refCryptopals},
	{"sixteen", "Sixteen byte key", refPyCryptodome},
}

// XorKeySets lists the key sets an xorkey step takes.
var XorKeySets = []string{"seq", "ascii", "common", "rand", "default", "all"}

// xorKeySizes are the lengths, in bytes, of the generated keys an xorkey step tries.
var xorKeySizes = []int{4, 8, 16}

// xorKeys lists the keys an xorkey step tries under a key set: the counting sequences and
// typed-in text of the generated sets and the rand() keys at 4, 8 and 16 bytes, and the
// common keys at their own length (XOR repeats a key, so nothing is padded). A key of one
// byte, or of one byte repeated, is left out: that is the xor modifier.
func xorKeys(set string) ([]Key, error) {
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
	default:
		names = []string{set}
	}
	for _, name := range names {
		if name == "common" {
			for _, c := range CommonKeys {
				b, _ := ParseKey(c.Key)
				add(c.Tag, b)
			}
			continue
		}
		for _, n := range xorKeySizes {
			for _, k := range generated(name, n) {
				add(fmt.Sprintf("%s_%d", k.Tag, n*8), k.Bytes)
			}
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no key of the set %s has two different bytes: a key of one byte is the xor modifier", set)
	}
	return out, nil
}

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
