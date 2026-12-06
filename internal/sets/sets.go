// Package sets defines the named groups of pipelines a caller can ask for.
package sets

import (
	"fmt"
	"sort"
	"strings"

	"github.com/stvemillertime/cerebro/internal/arch"
	"github.com/stvemillertime/cerebro/internal/hash"
	"github.com/stvemillertime/cerebro/internal/transform"
)

// Set is a named list of pipelines.
type Set struct {
	Name      string   `json:"name"`
	Desc      string   `json:"description"`
	Pipelines []string `json:"pipelines"`
}

var modifiers = []string{
	"base64", "base64wide", "wide | base64",
	"xor(1-255)", "wide | xor(1-255)",
}

// rearrangeMain is the part of the rearrange set that goes into the default set.
var rearrangeMain = []string{"reverse", "reverse | wide", "flipflop", "swap4", "swap8"}

// rearrange adds halves, which also matches where a string ending like the input sits
// directly before it (secur32.dllshell32.dll holds the halves of shell32.dll). utf16be is
// in no set: it matches ordinary UTF-16LE text that follows a zero byte.
var rearrange = cat(rearrangeMain, []string{"halves"})

var substitute = []string{"rot13", "rot47", "atbash", "fallchill", "caesar(1-25)"}

var arith = []string{"add(1-8)", "sub(1-8)", "rol(1-7)"}

var encodings = []string{
	"hex | nocase", "hex(style=space) | nocase", "hex(style=xesc) | nocase", "hex(style=0x) | nocase", "hex(style=0xs) | nocase",
	"reverse | hex | nocase",
	"decimal", "decimal(sep=comma)", "decimal(sep=commaspace)", "octal", "octal(style=space)", "binary", "binary(sep=none)",
	"url | nocase", "percentu | nocase", "percentu(unit=pair) | nocase", "uesc | nocase", "htmlent", "htmlent(radix=hex) | nocase",
	"base32", "ascii85", "base58", "reverse | base64", "base64x | reverse",
	// Layered, at a pattern or three each: encoded text under any single-byte XOR key.
	"base64x | xor(1-255)", "hex | xor(1-255)", "hex(case=upper) | xor(1-255)", "reverse | rot13",
}

// moreEncodings is what the encodings set adds to the short list above.
var moreEncodings = cat([]string{
	"base32(alphabet=hex)", "base32(alphabet=zbase32)", "base32(alphabet=crockford)",
	"z85", "base85", "base58(alphabet=ripple)", "base58(alphabet=flickr)", "base62", "base36 | nocase", "base45", "base91",
	"uuencode", "uuencode(zero=space)", "qp(mode=all) | nocase",
	"utf7", "utf16be | base64", "utf32le", "utf32be", "ebcdic", "ebcdic(cp=500)",
	"bcd", "nibbles", "nibbles(order=lo)", "nibbles(base=97) | nocase", "nibbles(base=97,order=lo) | nocase",
	"binary(bits=lsb)", "binary(sep=none,bits=lsb)", "nibswap | hex | nocase",
}, encodedTwice, alphabets())

// encodedTwice is one text encoding inside another.
var encodedTwice = []string{"base64x | base64", "hex | base64", "base64x | hex | nocase", "utf16le | base64x | base64"}

// layered is one scheme inside another, as loaders stack them: a byte-wise key under
// base64 or hex, base64 or hex under a byte-wise key, reversal around an encoding, and RC4
// under the keys that need no guessing with its output written as text.
var layered = cat(encodedTwice, []string{
	"xorb(1-255) | base64", "utf16le | xorb(1-255) | base64", "add(1-255) | base64", "xorb(1-255) | hex | nocase",
	"base64x | xor(1-255)", "hex | xor(1-255)", "hex(case=upper) | xor(1-255)", "hex | reverse | nocase",
	"reverse | rot13", "reverse | base64x | reverse", "base64x(alphabet=rot13) | reverse",
	"rc4(keys=all) | base64", "rc4(keys=all) | hex | nocase",
})

// alphabets lists base64 under every named alphabet that belongs to no malware family:
// as the YARA-X modifier where it accepts the alphabet (one pattern), written out per
// alignment where it does not.
func alphabets() []string { return alphabetsOf(false) }

func alphabetsOf(family bool) []string {
	var out []string
	for _, a := range transform.Base64Alphabets() {
		switch {
		case (a.Family != "") != family:
		case a.Name == "uu": // the uuencode step above
		case transform.ModifierAlphabet(a.Chars):
			out = append(out, "base64(alphabet="+a.Name+")")
		default:
			out = append(out, "base64x(alphabet="+a.Name+")")
		}
	}
	return out
}

// unkeyed are the classical ciphers and decoding schemes that need no key.
var unkeyed = []string{"rot5", "rot18", "xorprev"}

// decoded is the key-range family: every key of each byte-wise scheme. YARA-X's xor
// modifier carries all it can: one of the two keys of add-then-xor, the seed of a chained
// XOR, and the top bit of every other key (k+128 is k XOR 0x80), which halves each range.
var decoded = []string{
	"add(1-127) | xor(0-255)", "xorb(1-127) | add(1-4) | xor(0-255)", "xorb(1-127) | sub(1-4) | xor(0-255)",
	"xorinc(0-127) | xor(0-255)", "xordec(0-127) | xor(0-255)", "addinc(0-127) | xor(0-255)", "subinc(0-127) | xor(0-255)",
	"xorprev", "xorchain | xor(0-255)",
	"xor(1-255)", // plain single-byte XOR, which no pipeline above may match (it would match the plain string too)
	"neg | xor(0-255)", "bitrev | xor(0-255)", "rol(1-7) | xor(0-255)",
	// XOR that leaves zero and the key alone: plain text gives a pattern only for the keys
	// that occur in it, wide text one for every key.
	"xorskip(1-255)", "utf16le | xorskip(1-255)",
	// Every two-byte repeating key, at an even or an odd position, plain and wide.
	"xoralt(1-255) | xor(0-255)", "utf16le | xoralt(1-255) | xor(0-255)",
	// Keys that add up what they decode or what they read.
	"xorsum(0-127) | xor(0-255)", "seedadd(0-255)", "seedadd(0-255,op=add)", "seedadd(0-255,op=sub)",
	// Delta encoding and its inverse; the seed of a running sum is a constant added to every
	// byte, and adding 128 is XOR 0x80, so half the seeds under the xor modifier cover them all.
	"subprev", "utf16le | subprev", "addchain | xor(0-255)", "addchain | add(1-127) | xor(0-255)",
	"addxorinc(0-127) | xor(0-255)",
}

// compressed is a string as literals inside compressed data, for the formats that do not
// copy literals as they are. Wide text is left out: every second byte of it is zero, so
// all but the first wide string of a file is written as copies of earlier data.
var compressed = []string{"deflatefixed"}

// layout is every length-prefixed form.
func layout() []string {
	t, _ := transform.Get("lenprefix")
	var out []string
	for _, form := range t.Params[0].Values {
		if form == t.Params[0].Default {
			out = append(out, "lenprefix")
		} else {
			out = append(out, "lenprefix(form="+form+")")
		}
	}
	return out
}

// familyChains are the fixed chains of steps that reports give for a family. The source
// of each is in CREDITS.md and in the README.
var familyChains = []string{
	"add(0x7a) | xorb(0x25) | base64",           // LCPDot (Lazarus, Operation Dream Job): the C2 server information
	"base64x(alphabet=lowzero) | xor(0xff)",     // LOWZERO (TA413): the C2 field of the configuration, base64 and then NOT
	"rc4(key=CreateThread) | xor(0x77)",         // LOWKEY (APT41): backdoor traffic after its 16-byte header
	"addxorinc(0x27) | base64(alphabet=bs2005)", // BS2005 (Ke3chang): data sent to the C2 server, in the sample whose constant ESET gives
}

// seededHashes are API hashes with a starting value or a final XOR that a public source
// gives: the same algorithms as the hash set, with a constant taken from samples, so they
// are family data. The sources are in CREDITS.md and in the README.
var seededHashes = []string{
	"hash(fnv64a,case=lower,xor=6605813339339102567)", // SUNBURST: process, service and driver names
	"hash(poly31,case=or20,seed=0x6c6c6a62)",          // the reflective loader of Amatera Stealer and of a ClickFix chain: export names
	"hash(djb2,case=lower,seed=0x624)",                // HashDB djb2_lowercase
	"hash(djb2,case=upper,seed=5385)",                 // HashDB djb2_seed5385_upper
	"hash(djb2,case=upper,seed=3698)",                 // HashDB DJB2_Upper_3698
	"hash(djb2,case=upper,seed=4919)",                 // HashDB djb2_uppercase
	"hash(djb2,case=upper,seed=8952)",                 // HashDB mul21_add_seed_8952: PikaBot, February 2024
	"hash(djb2,seed=0x170f)",                          // HashDB mult21_add_170f
}

// apiHashes is the hash set: the name under every algorithm, as it is and in lower and
// upper case; the library half of block_api on its own; and block_api for the common
// libraries. Only the bare value: an instruction that holds a value holds its bytes, so
// the bare pattern finds it too, and a second pattern for the same value (| imm_x86)
// would let one constant count twice under --condition N.
func apiHashes() []string {
	var out []string
	for _, a := range hash.All() {
		for _, c := range []string{"", ",case=lower", ",case=upper"} {
			out = append(out, "hash("+a.ID+c+")")
		}
	}
	return append(out, "hash(ror13,case=upper,wide=true,nul=true)", // a library name as block_api hashes it
		"hash(blockapi,module=common)")
}

// families is the opt-in family data: base64 under each family alphabet, RC4 and
// repeating XOR under the family keys, bare and as base64 text, the fixed chains, and the
// family transforms, and the API hashes with a seed from samples.
func families() []string {
	out := alphabetsOf(true)
	out = append(out, "rc4(keys=families)", "rc4(keys=families) | base64", "xorkey(keys=families)", "xorkey(keys=families) | base64", "xorkey(keys=families) | hex | nocase", "utf16le | xorkey(keys=families)")
	out = append(out, familyChains...)
	out = append(out, seededHashes...)
	for _, t := range transform.All() {
		if t.Family == "family" {
			out = append(out, familyPipelines[t.ID]...)
		}
	}
	return out
}

// familyPipelines is how the families set uses each family transform.
var familyPipelines = map[string][]string{"bloodalchemy": {"bloodalchemy(1-255)"}, "sqcsvc": {"sqcsvc"}}

// crypto is every cipher under the default keys and the common ones. Block ciphers in ECB
// and in CBC with a zero IV; the padding form is chosen by the length of the string.
func crypto() []string {
	out := []string{"rc4(keys=all)", "chacha20(keys=all)", "chacha20(counter=1)", "salsa20(keys=all)"}
	for _, c := range []string{"aes", "des", "des3", "blowfish"} {
		out = append(out, c+"(keys=all)", c+"(keys=all,mode=cbc)")
	}
	for _, c := range []string{"tea", "xtea"} {
		for _, e := range []string{"", ",endian=big"} {
			out = append(out, c+"(keys=all"+e+")", c+"(keys=all,mode=cbc"+e+")")
		}
	}
	return append(out, "xxtea(keys=all)", "xxtea(keys=all,length=true)", "xxtea(keys=all,endian=big)", "xxtea(keys=all,endian=big,length=true)")
}

func ciphers() []string {
	out := cat(substitute, []string{"rot5", "rot18", "kbshift", "kbshift(dir=left)", "railfence(2-5)"})
	for _, a := range []int{3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25} { // a=1 is caesar, above
		out = append(out, fmt.Sprintf("affine(%d,0-25)", a))
	}
	return out
}

var script = []string{
	"fromcharcode", "fromcharcode(sep=commaspace)", "vbachr | nocase", "vbachr(spaces=false) | nocase", "pschar | nocase",
	"split", "split(quote=sq)", "caret", "backtick",
}

// stackMain is the short list of stack-string forms in the default set: the forms
// compilers emit most, for the four most common architectures.
var stackMain = []string{
	"stack_x86(store)", "stack_x86(store,size=4)", "stack_x86(push)", "stack_x86(mixed)",
	"stack_x64(store)", "stack_x64(mixed)", "stack_x64(load,size=8)",
	"stack_arm64(load)", "stack_arm64(load,size=4)",
	"stack_arm(load)", "stack_arm(load,size=4)", "stack_arm(load,size=4,order=rev)",
}

func has(list []int, n int) bool {
	for _, x := range list {
		if x == n {
			return true
		}
	}
	return false
}

// stackForms lists every stack-string form of one architecture.
func stackForms(a *arch.Arch) []string {
	id := "stack_" + a.ID
	var out []string
	main := "load"
	for _, form := range a.Forms() {
		switch form {
		case "store", "load", "rebase":
			if form == "store" {
				main = "store"
			}
			for _, n := range a.Sizes(form) {
				if !a.General(n) {
					continue // only small values fit: of use for UTF-16 below, not for text
				}
				out = append(out, fmt.Sprintf("%s(%s,size=%d)", id, form, n))
				if n >= 4 {
					out = append(out, fmt.Sprintf("%s(%s,size=%d,order=rev)", id, form, n))
				}
			}
		case "push":
			out = append(out, id+"(push)", id+"(push,nul=1)", id+"(push,nul=2)")
		case "mixed":
			out = append(out, id+"(mixed)", id+"(mixed,nul=1)", id+"(mixed,order=rev)")
		case "windowed":
			out = append(out, id+"(windowed)")
		case "callover":
			out = append(out, id+"(callover)", id+"(callover,nul=1)")
		}
	}
	// UTF-16 strings: the same forms over two bytes per character.
	wide := "utf16le"
	if a.DataBE {
		wide = "utf16be"
	}
	for _, n := range []int{2, 4} {
		if has(a.Sizes(main), n) {
			out = append(out, fmt.Sprintf("%s | %s(%s,size=%d)", wide, id, main, n))
		}
	}
	if main == "store" && has(a.Sizes("load"), 2) {
		out = append(out, fmt.Sprintf("%s | %s(load,size=2)", wide, id)) // a character per register
	}
	if has(a.Sizes("rebase"), 2) {
		out = append(out, fmt.Sprintf("%s | %s(rebase,size=2)", wide, id))
	}
	if main == "store" && has(a.Sizes("store"), 4) && !a.DataBE {
		out = append(out, fmt.Sprintf("utf32le | %s(store,size=4)", id)) // a character per dword
	}
	return out
}

// tightForms lists the encoded stack strings of one architecture: single-byte XOR and
// add under every key, over the byte-wise form and the 4-byte form.
func tightForms(a *arch.Arch) []string {
	id, main := "stack_"+a.ID, "load"
	if has(a.Sizes("store"), 1) {
		main = "store"
	}
	var out []string
	for _, enc := range []string{"xorb(1-255)", "add(1-255)"} {
		for _, n := range []int{1, 4} {
			if has(a.Sizes(main), n) && a.General(n) {
				out = append(out, fmt.Sprintf("%s | %s(%s,size=%d)", enc, id, main, n))
			}
		}
		if has(a.Sizes("rebase"), 1) {
			out = append(out, fmt.Sprintf("%s | %s(rebase,size=1)", enc, id))
		}
	}
	return out
}

func perArch(f func(*arch.Arch) []string) []string {
	var out []string
	for _, a := range arch.All() {
		out = append(out, f(a)...)
	}
	return out
}

func cat(lists ...[]string) []string {
	var out []string
	for _, l := range lists {
		out = append(out, l...)
	}
	return out
}

var all = []Set{
	{"default", "A compact everyday set: native YARA-X modifiers, rearrangements, letter substitutions and other ciphers with no key, small byte arithmetic, text encodings, script forms, and the main stack-string forms for x86, x64, arm64 and arm.",
		cat(modifiers, rearrangeMain, substitute, unkeyed, arith, encodings, script, stackMain)},
	{"modifiers", "Only what YARA-X does natively: base64 in its alignments and single-byte XOR, plain and wide. One pattern each.", modifiers},
	{"rearrange", "The same bytes in a different order.", rearrange},
	{"substitute", "Letter-substitution ciphers.", substitute},
	{"encodings", "Every encoding: hex, decimal, octal, binary, URL and escape forms; base32, base45, base58, base62, base85 and base91 with their alphabets; base64 under each named alphabet; uuencode, quoted-printable, UTF-7, UTF-32, EBCDIC; and encodings inside encodings.", cat(encodings, moreEncodings)},
	{"ciphers", "Classical ciphers: the letter substitutions, keyboard shift, rail fence, and the affine cipher under every key. Vigenère and a custom substitution alphabet need a key: use -t with vigenere(key) or subst(alphabet).", ciphers()},
	{"layered", "One scheme inside another, as loaders stack them: every single-byte XOR or add key under base64 or hex, base64 or hex text under every single-byte XOR key, reversal around base64 and ROT13, an encoding inside an encoding, and RC4 under the guess-free keys written as base64 or hex. " +
		"About 1,100 patterns per input. A byte-wise key under base64 is one pattern per key, because YARA-X does not combine its xor and base64 modifiers.", layered},
	{"decoded", "Decoded strings: byte-wise schemes a decoding loop undoes, under every key: add then xor, xor then add, rising and falling keys, chained xor, negation, bit reversal, rotation, every two-byte XOR key, XOR that skips zero and the key, keys that add up the bytes they decode or read, delta encoding and running sums, and add-and-XOR by position. " +
		"About 2,400 patterns for a 12-character input, after the keys that give the same pattern are merged; a longer input merges fewer. That is more than the default --max-patterns allows: raise it (--max-patterns 3000). A known multi-byte key goes in -t as xorkey(key).", decoded},
	{"compress", "Compressed strings: the string as a run of literals inside a DEFLATE block with fixed Huffman codes (zlib, gzip, zip), one pattern for each of the 8 bit positions it can start at. " +
		"LZ4, Snappy, LZO and stored DEFLATE blocks copy literals unchanged, so the plain string already matches there. Narrow by nature: only short compressed data uses the fixed codes, and a compressor writes a string as literals only where nothing in it repeats earlier data. 8 patterns per input.", compressed},
	{"layout", "Stored strings: the string with its length in front, as a one-byte, 2- or 4-byte or base-128 count, a COM BSTR, a .NET #US heap string and a Java class-file constant. Each matches only when the input is the whole stored string. 9 patterns per input, 8 below 128 bytes.", layout()},
	{"crypto", "Simple encryption under keys that need no guessing: RC4, ChaCha20, Salsa20, AES, DES, Triple DES, Blowfish, TEA, XTEA and XXTEA with all-zero, all-0xff, counting and typed-in ASCII keys, common passwords and published example keys; block ciphers in ECB and in CBC with a zero IV. " +
		"Narrow by nature: a pattern matches only under exactly these keys, and only when the string is at the start of the encrypted data (stream ciphers, CBC), is the whole of it (XXTEA), or starts on a block boundary (ECB). " +
		"A string shorter than one cipher block matches only when it also ends the plaintext or is followed by zero bytes. Each pattern's comment says which case it is; see `cerebro describe aes`. " +
		"About 450 to 650 patterns per input, so three inputs fit the default --max-patterns. Your own keys go in --keys-file or -t 'aes(key=…)'.", crypto()},
	{"families", "Opt-in family data: what public reports give for named malware families, each entry checked against its report. Base64 under the alphabets of Siesta, Seinup, ROADSWEEP and CHIMNEYSWEEP, LOWZERO, DarkGate, AstarionRAT and BS2005; " +
		"RC4 and repeating XOR under the keys of the families key set (see `cerebro list`), bare, as base64 and, for XOR, as hex text and over UTF-16; the fixed chains of LCPDot, LOWZERO, LOWKEY and BS2005; BLOODALCHEMY string entries under every key byte; the Lazarus SQCSVC traffic encoding; and API hashes with the constants of SUNBURST (FNV-1a, 64 bits, XOR), of the Amatera Stealer loader (times 31, seed 0x6C6C6A62) and of six djb2 variants in OALabs HashDB. " +
		"No other set but all, and no other key set, holds any of this. Narrow by nature: a pattern says a known family's scheme was used on your string, and the RC4 patterns match only at the start of the encrypted data. About 1,000 patterns for a 12-character input.", families()},
	{"hash", "Opt-in API hashing: the input as a name that code looks up by its hash. The value under ROR13, ROL7-XOR, djb2 and its XOR form, sdbm, FNV-1 and FNV-1a in 32 and 64 bits, CRC-32, CRC-32C, Jenkins one-at-a-time, Adler-32, MurmurHash3 and the times-31 hash, " +
		"each over the name as it is, in lower case and in upper case; and the block_api hash of Metasploit and Cobalt Strike for 12 common libraries. Each pattern is the bare value, which also matches where an instruction holds it; -t 'hash(ror13) | imm_x86' asks for the instruction itself. " +
		"Narrow by nature: a pattern is 4 or 8 bytes, so give several names and ask for more than one of them (--condition 2 or more). About 60 patterns per input. Seeds and other constants from samples are in the families set.", apiHashes()},
	{"script", "Script-language obfuscation: character-code calls, concatenation, escape characters.", script},
	{"stack", "Stack strings: every form for every architecture (narrow with --arch). The string is built on the stack by code, so these are hex patterns over instructions.", perArch(stackForms)},
	{"tight", "Tight strings: stack strings whose bytes are XORed or added to under every single-byte key, to be decoded in place. Up to 1,000 patterns per architecture and input: narrow with --arch and raise --max-patterns.", perArch(tightForms)},
}

// The set all is every pipeline of every other set, each once, in the order of the sets.
func init() {
	var ps []string
	seen := map[string]bool{}
	for _, s := range all {
		for _, p := range s.Pipelines {
			if !seen[p] {
				seen[p] = true
				ps = append(ps, p)
			}
		}
	}
	all = append(all, Set{"all", "Everything: every pipeline of every other set, the opt-in families and hash sets and tight strings included. " +
		"About 26,500 patterns per input for every architecture, far more than the default --max-patterns allows: raise it (--max-patterns 0 for no limit) and narrow with --arch. " +
		"The rules are divided over several files when they pass --max-atoms, as they do for more than one input, so write them with -o.", ps})
}

// All returns every set.
func All() []Set { return all }

// Names returns the set names, sorted.
func Names() []string {
	var out []string
	for _, s := range all {
		out = append(out, s.Name)
	}
	sort.Strings(out)
	return out
}

// Expand turns a comma-separated list of set names into pipelines.
func Expand(names string) ([]string, error) {
	var out []string
	for _, n := range strings.Split(names, ",") {
		n = strings.TrimSpace(n)
		if n == "" {
			continue
		}
		found := false
		for _, s := range all {
			if s.Name == n {
				out, found = append(out, s.Pipelines...), true
			}
		}
		if !found {
			return nil, fmt.Errorf("unknown set %q; available: %s", n, strings.Join(Names(), ", "))
		}
	}
	return out, nil
}
