// Package sets defines the named groups of pipelines a caller can ask for.
package sets

import (
	"fmt"
	"slices"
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

// NoCaseFlip writes every single-byte XOR step among pipes (xorb and xorskip over a range
// of keys that holds 0x20) as pipelines without that key: keys 1-31 and 33-255. It is for
// a run that asks to leave the key out (--no-xor-case): 0x20 turns text into the same
// text in the other case (VirtualAlloc into vIRTUALaLLOC), which a program may hold as it
// is. The xor modifier leaves 0x20 out of its own range in such a run (see
// pipeline.xorRanges), and a XOR over keys 0-255 after another step stays whole: there key
// 0 is that step alone.
func NoCaseFlip(pipes []string) []string {
	var out []string
	for _, p := range pipes {
		split := false
		for _, step := range []string{"xorb", "xorskip"} {
			if full := step + "(1-255)"; strings.Contains(p, full) {
				out = append(out, strings.Replace(p, full, step+"(1-31)", 1), strings.Replace(p, full, step+"(33-255)", 1))
				split = true
				break
			}
			if from := step + "(32-255)"; strings.Contains(p, from) {
				out = append(out, strings.Replace(p, from, step+"(33-255)", 1))
				split = true
				break
			}
		}
		if !split {
			out = append(out, p)
		}
	}
	return out
}

// rearrange is the rearrange set, all of it in the default set too. Two rearrangements
// are in no set. halves also matches where a string ending like the input sits directly
// before one starting like it, as Go lays out its string literals end to end with nothing
// between them (VirtualAllocVirtualQuery holds the halves of VirtualAlloc). utf16be
// matches ordinary UTF-16LE text that follows a zero byte, and so does utf16be | base64:
// it is little-endian base64 read one byte along. The chunk swaps are one pattern for each
// place the string can start in a chunk (2, 4 and 8 of them).
var rearrange = []string{"reverse", "reverse | wide", "flipflop", "swap4", "swap8"}

var substitute = []string{"rot13", "rot47", "atbash", "fallchill", "caesar(1-25)"}

var arith = []string{"add(1-8)", "sub(1-8)", "rol(1-7)"}

var encodings = []string{
	"hex | nocase", "hex(style=space) | nocase", "hex(style=xesc) | nocase", "hex(style=0x) | nocase", "hex(style=0xs) | nocase",
	"reverse | hex | nocase",
	"decimal", "decimal(sep=comma)", "decimal(sep=commaspace)", "octal", "octal(style=space)", "binary", "binary(sep=none)",
	"url | nocase", "url(mode=reserved) | nocase", "percentu | nocase", "percentu(unit=pair) | nocase", "uesc | nocase", "htmlent", "htmlent(radix=hex) | nocase",
	"base32", "ascii85", "base58", "reverse | base64", "base64x | reverse",
	// Layered, at a pattern or three each: encoded text under any single-byte XOR key.
	"base64x | xor(1-255)", "hex | xor(1-255)", "hex(case=upper) | xor(1-255)", "reverse | rot13",
}

// moreEncodings is what the encodings set adds to the short list above.
var moreEncodings = cat([]string{
	"base32(alphabet=hex)", "base32(alphabet=zbase32)", "base32(alphabet=crockford)",
	"z85", "base85", "base58(alphabet=ripple)", "base58(alphabet=flickr)", "base62", "base36 | nocase", "base45", "base91",
	"uuencode", "uuencode(zero=space)", "qp(mode=all) | nocase", "url(mode=component) | nocase",
	"utf7", "utf32le", "utf32be", "ebcdic", "ebcdic(cp=500)",
	"bcd", "nibbles", "nibbles(order=lo)", "nibbles(base=97) | nocase", "nibbles(base=97,order=lo) | nocase",
	"binary(bits=lsb)", "binary(sep=none,bits=lsb)", "nibswap | hex | nocase",
}, encodedTwice, alphabets())

// encodedTwice is one text encoding inside another.
var encodedTwice = []string{"base64x | base64", "hex | base64", "base64x | hex | nocase", "utf16le | base64x | base64"}

// layered is one scheme inside another, as loaders stack them: a byte-wise key under
// base64 or hex, base64 or hex under a byte-wise key, and reversal around an encoding.
var layered = cat(encodedTwice, []string{
	"xorb(1-255) | base64", "utf16le | xorb(1-255) | base64", "add(1-255) | base64", "xorb(1-255) | hex | nocase",
	"base64x | xor(1-255)", "hex | xor(1-255)", "hex(case=upper) | xor(1-255)", "hex | reverse | nocase",
	"reverse | rot13", "reverse | base64x | reverse", "base64x(alphabet=rot13) | reverse",
})

// alphabets lists base64 under every named alphabet that belongs to no malware family:
// as the YARA-X modifier where it accepts the alphabet (one pattern), written out per
// alignment where it does not.
func alphabets() []string {
	var out []string
	for _, a := range transform.Base64Alphabets() {
		switch {
		case a.Family != "": // from a report on one malware family: by name only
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
// Since NOT is XOR 0xff, three schemes are others under that modifier and are left out:
// negation is xorb(0x7f) then add(1), xor then sub(j) is xorb(k^0x7f) then add(j), and
// falling keys from k are rising keys from 127-k (TestNoSetPipelineAlwaysMerged).
// XOR then add takes every key of both: a top bit of either key is the modifier's XOR
// 0x80, so xorb(1-127) | add(1-127) | xor(0-255) is every XOR key with every add or
// subtract (TestDecodedSetCoversEveryKey).
var decoded = []string{
	"add(1-127) | xor(0-255)", "xorb(1-127) | add(1-127) | xor(0-255)",
	"xorinc(0-127) | xor(0-255)", "addinc(0-127) | xor(0-255)", "subinc(0-127) | xor(0-255)",
	"xorprev", "xorchain | xor(0-255)",
	"xor(1-255)", // plain single-byte XOR, which no pipeline above may match (it would match the plain string too)
	"bitrev | xor(0-255)", "rol(1-7) | xor(0-255)",
	// XOR that leaves zero and the key alone: plain text gives a pattern only for the keys
	// that occur in it, wide text one for every key. Keys 1-31 do not occur in text, so
	// for plain text they are plain XOR, which xor(1-255) already covers.
	"xorskip(32-255)", "utf16le | xorskip(1-255)",
	// Every two-byte repeating key, at an even or an odd position, plain and wide.
	"xoralt(1-255) | xor(0-255)", "utf16le | xoralt(1-255) | xor(0-255)",
	// Keys that add up what they decode or what they read.
	"xorsum(0-127) | xor(0-255)", "seedadd(0-255)", "seedadd(0-255,op=add)", "seedadd(0-255,op=sub)",
	// Delta encoding and its inverse; the seed of a running sum is a constant added to every
	// byte, and adding 128 is XOR 0x80, so half the seeds under the xor modifier cover them all.
	"subprev", "utf16le | subprev", "addchain | xor(0-255)", "addchain | add(1-127) | xor(0-255)",
	"addxorinc(0-127) | xor(0-255)",
	// Repeating XOR under the common keys and the counting sequences. The typed-in text keys
	// (keys=ascii, keys=all) are left to -t: they add about 110 patterns per input.
	"xorkey(keys=common)", "xorkey(keys=seq)",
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

// seededHashes are API hashes with a starting value or a final XOR that a public source
// gives: the algorithms of the hash set with a constant seen in samples, which other code
// can use again. They are part of the hash set. The sources are in CREDITS.md and in the README.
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
	out = append(out, "hash(ror13,case=upper,wide=true,nul=true)", // a library name as block_api hashes it
		"hash(blockapi,module=common)")
	return append(out, seededHashes...)
}

func ciphers() []string {
	out := cat(substitute, []string{"rot5", "rot18", "kbshift", "kbshift(dir=left)", "railfence(2-5)"})
	for _, a := range []int{3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25} { // a=1 is caesar, above
		out = append(out, fmt.Sprintf("affine(%d,0-25)", a))
	}
	return out
}

// script is the script set, all of it in the default set too. PHP reads a function's name
// in any case, so its chr() form is nocase; Python does not. shquote(at=every), a pattern
// for each place a shell word can be split by empty quotes, is left to -t: it is one
// pattern a character.
var script = []string{
	"fromcharcode", "fromcharcode(sep=commaspace)", "vbachr | nocase", "vbachr(spaces=false) | nocase", "pschar | nocase",
	"chr | nocase", "chr(spaces=true) | nocase", "chr(op=plus)", "chr(op=plus,spaces=true)",
	"split", "split(quote=sq)", "shquote", "shquote(quote=dq)", "caret", "backtick",
}

// stackMain is the short list of stack-string forms in the default set: the forms
// compilers emit most, for the four most common architectures. On arm64 that includes
// the parts form: optimised code there schedules the loads out of the string's order.
// The merged form is the Go compiler's layout on x64 and arm64, one pattern for a string,
// with and without a terminator.
// Each is spelled as stackForms spells it, so that the set all holds it once (TestAllSet).
var stackMain = []string{
	"stack_x86(store,size=1)", "stack_x86(store,size=4)", "stack_x86(push)", "stack_x86(mixed)",
	"stack_x64(store,size=1)", "stack_x64(mixed)", "stack_x64(load,size=8)", "stack_x64(merged)", "stack_x64(merged,nul=1)",
	"stack_arm64(load,size=1)", "stack_arm64(load,size=4)", "stack_arm64(parts,size=1)", "stack_arm64(parts,size=8)", "stack_arm64(merged)", "stack_arm64(merged,nul=1)",
	"stack_arm(load,size=1)", "stack_arm(load,size=4)", "stack_arm(load,size=4,order=rev)",
}

// mainArchs are the architectures stackMain is for.
var mainArchs = []string{"x86", "x64", "arm64", "arm"}

// StackShort is stackMain for the architectures --arch names that it has nothing for:
// the default set with --arch mips would otherwise hold no stack-string form at all, as
// --arch leaves out those of other architectures. For each it is the forms that find
// what the whole stack set finds in compiler output for it, at about a third of the
// pipelines: a chunk of each size at a time, the 4-byte one also last chunk first, and
// the larger ones with other code between a load and its store; chunks of mixed sizes,
// plain and as an optimiser writes them, with the terminator in the last chunk and other
// code between; overlapping windows; what GCC writes for SuperH without optimisation
// (rebase); and where code schedules the loads out of the string's order, the parts
// form. Each is spelled as stackForms spells it.
func StackShort(ids []string) []string {
	var out []string
	for _, id := range ids {
		a, ok := arch.Get(id)
		if !ok || slices.Contains(mainArchs, id) {
			continue
		}
		forms := a.Forms()
		main := "load"
		if slices.Contains(forms, "store") {
			main = "store"
		}
		add := func(format string, args ...any) { out = append(out, "stack_"+id+fmt.Sprintf(format, args...)) }
		for _, n := range a.Sizes(main) {
			if !a.General(n) {
				continue
			}
			add("(%s,size=%d)", main, n)
			if n == 4 {
				add("(%s,size=%d,order=rev)", main, n)
			}
			if n >= 4 {
				add("(%s,size=%d,%s)", main, n, stackGap)
			}
		}
		if slices.Contains(forms, "rebase") {
			add("(rebase,size=1)")
		}
		if slices.Contains(forms, "mixed") {
			add("(mixed)")
			add("(mixed,nul=1,%s)", stackGap)
		}
		if slices.Contains(forms, "windowed") {
			add("(windowed)")
		}
		if slices.Contains(forms, "parts") {
			for _, n := range a.Sizes("parts") {
				add("(parts,size=%d)", n)
			}
		}
	}
	return out
}

func has(list []int, n int) bool {
	for _, x := range list {
		if x == n {
			return true
		}
	}
	return false
}

// stackGap is the gap of the stack set's variants with one: two instructions on the
// fixed-width processors, a lea or a stack adjustment on x86. Compilers put that much
// between a load and its store, or between two stores, at -O2.
const stackGap = "gap=0-8"

// stackForms lists the stack-string forms of one architecture that compilers are seen
// to emit: each form at each chunk size, first chunk first and last chunk first, with and
// without a gap for the sizes an optimiser uses, and the same over UTF-16.
func stackForms(a *arch.Arch) []string {
	id := "stack_" + a.ID
	var out []string
	add := func(format string, args ...any) { out = append(out, id+fmt.Sprintf(format, args...)) }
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
				add("(%s,size=%d)", form, n)
				add("(%s,size=%d,order=rev)", form, n)
				if form == "store" && a.Bases && (n == 1 || n == 2) {
					add("(%s,size=%d,base=reg)", form, n) // size-optimised code: through the register that holds the buffer's address
				}
				if a.ID == "x64" && form == "load" && n == 8 {
					add("(%s,size=%d,base=reg)", form, n) // the same for an initialiser, a chunk at a time
				}
				if a.ID == "x86" && form == "store" && n == 4 {
					add("(%s,size=%d,base=reg,order=rev)", form, n) // the same, which clang writes last chunk first
				}
				if n >= 4 && form != "rebase" {
					add("(%s,size=%d,%s)", form, n, stackGap)
					add("(%s,size=%d,order=rev,%s)", form, n, stackGap)
				}
			}
		case "push":
			add("(push)")
			add("(push,nul=1)")
			add("(push,nul=2)")
		case "mixed":
			add("(mixed)")
			add("(mixed,nul=1)")
			add("(mixed,order=rev)")
			add("(mixed,order=rev,nul=1)")
			add("(mixed,nul=1,%s)", stackGap)
			add("(mixed,order=rev,nul=1,%s)", stackGap)
			if a.Bases {
				add("(mixed,nul=1,base=reg,%s)", stackGap)
			}
		case "merged":
			add("(merged)")
			add("(merged,nul=1)")
		case "windowed":
			add("(windowed)")
		case "callover":
			add("(callover)")
			add("(callover,nul=1)")
		case "parts":
			for _, n := range a.Sizes(form) {
				add("(parts,size=%d)", n)
			}
		}
	}
	// UTF-16 strings: the same forms over two bytes per character.
	wide := "utf16le"
	if a.DataBE {
		wide = "utf16be"
	}
	for _, n := range []int{2, 4, 8} {
		if has(a.Sizes(main), n) {
			out = append(out, fmt.Sprintf("%s | %s(%s,size=%d)", wide, id, main, n))
			if n >= 4 {
				out = append(out, fmt.Sprintf("%s | %s(%s,size=%d,order=rev)", wide, id, main, n))
				out = append(out, fmt.Sprintf("%s | %s(%s,size=%d,%s)", wide, id, main, n, stackGap))
				out = append(out, fmt.Sprintf("%s | %s(%s,size=%d,order=rev,%s)", wide, id, main, n, stackGap))
			}
		}
	}
	if contains(a.Forms(), "mixed") {
		out = append(out, fmt.Sprintf("%s | %s(mixed,nul=2)", wide, id), fmt.Sprintf("%s | %s(mixed,order=rev,nul=2)", wide, id))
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

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// tightForms lists the encoded stack strings of one architecture: single-byte XOR and add
// under every key, and every rotation, over the byte-wise form and the 4-byte form, the
// latter in both orders: optimised code writes four bytes at a time, as often last chunk
// first.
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
				if n == 4 {
					out = append(out, fmt.Sprintf("%s | %s(%s,size=%d,order=rev)", enc, id, main, n))
				}
			}
		}
		if has(a.Sizes("rebase"), 1) {
			out = append(out, fmt.Sprintf("%s | %s(rebase,size=1)", enc, id))
		}
	}
	// Every byte rotated, which a loop of ror or rol undoes in place. There are seven
	// rotations where XOR and add have 255 keys, so the two-byte form is held too.
	for _, n := range []int{1, 2, 4} {
		if has(a.Sizes(main), n) && a.General(n) {
			out = append(out, fmt.Sprintf("rol(1-7) | %s(%s,size=%d)", id, main, n))
			if n == 4 {
				out = append(out, fmt.Sprintf("rol(1-7) | %s(%s,size=%d,order=rev)", id, main, n))
			}
		}
	}
	if has(a.Sizes("rebase"), 1) {
		out = append(out, fmt.Sprintf("rol(1-7) | %s(rebase,size=1)", id))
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
	{"default", "A compact everyday set: native YARA-X modifiers, rearrangements, letter substitutions and other ciphers with no key, small byte arithmetic, text encodings, script forms, and the main stack-string forms for x86, x64, arm64 and arm (with --arch, for the architectures it names).",
		cat(modifiers, rearrange, substitute, unkeyed, arith, encodings, script, stackMain)},
	{"modifiers", "Only what YARA-X does natively: base64 in its alignments and single-byte XOR, plain and wide. One pattern each.", modifiers},
	{"rearrange", "The same bytes in a different order.", rearrange},
	{"substitute", "Letter-substitution ciphers.", substitute},
	{"encodings", "Every encoding: hex, decimal, octal, binary, URL and escape forms; base32, base45, base58, base62, base85 and base91 with their alphabets; base64 under each named alphabet; uuencode, quoted-printable, UTF-7, UTF-32, EBCDIC; and encodings inside encodings.", cat(encodings, moreEncodings)},
	{"ciphers", "Classical ciphers: the letter substitutions, keyboard shift, rail fence, and the affine cipher under every key. Vigenère and a custom substitution alphabet need a key: use -t with vigenere(key) or subst(alphabet).", ciphers()},
	{"layered", "One scheme inside another, as loaders stack them: every single-byte XOR or add key under base64 or hex, base64 or hex text under every single-byte XOR key, reversal around base64 and ROT13, and an encoding inside an encoding. " +
		"About 1,000 patterns per input. A byte-wise key under base64 is one pattern per key, because YARA-X does not combine its xor and base64 modifiers.", layered},
	{"decoded", "Decoded strings: byte-wise schemes a decoding loop undoes, under every key: add or subtract then xor and xor then add or subtract under every pair of single-byte keys, rising and falling keys, chained xor, negation, bit reversal, rotation, every two-byte XOR key, XOR that skips zero and the key, keys that add up the bytes they decode or read, delta encoding and running sums, add-and-XOR by position, and repeating XOR under the common keys, hexspeak constants such as DEADBEEF and the counting sequences, at every position of the key. " +
		"About 3,700 patterns for a 12-character input, after the keys that give the same pattern are merged; a longer input merges fewer. That is more than the default --max-patterns allows: raise it (--max-patterns 5000). A known multi-byte key goes in -t as xorkey(key). " +
		"A per-sample set: for the few strings of one sample under analysis, not for a word list. Most of its patterns are under the full xor modifier, which YARA-X scans several times slower, " +
		"and from five inputs on the rules are divided over several files, each a scan of its own; above 20,000 such patterns the run warns (scan/slow).", decoded},
	{"compress", "Compressed strings: the string as a run of literals inside a DEFLATE block with fixed Huffman codes (zlib, gzip, zip), one pattern for each of the 8 bit positions it can start at. " +
		"LZ4, Snappy, LZO and stored DEFLATE blocks copy literals unchanged, so the plain string already matches there. Narrow by nature: only short compressed data uses the fixed codes, and a compressor writes a string as literals only where nothing in it repeats earlier data. 8 patterns per input.", compressed},
	{"layout", "Stored strings: the string with its length in front, as a one-byte, 2- or 4-byte or base-128 count, a COM BSTR, a .NET #US heap string and a Java class-file constant. Each matches only when the input is the whole stored string. 9 patterns per input, 8 below 128 bytes.", layout()},
	{"hash", "Opt-in API hashing: the input as a name that code looks up by its hash. The value under ROR13, ROL7-XOR, djb2 and its XOR form, sdbm, FNV-1 and FNV-1a in 32 and 64 bits, CRC-32, CRC-32C, Jenkins one-at-a-time, Adler-32, MurmurHash3 and the times-31 hash, " +
		"each over the name as it is, in lower case and in upper case; and the block_api hash of Metasploit and Cobalt Strike for 12 common libraries. Each pattern is the bare value, which also matches where an instruction holds it; -t 'hash(ror13) | imm_x86' asks for the instruction itself. " +
		"Narrow by nature: a pattern is 4 or 8 bytes, and a 4-byte value alone turns up by chance about once in every 4 GB, so a rule that one of them would set off is not written. Give several names: their hash rule then counts a 4-byte value only with another name's under the same algorithm, and each name gives about 66 (51 for one in a single case, whose lower- or upper-case form is the name as it is). A name alone gives only its 8-byte values, 5 to 7 patterns per input, unless --condition is 2 or more. The last eight are variants with a seed or a final XOR that public sources give from samples: SUNBURST (FNV-1a, 64 bits, XOR), the Amatera Stealer loader (times 31, seed 0x6C6C6A62) and six djb2 seeds in OALabs HashDB.", apiHashes()},
	{"script", "Script-language obfuscation: character-code calls (JavaScript, VBA, PowerShell, PHP, Perl, Python), concatenation, escape characters, and a shell word split by empty quotes.", script},
	{"stack", "Stack strings for every architecture (narrow with --arch): each form at each chunk size, first chunk first and last chunk first, with a gap of up to 8 bytes between instructions for the chunk sizes optimised code uses, the same over UTF-16, " +
		"and the parts form for code whose loads are scheduled out of order. The string is built on the stack by code, so these are hex patterns over instructions. Other gaps, a fixed base register and terminators beyond these go in -t: see `cerebro describe stack_x64`. " +
		"Not found by any of it: a string copied from data or loaded from a literal pool (the plain-text pattern finds that), and a 64-bit value built with shifts (MIPS64, PowerPC64).", perArch(stackForms)},
	{"tight", "Tight strings: stack strings whose bytes are XORed or added to under every single-byte key, or rotated by 1 to 7 bits, to be decoded in place. Over the byte-wise form and the 4-byte form in both orders, and for the rotations the 2-byte form too: up to 1,560 patterns per architecture and input: narrow with --arch and raise --max-patterns.", perArch(tightForms)},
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
	all = append(all, Set{"all", "Everything: every pipeline of every other set, the opt-in hash set and tight strings included. " +
		"About 39,000 patterns per input for every architecture, most of them stack and tight strings, so the default --max-patterns does not apply to it, though one that is given does: narrow with --arch. " +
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
