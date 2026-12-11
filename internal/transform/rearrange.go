package transform

import (
	"fmt"
	"strings"
)

// chunkSwap reverses each full n-byte chunk; the tail is kept or reversed.
func chunkSwap(in []byte, n int, reverseTail bool) []byte {
	out := append([]byte(nil), in...)
	rev := func(b []byte) {
		for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
			b[i], b[j] = b[j], b[i]
		}
	}
	full := len(out) / n * n
	for i := 0; i < full; i += n {
		rev(out[i : i+n])
	}
	if reverseTail {
		rev(out[full:])
	}
	return out
}

// chunkMode says how a transform that works on n-byte chunks writes a string. A string
// inside swapped data shares its first and last chunks with what stands beside it, and
// where its chunks begin depends on where it sits: offsets writes one pattern for each
// position, of the chunks the string fills by itself, and so finds it anywhere. whole
// writes the string as if it were all of the data, which finds it only where it starts on
// a chunk boundary and its last chunk is not shared.
func chunkMode(n int) ParamSpec {
	return enum("mode", fmt.Sprintf("offsets: one pattern per position in a %d-byte chunk (%d), of the whole chunks only; matches inside longer data. A string too short for that is written as whole. whole: the value rearranged on its own", n, n), "offsets", "offsets", "whole")
}

// minChunked is the least of the string a pattern for one position holds, in bytes. Six
// letters is where the quality score stops calling a pattern weak (gen.Score), and a
// 4-byte piece of a 7-byte name matches unrelated files: "exe." and "nlet" are in many.
const minChunked = 6

// chunkOffsets gives f of the whole n-byte chunks of in, once for each of the n places
// the string can start in a chunk: o0 when its first byte starts a chunk, o1 when it is
// the last byte of one, and so on. A place where the whole chunks hold under least bytes
// of the string has no pattern, which a note says. A string too short for a pattern at
// any place is written as whole gives it, on its own, with that limit said: the one case
// a short string can be found in without matching everything.
func chunkOffsets(in []byte, n, least int, f func(chunks []byte) []byte, whole func() []Variant) ([]Variant, error) {
	var out []Variant
	var missing []string
	for o := 0; o < n; o++ {
		start := (n - o) % n
		if held := (len(in) - start) / n * n; start < len(in) && held >= least {
			out = append(out, Variant{Bytes: f(in[start : start+held]), Name: fmt.Sprintf("o%d", o)})
		} else {
			missing = append(missing, fmt.Sprintf("o%d", o))
		}
	}
	if len(out) == 0 {
		vs := whole()
		for i := range vs {
			vs[i].Name = "whole"
			vs[i].Limit += fmt.Sprintf("; the string is too short for a pattern of its whole %d-byte chunks", n)
		}
		return vs, nil
	}
	if len(missing) > 0 {
		out = append(out, Variant{Note: fmt.Sprintf("no pattern for %d of the %d positions (%s): there the whole %d-byte chunks hold under %d bytes of the string, and it is not found when it sits at such a position",
			len(missing), n, strings.Join(missing, ", "), n, least)})
	}
	return out, nil
}

// swapChunks is a chunk swap in either mode.
func swapChunks(in []byte, n int, p Params) ([]Variant, error) {
	reverseTail := p.Str("tail") == "reverse"
	whole := func() []Variant {
		limit := fmt.Sprintf("only where the string starts on a %d-byte boundary of the data", n)
		if len(in)%n != 0 {
			limit += " and ends it"
		}
		return []Variant{{Bytes: chunkSwap(in, n, reverseTail), Limit: limit}}
	}
	// tail=reverse says what became of the short last chunk of a string rearranged on
	// its own, so it asks for that form, as it did before there was a mode.
	if p.Str("mode") == "whole" || reverseTail {
		return whole(), nil
	}
	return chunkOffsets(in, n, minChunked, func(chunks []byte) []byte { return chunkSwap(chunks, n, false) }, whole)
}

func init() {
	tail := enum("tail", "What became of a partial last chunk of the string rearranged on its own. reverse: reversed too, which is mode=whole whether or not mode says so", "keep", "keep", "reverse")
	rearr := func(t *Transform) *Transform { t.Family, t.Kind = "rearrange", Bytes; return t }
	register(
		rearr(&Transform{ID: "reverse", Label: "reversed", Desc: "The bytes in reverse order.", Refs: []string{refWeakSignals},
			Examples: []Example{{"reverse", "kernel32.dll", "lld.23lenrek"}},
			Apply:    func(in []byte, _ Params) ([]Variant, error) { return one(chunkSwap(in, len(in)+1, true)) }}),
		rearr(&Transform{ID: "flipflop", Label: "byte pairs swapped (FLIPFLOP, 2 positions)", Refs: []string{refWeakSignals}, Params: []ParamSpec{chunkMode(2)},
			Desc:     "Every pair of bytes swapped, as in APT29's FLIPFLOP. One pattern for the string starting a pair and one for it starting in the middle of one, each of the whole pairs only. mode=whole: the string swapped on its own; an odd last byte stays in place.",
			Examples: []Example{{"flipflop", "kernel32.dll", "eknrle23d.ll"}, {"flipflop(mode=whole)", "abcde", "badce"}},
			Apply:    func(in []byte, p Params) ([]Variant, error) { return swapChunks(in, 2, p) }}),
		rearr(&Transform{ID: "swap4", Label: "each 4 bytes reversed (4 positions)", Params: []ParamSpec{chunkMode(4), tail},
			Desc:     "Each 4-byte chunk reversed (a dword byte swap). One pattern for each of the 4 places the string can start in a chunk, of the whole chunks only. mode=whole: the string swapped on its own.",
			Examples: []Example{{"swap4", "kernel32.dll", "nrek23lelld."}, {"swap4(mode=whole)", "abcdef", "dcbaef"}, {"swap4(tail=reverse)", "abcdef", "dcbafe"}},
			Apply:    func(in []byte, p Params) ([]Variant, error) { return swapChunks(in, 4, p) }}),
		rearr(&Transform{ID: "swap8", Label: "each 8 bytes reversed (8 positions)", Params: []ParamSpec{chunkMode(8), tail},
			Desc:     "Each 8-byte chunk reversed (a qword byte swap). One pattern for each of the 8 places the string can start in a chunk, of the whole chunks only. mode=whole: the string swapped on its own.",
			Examples: []Example{{"swap8(mode=whole)", "kernel32.dll", "23lenrek.dll"}, {"swap8", "VirtualAllocExNuma", "AlautriVuNxEcoll"}},
			Apply:    func(in []byte, p Params) ([]Variant, error) { return swapChunks(in, 8, p) }}),
		rearr(&Transform{ID: "halves", Label: "halves swapped", Desc: "The second half followed by the first half. It also matches where a string that ends like the input sits directly before one that starts like it: secur32.dllshell32.dll holds 32.dllshell, the halves of shell32.dll, and Go, which lays out its string literals end to end with nothing between them, holds VirtualAllocVirtualQuery and so the halves of VirtualAlloc. It is in no set; use it as a step.",
			Examples: []Example{{"halves", "abcdef", "defabc"}, {"halves", "abcde", "cdeab"}},
			Apply: func(in []byte, _ Params) ([]Variant, error) {
				h := len(in) / 2
				return one(append(append([]byte(nil), in[h:]...), in[:h]...))
			}}),
		rearr(&Transform{ID: "utf16be", Label: "UTF-16BE", Desc: "The text as UTF-16, the high byte of each unit first (big-endian wide text): for ASCII, each byte preceded by 00. Use the wide modifier for little-endian. On its own it cannot tell the two apart: little-endian text that follows a zero byte holds the same bytes, so it matches most files with ordinary wide strings. utf16be | base64 is little-endian wide text in base64 read one byte along, so it matches what wide | base64 matches. It is in no set; use it as a step, before the stack string of a big-endian processor." + charsNote,
			Examples: []Example{{"utf16be", "Hi", "\x00H\x00i"}},
			Chars:    func(c Chars, _ Params) ([]Variant, error) { return one(utf16Bytes(c.Units(), true)) }}),
		rearr(&Transform{ID: "utf16le", Label: "UTF-16LE as bytes", Desc: "The text as UTF-16LE, as a pipeline step: for ASCII, each byte followed by 00. On its own, prefer the wide modifier." + charsNote,
			Examples: []Example{{"utf16le", "Hi", "H\x00i\x00"}},
			Chars:    func(c Chars, _ Params) ([]Variant, error) { return one(utf16Bytes(c.Units(), false)) }}),
		rearr(&Transform{ID: "utf16swap", Label: "UTF-16 byte order swapped", Desc: "Swaps the two bytes of each 16-bit unit; input must have even length.",
			Examples: []Example{{"utf16swap", "H\x00i\x00", "\x00H\x00i"}},
			Apply: func(in []byte, _ Params) ([]Variant, error) {
				if len(in)%2 != 0 {
					return nil, SkipError(fmt.Sprintf("needs an even number of bytes to swap in pairs, got %d, skipped", len(in)))
				}
				return one(chunkSwap(in, 2, false))
			}}),
	)
}
