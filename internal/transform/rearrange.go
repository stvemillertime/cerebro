package transform

import "fmt"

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

func init() {
	tail := enum("tail", "What to do with a partial last chunk", "keep", "keep", "reverse")
	rearr := func(t *Transform) *Transform { t.Family, t.Kind = "rearrange", Bytes; return t }
	register(
		rearr(&Transform{ID: "reverse", Label: "reversed", Desc: "The bytes in reverse order.", Refs: []string{refWeakSignals},
			Examples: []Example{{"reverse", "kernel32.dll", "lld.23lenrek"}},
			Apply:    func(in []byte, _ Params) ([]Variant, error) { return one(chunkSwap(in, len(in)+1, true)) }}),
		rearr(&Transform{ID: "flipflop", Label: "byte pairs swapped (FLIPFLOP)", Refs: []string{refWeakSignals},
			Desc:     "Every pair of bytes swapped, as in APT29's FLIPFLOP. An odd last byte stays in place.",
			Examples: []Example{{"flipflop", "kernel32.dll", "eknrle23d.ll"}, {"flipflop", "abcde", "badce"}},
			Apply:    func(in []byte, _ Params) ([]Variant, error) { return one(chunkSwap(in, 2, false)) }}),
		rearr(&Transform{ID: "swap4", Label: "each 4 bytes reversed", Desc: "Each 4-byte chunk reversed (a dword byte swap).", Params: []ParamSpec{tail},
			Examples: []Example{{"swap4", "kernel32.dll", "nrek23lelld."}, {"swap4", "abcdef", "dcbaef"}, {"swap4(tail=reverse)", "abcdef", "dcbafe"}},
			Apply:    func(in []byte, p Params) ([]Variant, error) { return one(chunkSwap(in, 4, p.Str("tail") == "reverse")) }}),
		rearr(&Transform{ID: "swap8", Label: "each 8 bytes reversed", Desc: "Each 8-byte chunk reversed (a qword byte swap).", Params: []ParamSpec{tail},
			Examples: []Example{{"swap8", "kernel32.dll", "23lenrek.dll"}},
			Apply:    func(in []byte, p Params) ([]Variant, error) { return one(chunkSwap(in, 8, p.Str("tail") == "reverse")) }}),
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
