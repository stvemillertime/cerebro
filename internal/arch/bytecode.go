package arch

import "fmt"

// Bytecode platforms: .NET (CIL), the JVM, Dalvik and WebAssembly. There is no stack frame
// to store to; the same idea shows up as an array (or linear memory) filled one element
// at a time from constants. Each element needs code besides the constant and the store:
// the array and the index are pushed or loaded first. The patterns skip that code (Lead,
// Mid), so they are sequences of short fixed pieces rather than one run of bytes.

const fileNote = " A compiler given an array initialiser usually emits a data table instead, which holds the characters as plain (often UTF-16) text; the plain-text pattern finds that."

// short lists the one-byte instructions that push the constants from to to: opcode op for
// from, the next opcode for the next value. A compiler uses them where it can, so for these
// values they are what the code holds, and the longer instruction is no alternative. A
// byte of 0xff is the exception: -1 in a signed array, with a short form, and 255 in an
// unsigned one, without.
func short(op byte, from, to uint64) []Alt {
	var out []Alt
	for v := from; v <= to; v++ {
		out = append(out, Alt{Bits: fmt.Sprintf("%08b", op+byte(v-from)), Min: v, Max: v})
	}
	return out
}

func dotnet() *Arch {
	return &Arch{ID: "dotnet", Label: ".NET (CIL)", Unit: 1, ImmLE: true,
		Refs:  []string{"https://ecma-international.org/publications-and-standards/standards/ecma-335/"},
		Notes: "Models ldc.i4.s (ldc.i4 above 127, ldc.i4.0 to ldc.i4.8 and ldc.i4.m1 for the values that have them) followed by stelem.i1 or stelem.i2, once per element, with the array and index loads between elements skipped." + fileNote,
		Load:  map[int]Seq{1: {{Alts: append([]Alt{{Bits: "00011111 aaaaaaaa", Min: 9, Max: 0x7f}, {Bits: "00100000 aaaaaaaa 00000000 00000000 00000000", Min: 0x80}, {Bits: "00010110", Zero: true}, {Bits: "00010101", Min: 0xff, Max: 0xff}}, short(0x17, 1, 8)...)}}}, // ldc.i4.s | ldc.i4 | ldc.i4.0 | ldc.i4.1 to .8 | ldc.i4.m1 for an sbyte of -1
		Save:  map[int]Seq{1: {one("1001110?")}},                                                                                                                                                                                                                          // stelem.i1 | stelem.i2
		Lead:  &Filler{Min: 2, Max: 7, Sample: [2]string{"0616", "11002000010000"}},                                                                                                                                                                                       // ldloc.0; ldc.i4.0 | ldloc.s 0; ldc.i4 256
		// A managed PE file: the CLR header data directory is present (PE32 or PE32+).
		gate: gate{peOnly: "uint16be(0) == 0x4d5a and uint32(uint32(0x3c)) == 0x00004550 and " +
			"((uint16(uint32(0x3c) + 24) == 0x10b and uint32(uint32(0x3c) + 232) != 0) or (uint16(uint32(0x3c) + 24) == 0x20b and uint32(uint32(0x3c) + 248) != 0))"},
	}
}

func jvm() *Arch {
	return &Arch{ID: "jvm", Label: "JVM bytecode", Unit: 1, DataBE: true,
		Refs:  []string{"https://docs.oracle.com/javase/specs/jvms/se21/html/jvms-6.html"},
		Notes: "Models bipush (sipush above 127, iconst_0 to iconst_5 and iconst_m1 for the values that have them) followed by bastore or castore, once per element, with the array and index pushes between elements skipped. This is what javac emits for an array initialiser. Class files inside a jar are compressed: scan them unpacked.",
		Load:  map[int]Seq{1: {{Alts: append([]Alt{{Bits: "00010000 aaaaaaaa", Min: 6}, {Bits: "00010001 00000000 aaaaaaaa", Min: 0x80}, {Bits: "00000011", Zero: true}, {Bits: "00000010", Min: 0xff, Max: 0xff}}, short(0x04, 1, 5)...)}}}, // bipush | sipush | iconst_0 | iconst_1 to _5 | iconst_m1 for a byte of -1
		Save:  map[int]Seq{1: {one("0101010?")}},                                                                                                                                                                                             // bastore | castore
		Lead:  &Filler{Min: 2, Max: 5, Sample: [2]string{"2a03", "1904110100"}},                                                                                                                                                              // aload_0; iconst_0 | aload 4; sipush 256
		gate:  gate{own: "uint32be(0) == 0xcafebabe and uint32be(4) >= 45"},                                                                                                                                                                  // a class file: the version follows the magic
	}
}

func dalvik() *Arch {
	return &Arch{ID: "dalvik", Label: "Dalvik bytecode (DEX)", Unit: 1, ImmLE: true, Sample: map[byte]uint64{'t': 1, 'n': 3},
		Refs:  []string{"https://source.android.com/docs/core/runtime/dalvik-bytecode"},
		Notes: "Models const/16 (const/4 for -8 to 7) followed by aput-byte or aput-char, once per element, with the const that loads the index skipped." + fileNote + " A dex file inside an apk is compressed: scan it unpacked.",
		Load: map[int]Seq{1: {{Alts: []Alt{{Bits: "00010011 tttttttt aaaaaaaa ????????", Min: 8}, {Bits: "00010010 0000 tttt", Zero: true},
			{Bits: "00010010 aaaa tttt", Min: 1, Max: 7}, {Bits: "00010010 aaaa tttt", Min: 0xf8, Max: 0xff}}}}}, // const/16 vAA, #imm (the high byte is the sign of a byte element) | const/4 vA, #0 | const/4 for 1 to 7 and for a byte of -8 to -1
		Save: map[int]Seq{1: {{Alts: []Alt{{Bits: "01001111"}, {Bits: "01010000"}}}, one("tttttttt nnnnnnnn ????????")}}, // aput-byte | aput-char, then vAA, vBB, vCC
		Mid:  &Filler{Max: 4, Sample: [2]string{"", "13000900"}},                                                         // const/16 v0, #9
		Lead: &Filler{Max: 4, Sample: [2]string{"", "1200"}},                                                             // const/4 v0, #0
		gate: gate{own: "uint32be(0) == 0x6465780a"},                                                                     // "dex\n"
	}
}

// sleb lists the encodings of a constant instruction whose operand is a signed LEB128
// number: seven bits to a byte, least significant group first, a continuation bit on every
// byte but the last. bits is the width of the constant (32 or 64) and size the bytes of
// the chunk it carries. The length of the encoding depends on the value, so each length is
// an alternative with the value range it applies to; the string's bits are immediate
// fields that straddle the byte boundaries.
func sleb(op string, bits, size int) []Alt {
	top := ^uint64(0)
	if size < 8 {
		top = 1<<(8*size) - 1
	}
	group := func(g, n, width int) string { return rep(string(immLetters[n-1-g]), width) }
	var pos, neg []Alt
	for n := 1; 7*(n-1) < bits; n++ {
		body := op
		for g := 0; g < n-1; g++ {
			body += " 1" + group(g, n, 7)
		}
		lo, hi := uint64(0), uint64(1)<<(7*n-1)-1 // the non-negative values that take n bytes
		if n > 1 {
			lo = 1 << (7*(n-1) - 1)
		}
		if 7*n > bits { // the last byte holds the remaining bits and copies of the sign
			real := bits - 7*(n-1)
			hi = 1<<(bits-1) - 1
			if lo <= top {
				pos = append(pos, Alt{Bits: body + " 0" + rep("0", 7-real) + group(n-1, n, real), Min: lo, Max: min(hi, top)})
			}
			if 8*size == bits {
				neg = append(neg, Alt{Bits: body + " 0" + rep("1", 7-real) + group(n-1, n, real), Min: 1 << (bits - 1), Max: -(uint64(1) << (7*(n-1) - 1)) - 1 + wrap(bits)})
			}
			continue
		}
		last := body + " 0" + group(n-1, n, 7)
		if lo <= top {
			pos = append(pos, Alt{Bits: last, Min: lo, Max: min(hi, top)})
		}
		if 8*size == bits { // negative values: the same bytes, for the range that sign-extends to them
			a := Alt{Bits: last, Min: -(uint64(1) << (7*n - 1)) + wrap(bits), Max: wrap(bits) - 1}
			if n > 1 {
				a.Max = -(uint64(1) << (7*(n-1) - 1)) - 1 + wrap(bits)
			}
			neg = append(neg, a)
		}
	}
	out := append(pos, neg...)
	// The alternative for the largest values needs no upper bound.
	best := 0
	for i, a := range out {
		if a.Max >= out[best].Max {
			best = i
		}
		if a.Min > a.Max {
			panic(fmt.Sprintf("sleb: empty range %#x-%#x", a.Min, a.Max))
		}
	}
	out[best].Max = 0
	return out
}

// wrap is 2^bits as a uint64: zero for 64, so that negative ranges come out right in both widths.
func wrap(bits int) uint64 {
	if bits == 64 {
		return 0
	}
	return 1 << bits
}

func wasm() *Arch {
	i32 := func(size int) Seq { return Seq{{Alts: sleb("01000001", 32, size)}} }
	return &Arch{ID: "wasm", Label: "WebAssembly", Unit: 1,
		Refs: []string{"https://webassembly.github.io/spec/core/binary/instructions.html"},
		Notes: "Models i32.const and i64.const followed by i32.store8, i32.store16, i32.store or i64.store into linear memory. The constant is LEB128: seven bits of the value per byte, so the string's bytes are spread across byte boundaries and do not show as text. " +
			"The address pushed before each constant and the store's offset are skipped. Strings an optimising compiler keeps whole are in a data segment as plain text.",
		Load: map[int]Seq{1: i32(1), 2: i32(2), 4: i32(4), 8: {{Alts: sleb("01000010", 64, 8)}}},
		Save: map[int]Seq{
			1: {one("00111010 00000000")}, // i32.store8, alignment 0
			2: {one("00111011 0000000?")}, // i32.store16
			4: {one("00110110 000000??")}, // i32.store
			8: {one("00110111 000000??")}, // i64.store
		},
		Mid:  &Filler{Max: 6, Sample: [2]string{"", "210320022003"}},             // local.set 3; local.get 2; local.get 3
		Lead: &Filler{Min: 1, Max: 8, Sample: [2]string{"08", "08238080808000"}}, // the store's offset | and global.get 0
		gate: gate{own: "uint32be(0) == 0x0061736d"},                             // "\0asm"
	}
}

func bytecodeArchs() { register(dotnet(), jvm(), dalvik(), wasm()) }
