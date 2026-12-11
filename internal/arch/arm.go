package arch

import "math/bits"

// AArch64, 32-bit ARM (A32) and Thumb / Thumb-2. Free fields: t is the register that
// carries the value, n the base register, o the stack offset.

// arm64 store templates share one loose shape that covers both the scaled form (strb) and
// the unscaled form (sturb), through sp or x29.
func arm64Store(size string) Seq {
	return Seq{one(size + "11100! 00 ???? oooooooo 111!1 ttttt")}
}

// bitmaskImm encodes v as an AArch64 logical immediate for a register of size bits (32
// or 64): the 13 bits N:immr:imms. Such a value is one element of 2 to size bits, a
// rotated run of ones, repeated to fill the register. ok is false for any other value.
func bitmaskImm(v uint64, size int) (field uint64, ok bool) {
	full := ^uint64(0) >> (64 - size)
	v &= full
	if v == 0 || v == full {
		return 0, false
	}
	e := size
	for e > 2 { // the smallest element the value repeats
		h := e / 2
		if m := uint64(1)<<h - 1; v&m != v>>h&m {
			break
		}
		e = h
	}
	mask := ^uint64(0) >> (64 - e)
	elem := v & mask
	ones := bits.OnesCount64(elem)
	run := uint64(1)<<ones - 1
	for r := 0; r < e; r++ {
		if (run>>r|run<<(e-r))&mask == elem {
			n := uint64(0)
			if e == 64 {
				n = 1
			}
			imms := (^uint64(e-1)<<1 | uint64(ones-1)) & 0x3f
			return n<<12 | uint64(r)<<6 | imms, true
		}
	}
	return 0, false
}

// arm64Orr is mov of a bitmask immediate, orr from the zero register, for a value of size
// bits. GCC and clang take it over movz and movk, but not over a movz or movn that loads
// the value alone.
func arm64Orr(sf string, size int) Part {
	return Part{Alts: []Alt{{Bits: sf + "01 100100" + rep("a", 13) + "11111 ttttt"}}, Enc: func(v uint64) (uint64, bool) {
		notZero, notOnes := 0, 0 // the halfwords a movz, and a movn, would have to set
		for sh := 0; sh < size; sh += 16 {
			if h := v >> sh & 0xffff; h != 0 {
				notZero++
			}
			if h := v >> sh & 0xffff; h != 0xffff {
				notOnes++
			}
		}
		if notZero <= 1 || notOnes <= 1 {
			return 0, false
		}
		return bitmaskImm(v, size)
	}}
}

func arm64(id, label string, dataBE bool) *Arch {
	// GCC and clang load a chunk of up to four bytes into the 32-bit register. The Go
	// compiler loads every immediate into the 64-bit one, whatever the width of the store
	// that follows: movz x, and movk x for the upper half of a 32-bit chunk. The two differ
	// in one bit, which is left open.
	movz := "?101 0010 100" + rep("a", 16) + "ttttt"                                              // movz w or x, #imm16
	movzX := "1101 0010 100" + rep("a", 16) + "ttttt"                                             // movz x, #imm16
	movk := func(sf, hw string) string { return sf + "111 0010 1" + hw + rep("a", 16) + "ttttt" } // movk, lsl #(16*hw)
	// A value that is a run of one bits ('x', 'p', '0', a space) Go loads with orr from the
	// zero register, where GCC and clang keep to movz for a value of 16 bits or fewer.
	orrX := Alt{Bits: "1011 0010 0" + rep("a", 13) + "11111 ttttt", Narrow: true, Enc: func(v uint64) (uint64, bool) { return bitmaskImm(v, 64) }}
	// The Go compiler stores two 8-byte chunks with one stp, through sp, or through x27
	// when the offset is not a multiple of eight: it then forms the address first, with
	// add x27, sp, #offset. It has no big-endian AArch64 port.
	var merged *Merged
	if !dataBE {
		merged = &Merged{Pair: Seq{one("1010 1001 00 ooooooo uuuuu 11!11 ttttt")}, Before: &Filler{Max: 4, Sample: [2]string{"", "fb670091"}}}
	}
	return &Arch{ID: id, Label: label, Unit: 4, DataBE: dataBE, Sample: map[byte]uint64{'t': 8},
		Notes: "Models mov (movz) with movk for wider values, and mov of a bitmask immediate (orr) for a value such as \"pppp\" that is one, then strb/strh/str through sp or x29. A chunk of up to four bytes is taken in the 32-bit register, as GCC and clang load it, and in the 64-bit one, as the Go compiler does. Optimising compilers usually load strings of eight bytes or more from a literal pool instead; those bytes sit together in the file and the plain-text pattern finds them.",
		Load: map[int]Seq{
			1: {{Alts: []Alt{{Bits: movz}, orrX}}},
			2: {{Alts: []Alt{{Bits: movz}, orrX}}},
			4: {arm64Orr("0", 32), one(movz), {Alts: []Alt{{Bits: movk("?", "01")}}, Shift: 16, ZeroSkip: true}},
			8: {arm64Orr("1", 64), one(movzX), {Alts: []Alt{{Bits: movk("1", "01")}}, Shift: 16, ZeroSkip: true},
				{Alts: []Alt{{Bits: movk("1", "10")}}, Shift: 32, ZeroSkip: true}, {Alts: []Alt{{Bits: movk("1", "11")}}, Shift: 48, ZeroSkip: true}},
		},
		Save:   map[int]Seq{1: arm64Store("00"), 2: arm64Store("01"), 4: arm64Store("10"), 8: arm64Store("11")},
		Merged: merged,
		// bl over the data: the branch field counts 4-byte words from the bl itself.
		Call: &CallSpec{Op: Seq{one("100101" + rep("a", 26))}, Imm: func(n int) uint64 { return uint64(1 + (n+3)/4) }, Align: 4},
		gate: leOnly(gate{elf: 183, elfBE: dataBE, pe: []int{0xaa64}, macho: 0x0100000c, macho64: true}),
	}
}

// leOnly drops the PE and Mach-O identifiers from a big-endian table: those formats only
// exist little-endian for ARM.
func leOnly(g gate) gate {
	if g.elfBE {
		g.pe, g.macho, g.macho64 = nil, 0, false
	}
	return g
}

// bigEndianNote states what the big-endian ARM tables match: code stored big-endian.
func bigEndianNote(be bool) string {
	if !be {
		return ""
	}
	return "Matches big-endian code: object files and old-style (BE32) images. Most linked big-endian ARMv6+ images are BE8, whose code is little-endian and only the data big-endian; this table does not match those. "
}

func arm32(id, label string, be bool) *Arch {
	const base = "1!?1" // sp (1101), r11 (1011), and their neighbours r9 and pc
	return &Arch{ID: id, Label: label, Unit: 4, CodeBE: be, DataBE: be,
		Notes: bigEndianNote(be) + "Models mov/movw with movt for 32-bit values (mov alone for a low half that fits eight bits), then strb/strh/str through sp or r11. A value loaded from a literal pool sits in the file as plain bytes; the plain-text pattern finds it.",
		Load: map[int]Seq{
			1: {one("1110 0011 ?0?0 0000 tttt 0000 aaaaaaaa")},                                                                               // mov r, #imm8 or movw r, #imm8
			2: {{Alts: []Alt{{Bits: "1110 0011 0000 aaaa tttt bbbbbbbbbbbb"}, {Bits: "1110 0011 1010 0000 tttt 0000 aaaaaaaa", Max: 0xff}}}}, // movw r, #imm16 | mov r, #imm8 for a small value
			// movw, or mov #imm8 for a low half that fits; movt
			4: {{Alts: []Alt{{Bits: "1110 0011 0000 aaaa tttt bbbbbbbbbbbb"}, {Bits: "1110 0011 1010 0000 tttt 0000 aaaaaaaa"}}, Width: 16},
				{Alts: []Alt{{Bits: "1110 0011 0100 aaaa tttt bbbbbbbbbbbb"}}, Shift: 16, ZeroSkip: true}},
		},
		// One character as a part: mov or movw, each spelled out, so that three of the four
		// bytes are fixed. GCC at -O2 loads the characters into registers ahead of the
		// stores and keeps one that is used again, which only the parts form follows.
		PartLoad: map[int]Seq{
			1: {{Alts: []Alt{{Bits: "1110 0011 1010 0000 tttt 0000 aaaaaaaa"}, {Bits: "1110 0011 0000 0000 tttt 0000 aaaaaaaa"}}}},
		},
		Save: map[int]Seq{
			1: {one("1110 0101 !100 " + base + " tttt oooooooooooo")},   // strb
			2: {one("1110 0001 !100 " + base + " tttt oooo 1011 oooo")}, // strh
			4: {one("1110 0101 !000 " + base + " tttt oooooooooooo")},   // str
		},
		// bl over the data: the branch field counts words from the bl plus 8.
		Call: &CallSpec{Op: Seq{one("1110 1011" + rep("a", 24))}, Imm: func(n int) uint64 { return uint64((n+3)/4-1) & 0xffffff }, Align: 4},
		gate: leOnly(gate{elf: 40, elfBE: be, pe: []int{0x1c0}, macho: 12}),
	}
}

func thumb(id, label string, be bool) *Arch {
	movw := func(op string) string { return "1111 0b10 " + op + " aaaa 0ccc tttt dddddddd" }          // imm16 = imm4:i:imm3:imm8
	wide := func(op string) Alt { return Alt{Bits: "1111 1000 !" + op + " nnnn tttt ???? oooooooo"} } // strb.w / strh.w / str.w, either offset form
	// One character is a choice of two loads and then of three stores. Stored big-endian
	// that scanned eight times slower than little-endian (18.5 s against 2.1 s over 3 GB
	// for the tight strings of one input), and written as the six runs they make it does
	// not: see Arch.Runs. The little-endian rule gains nothing from the runs and would pay
	// their atoms, so it keeps the two choices.
	loads := []string{"0010 ?ttt aaaaaaaa", "1111 0000 0100 1111 0000 tttt aaaaaaaa"} // movs r, #imm8 | mov.w r, #imm8
	stores := []string{wide("000").Bits, "0111 ?ooo oo??? ttt"}                       // strb.w | strb (16-bit)
	var bytewise, again []Run
	for _, s := range stores {
		for _, l := range loads {
			bytewise = append(bytewise, Run{Code: []string{l, s}})
		}
		again = append(again, Run{Code: []string{s}, Again: true})
	}
	var runs map[int][]Run
	if be {
		runs = map[int][]Run{1: append(bytewise, again...)}
	}
	return &Arch{ID: id, Label: label, Unit: 2, CodeBE: be, DataBE: be, Sample: map[byte]uint64{'n': 13}, Runs: runs,
		Notes: bigEndianNote(be) + "Models movs and movw with movt, then the 16- and 32-bit strb/strh/str encodings. The 16-bit encodings have few fixed bits, so short strings give weak patterns.",
		Load: map[int]Seq{
			1: {{Alts: []Alt{{Bits: loads[0]}, {Bits: loads[1]}}}},
			2: {{Alts: []Alt{{Bits: movw("0100")}, {Bits: "0010 ?ttt aaaaaaaa", Max: 0xff}}}}, // movw | movs for a small value
			// movw, or movs for a low half that fits; movt
			4: {{Alts: []Alt{{Bits: movw("0100")}, {Bits: "0010 ?ttt aaaaaaaa"}}, Width: 16}, {Alts: []Alt{{Bits: movw("1100")}}, Shift: 16, ZeroSkip: true}},
		},
		Save: map[int]Seq{
			1: {{Alts: []Alt{{Bits: stores[0]}, {Bits: stores[1]}}}},
			2: {{Alts: []Alt{wide("010"), {Bits: "1000 ?ooo oo??? ttt"}}}},                               // strh.w | strh (16-bit)
			4: {{Alts: []Alt{wide("100"), {Bits: "0110 ?ooo oo??? ttt"}, {Bits: "1001 ?ttt oooooooo"}}}}, // str.w | str | str sp-relative
		},
		gate: leOnly(gate{elf: 40, elfBE: be, pe: []int{0x1c2, 0x1c4}, macho: 12}),
	}
}

func armArchs() {
	register(
		arm64("arm64", "AArch64", false),
		arm64("arm64be", "AArch64, big-endian data", true),
		arm32("arm", "ARM (A32)", false),
		arm32("armeb", "ARM (A32), big-endian", true),
		thumb("thumb", "Thumb / Thumb-2", false),
		thumb("thumbeb", "Thumb / Thumb-2, big-endian", true),
	)
}
