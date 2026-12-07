package arch

// AArch64, 32-bit ARM (A32) and Thumb / Thumb-2. Free fields: t is the register that
// carries the value, n the base register, o the stack offset.

// arm64 store templates share one loose shape that covers both the scaled form (strb) and
// the unscaled form (sturb), through sp or x29.
func arm64Store(size string) Seq {
	return Seq{one(size + "11100! 00 ???? oooooooo 111!1 ttttt")}
}

func arm64(id, label string, dataBE bool) *Arch {
	movz := "0101 0010 100" + rep("a", 16) + "ttttt"                                              // movz w, #imm16
	movk := func(sf, hw string) string { return sf + "111 0010 1" + hw + rep("a", 16) + "ttttt" } // movk, lsl #(16*hw)
	return &Arch{ID: id, Label: label, Unit: 4, DataBE: dataBE, Sample: map[byte]uint64{'t': 8},
		Notes: "Models mov (movz) with movk for wider values, then strb/strh/str through sp or x29. Optimising compilers usually load strings of eight bytes or more from a literal pool instead; those bytes sit together in the file and the plain-text pattern finds them.",
		Load: map[int]Seq{
			1: {one(movz)},
			2: {one(movz)},
			4: {one(movz), {Alts: []Alt{{Bits: movk("0", "01")}}, Shift: 16, ZeroSkip: true}},
			8: {one("1101 0010 100" + rep("a", 16) + "ttttt"), {Alts: []Alt{{Bits: movk("1", "01")}}, Shift: 16, ZeroSkip: true},
				{Alts: []Alt{{Bits: movk("1", "10")}}, Shift: 32, ZeroSkip: true}, {Alts: []Alt{{Bits: movk("1", "11")}}, Shift: 48, ZeroSkip: true}},
		},
		Save: map[int]Seq{1: arm64Store("00"), 2: arm64Store("01"), 4: arm64Store("10"), 8: arm64Store("11")},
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
