package arch

// PowerPC, 32- and 64-bit, both byte orders. Free fields: t is the register that carries
// the value, s the source register of ori, o the stack offset.

func ppc(id, label string, le, is64 bool) *Arch {
	imm16 := rep("a", 16)
	li := "001110 ttttt 00000" + imm16 // li: addi r, 0, imm16
	store := func(op string) Seq {     // through r1 (the stack pointer) or r31 (the frame pointer)
		return Seq{{Alts: []Alt{{Bits: op + " ttttt 00001" + rep("o", 16)}, {Bits: op + " ttttt 11111" + rep("o", 16)}}}}
	}
	notes := "Models li and lis+ori, then stb/sth/stw through r1 or r31."
	if is64 {
		notes += " Eight-byte values are built with shifts and rotates that hide the string's bytes, so there is no 8-byte form."
	}
	a := &Arch{ID: id, Label: label, Unit: 4, CodeBE: !le, DataBE: !le, Sample: map[byte]uint64{'t': 3, 's': 3}, Notes: notes,
		Refs: []string{"https://openpowerfoundation.org/specifications/isa/"},
		Load: map[int]Seq{
			// A byte with its top bit set is loaded zero-extended by clang and sign-extended
			// by GCC, so the upper half of the immediate is left open.
			1: {one("001110 ttttt 00000 ????????" + rep("a", 8))},
			2: {{Alts: []Alt{{Bits: li}, {Bits: "011000 sssss ttttt" + imm16, Min: 0x8000}}}}, // li, or clang's ori onto a zeroed register
			4: {{Alts: []Alt{{Bits: "001111 ttttt 00000" + imm16}}, Shift: 16, ZeroSkip: true}, // lis
				{Alts: []Alt{{Bits: "011000 sssss ttttt" + imm16, Min: 0x8000}, {Bits: li, Max: 0x7fff}}, ZeroSkip: true}}, // ori, or li alone for a small value
		},
		// One character as a part: li with the upper byte of the immediate written out (zero,
		// or ones under GCC for a byte with its top bit set) and the top bits of the register
		// too, so that three of the four bytes are fixed. GCC at -O2 loads the characters
		// into registers ahead of the stores, which only the parts form follows.
		PartLoad: map[int]Seq{1: {{Alts: partLi()}}},
		Save:     map[int]Seq{1: store("100110"), 2: store("101100"), 4: store("100100")}, // stb, sth, stw
		// bl over the data: the branch field counts words from the bl itself.
		Call: &CallSpec{Op: Seq{one("010010" + rep("a", 24) + "01")}, Imm: func(n int) uint64 { return uint64(1+(n+3)/4) & 0xffffff }, Align: 4},
		gate: gate{elf: 20, elfBE: !le, elfClass: 1},
	}
	if is64 {
		a.gate.elf, a.gate.elfClass = 21, 2
		a.Twin = map[bool]string{false: "ppc", true: "ppcle"}[le] // the same code as 32-bit PowerPC in the same byte order
	}
	return a
}

// partLi is li of an 8-bit value into each quarter of the registers: r0-r7, r8-r15,
// r16-r23, r24-r31. The register's two top bits share a byte with the opcode, and written
// out they make that byte a fixed one.
func partLi() []Alt {
	var out []Alt
	for _, hi := range []string{"00", "01", "10", "11"} {
		out = append(out,
			Alt{Bits: "001110 " + hi + "ttt 00000 00000000" + rep("a", 8)},
			Alt{Bits: "001110 " + hi + "ttt 00000 11111111" + rep("a", 8), Min: 0x80})
	}
	return out
}

func ppcArchs() {
	register(
		ppc("ppc", "PowerPC (32-bit), big-endian", false, false),
		ppc("ppcle", "PowerPC (32-bit), little-endian", true, false),
		ppc("ppc64", "PowerPC64, big-endian", false, true),
		ppc("ppc64le", "PowerPC64, little-endian", true, true),
	)
	registry["ppc"].gate.macho, registry["ppc"].gate.machoBE = 18, true
	registry["ppc64"].gate.macho, registry["ppc64"].gate.machoBE, registry["ppc64"].gate.macho64 = 0x01000012, true, true
	registry["ppcle"].gate.pe = []int{0x1f0, 0x1f1}
}
