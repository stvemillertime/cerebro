package arch

// Motorola 68000 family. An immediate is whole bytes, most significant first, so the
// string's bytes appear in order inside each instruction. Free fields: n is the address
// register the stack is reached through, o the offset.

func m68kArchs() {
	// move #imm to (d16,An) or to (An). size is the two-bit size field; a byte immediate
	// sits in the low half of a word.
	// A zero is stored with clr, whose size field is clrSize.
	store := func(size, clrSize, imm string) Seq {
		return Seq{{Alts: []Alt{
			{Bits: "00" + size + " nnn 101 111 100" + imm + rep("o", 16)},          // move #imm, (d16,An)
			{Bits: "00" + size + " nnn 010 111 100" + imm},                         // move #imm, (An)
			{Bits: "0100 0010 " + clrSize + " 101 nnn" + rep("o", 16), Zero: true}, // clr (d16,An)
			{Bits: "0100 0010 " + clrSize + " 010 nnn", Zero: true},                // clr (An)
		}}}
	}
	register(&Arch{ID: "m68k", Label: "Motorola 68000 family", Unit: 2, CodeBE: true, DataBE: true, Sample: map[byte]uint64{'n': 6},
		Refs:  []string{"https://www.nxp.com/docs/en/reference-manual/M68000PRM.pdf"},
		Notes: "Models move.b/.w/.l of an immediate to the frame or stack (clr for a zero), and pushes through -(sp) with move.l or pea.",
		Store: map[int]Seq{1: store("01", "00", "00000000"+rep("a", 8)), 2: store("11", "01", rep("a", 16)), 4: store("10", "10", rep("a", 32))},
		// move.l #imm, -(sp) | pea (imm).l
		Push: &PushSpec{Size: 4, Op: Seq{{Alts: []Alt{{Bits: "0010 1111 0011 1100" + rep("a", 32)}, {Bits: "0100 1000 0111 1001" + rep("a", 32)}}}},
			Zero: Seq{one("0100 0010 1010 0111")}}, // clr.l -(sp)
		// bsr.w over the data: the displacement counts bytes from its own word.
		Call: &CallSpec{Op: Seq{one("0110 0001 0000 0000" + rep("a", 16))}, Imm: func(n int) uint64 { return uint64(2+(n+1)/2*2) & 0xffff }, Align: 2},
		gate: gate{elf: 4, elfBE: true, macho: 6, machoBE: true},
	})
}
