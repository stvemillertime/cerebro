package arch

// SuperH (SH-4 and its relatives): 16-bit instructions. Free fields: t is the register
// that carries the value, n the base register, o the offset.

func sh(id, label string, be bool) *Arch {
	mov := "1110 tttt aaaaaaaa" // mov #imm8, Rn (sign-extended)
	code := func(le, be_ string) string {
		if be {
			return be_
		}
		return le
	}
	// A store with a displacement only takes r0 as its source, so compilers put
	// mov Rm, r0 between the load and the store, and set up the base register before each.
	return &Arch{ID: id, Label: label, Unit: 2, CodeBE: be, DataBE: be, Sample: map[byte]uint64{'t': 1, 'n': 14},
		Notes: "Models mov #imm8 then mov.b (mov.w for a UTF-16 character), allowing for the register copy SuperH needs before a store with a displacement. " +
			"Anything wider than a byte is loaded from a literal pool next to the code; those bytes sit together in the file and the plain-text pattern finds them.",
		Load: map[int]Seq{1: {one(mov)}, 2: {{Alts: []Alt{{Bits: mov, Max: 0x7f}}}}},
		Save: map[int]Seq{
			1: {{Alts: []Alt{{Bits: "1000 0000 nnnn oooo"}, {Bits: "0010 nnnn tttt 0000"}}}}, // mov.b r0, @(disp,Rn) | mov.b Rm, @Rn
			2: {{Alts: []Alt{{Bits: "1000 0001 nnnn oooo"}, {Bits: "0010 nnnn tttt 0001"}}}}, // mov.w r0, @(disp,Rn) | mov.w Rm, @Rn
		},
		Mid:  &Filler{Max: 2, Sample: [2]string{"", code("1360", "6013")}},         // mov r1, r0
		Lead: &Filler{Max: 4, Sample: [2]string{"", code("e3611071", "61e37110")}}, // mov r14, r1; add #16, r1 (past offset 15)
		// bsr over the data: the field counts 16-bit units from the end of the delay slot.
		Call: &CallSpec{Op: Seq{one("1011" + rep("a", 12))}, Imm: func(n int) uint64 { return uint64((n+1)/2) & 0xfff }, Slot: 2, Align: 2},
		gate: gate{elf: 42, elfBE: be},
	}
}

func shArchs() {
	register(sh("sh4", "SuperH (SH-4), little-endian", false), sh("sh4eb", "SuperH (SH-4), big-endian", true))
	registry["sh4"].gate.pe = []int{0x1a2, 0x1a6, 0x1a8}
}
