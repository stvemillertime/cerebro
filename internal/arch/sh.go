package arch

// SuperH (SH-4 and its relatives): 16-bit instructions. Free fields: t is the register
// that carries the value, n the base register, o the offset.

func sh(id, label string, be bool) *Arch {
	// A store with a displacement only takes r0 as its source and reaches 15 units, so the
	// same assignments come out as two different shapes.
	//
	// Optimised (GCC 12 at -O1, -O2 and -Os, for stores the compiler has to keep), the
	// character is loaded into r0 and stored, or loaded into another register and copied
	// to r0 when it is used again later, and then only copied and stored, or only stored:
	// the load form. A store without a displacement takes any register, and only the first
	// character can have one, so its load takes any register and its store is not looked at.
	// Past displacement 15 optimised code sets up a second base register (mov r15, r1;
	// add #16, r1) and stores the next character with no displacement. The load form does
	// not follow a string across that: a run for it at every character cost 2.3 million
	// atoms for the tight strings of one input, measured, where the rule has 0.25 million.
	// The load form with a gap (gap=0-4) does.
	//
	// Without optimisation GCC builds every character the same way (see
	// testdata/stackstrings/obj/sh4/chars.O0.dis): the rebase form.
	//
	//	mov r14, r1        the frame pointer, copied before each character
	//	add #16, r1        past displacement 15 only
	//	mov #107, r2       the character
	//	mov r2, r0         for a store with a displacement; left out at displacement 0,
	//	mov.b r0, @(1,r1)  where the store is mov.b r2, @r1
	//
	// One pattern used to cover both with jumps for the copies: [0-2] and [0-4] around
	// one fixed byte and a half per character. YARA-X had nothing to search a file for
	// but that byte and a half, and the rule scanned 20 times slower than its neighbours.
	const (
		mov    = "1110 tttt aaaaaaaa"  // mov #imm8, Rn (sign-extended)
		loadR0 = "1110 0000 aaaaaaaa"  // mov #imm8, r0
		toR0   = "0110 0000 0010 0011" // mov r2, r0
		via    = "0110 0000 tttt 0011" // mov Rt, r0
	)
	disp := func(w, base string) string { return "1000 00" + w + " " + base + " oooo" }      // mov.b r0, @(disp,Rn); w is 00 for mov.b, 01 for mov.w
	at := func(w, base, src string) string { return "0010 " + base + " " + src + " 00" + w } // mov.b Rm, @Rn
	runs := func(w string, max uint64) []Run {
		// The first character's store is all free bits, assembled as mov.b Rt, @Rn: it may be
		// that or the store through r0. Spelled out as a choice between the two, YARA-X
		// takes one atom for the pattern and Cerebro's estimate says 4,097.
		first := "??!? nnnn tttt ??" + map[string]string{"00": "??", "01": "?!"}[w]
		return []Run{
			{Code: []string{loadR0, disp(w, "nnnn")}, Max: max},
			{Code: []string{mov, via, disp(w, "nnnn")}, Max: max}, // a character used again later is kept in another register
			{Code: []string{mov, first}, Max: max, Head: true},
			{Code: []string{via, disp(w, "nnnn")}, Max: max, Again: true},
			{Code: []string{disp(w, "nnnn")}, Max: max, Again: true},
		}
	}
	stores := func(w string) [][]string {
		return [][]string{{at(w, "0001", "0010")}, {toR0, disp(w, "0001")}} // mov.b r2, @r1 | mov r2, r0; mov.b r0, @(disp,r1)
	}
	return &Arch{ID: id, Label: label, Unit: 2, CodeBE: be, DataBE: be, Sample: map[byte]uint64{'t': 2, 'n': 14},
		Notes: "The load form models mov #imm8 then mov.b (mov.w for a UTF-16 character) as optimised code has them: through r0 with nothing in between, or by way of another register for a character that is used again. " +
			"It does not follow a string past displacement 15, where the code sets up another base register; with gap=0-4 it does. " +
			"The rebase form models what GCC emits without optimisation: mov r14, r1 before every character, an add after it past displacement 15, the load, and a store through r1 that goes by way of r0 when it has a displacement. " +
			"Code that fits neither is not matched; a gap on the load form allows other instructions between a load and its store and between characters. " +
			"Anything wider than a byte is loaded from a literal pool next to the code; those bytes sit together in the file and the plain-text pattern finds them.",
		Load: map[int]Seq{1: {one(mov)}, 2: {{Alts: []Alt{{Bits: mov, Max: 0x7f}}}}},
		Save: map[int]Seq{
			1: {{Alts: []Alt{{Bits: disp("00", "nnnn")}, {Bits: at("00", "nnnn", "tttt")}}}},
			2: {{Alts: []Alt{{Bits: disp("01", "nnnn")}, {Bits: at("01", "nnnn", "tttt")}}}},
		},
		Runs: map[int][]Run{1: runs("00", 0), 2: runs("01", 0x7f)},
		Rebase: &Rebase{
			Copy:   "0110 0001 1110 0011", // mov r14, r1
			Add:    "0111 0001 oooooooo",  // add #imm8, r1
			Stores: map[int][][]string{1: stores("00"), 2: stores("01")},
		},
		// bsr over the data: the field counts 16-bit units from the end of the delay slot.
		Call: &CallSpec{Op: Seq{one("1011" + rep("a", 12))}, Imm: func(n int) uint64 { return uint64((n+1)/2) & 0xfff }, Slot: 2, Align: 2},
		gate: gate{elf: 42, elfBE: be},
	}
}

func shArchs() {
	register(sh("sh4", "SuperH (SH-4), little-endian", false), sh("sh4eb", "SuperH (SH-4), big-endian", true))
	registry["sh4"].gate.pe = []int{0x1a2, 0x1a6, 0x1a8}
}
