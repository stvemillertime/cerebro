package arch

// SPARC V8 and V9. Free fields: t is the register that carries the value, s the source
// register of or, o the stack offset.

func sparc(id, label string, v9 bool) *Arch {
	// A value that fits 13 bits is one mov (or from %g0); a wider one is sethi of the
	// upper 22 bits, then or of the lower 10.
	wide := Seq{
		{Alts: []Alt{{Bits: "00 ttttt 100" + rep("a", 22)}}, Shift: 10, Min: 0x1000},
		{Alts: []Alt{{Bits: "10 ttttt 000010 sssss 1 000 aaaaaaaaaa", Min: 0x1000}, {Bits: "10 ttttt 000010 00000 1 aaaaaaaaaaaaa", Max: 0xfff}}, ZeroSkip: true},
	}
	// A 16-bit value with its top bit set is zero-extended by clang and sign-extended by
	// GCC: only the six sethi bits that belong to the value are fixed. (GCC's single
	// mov -N for values from 0xf000 is not modelled.)
	narrow := Seq{{Alts: []Alt{{Bits: "00 ttttt 100" + rep("?", 16) + "aaaaaa"}}, Shift: 10, Min: 0x1000}, wide[1]}
	zero := Alt{Bits: "10 ttttt 000010 00000 0 00000000 00000", Zero: true} // mov %g0, r
	wide[1].Alts = append(wide[1].Alts, zero)
	narrow[1] = wide[1]
	store := func(op3 string) Seq { // through %sp (%o6) or %fp (%i6)
		return Seq{one("11 ttttt " + op3 + " !1110 1" + rep("o", 13))}
	}
	a := &Arch{ID: id, Label: label, Unit: 4, CodeBE: true, DataBE: true, Sample: map[byte]uint64{'t': 24, 's': 24},
		Refs:  []string{"https://sparc.org/technical-documents/"},
		Notes: "Models mov and sethi+or, then stb/sth/st through %sp or %fp. Compilers often copy longer strings from read-only data instead, which the plain-text pattern finds.",
		Load:  map[int]Seq{1: {{Alts: []Alt{{Bits: "10 ttttt 000010 00000 1 ????? aaaaaaaa"}, zero}}}, 2: narrow, 4: wide}, // the bits above a byte are its sign under GCC
		Save:  map[int]Seq{1: store("000101"), 2: store("000110"), 4: store("000100")},                                     // stb, sth, st
		// call over the data: the field counts words from the call; a delay slot follows it.
		Call: &CallSpec{Op: Seq{one("01" + rep("a", 30))}, Imm: func(n int) uint64 { return uint64(2 + (n+3)/4) }, Slot: 4, Align: 4},
		gate: gate{elf: 2, elf2: 18, elfBE: true}, // EM_SPARC, EM_SPARC32PLUS
	}
	if v9 {
		a.gate = gate{elf: 43, elfBE: true}
		a.Twin = "sparc" // the same code as V8
	}
	return a
}

func sparcArchs() {
	register(sparc("sparc", "SPARC (32-bit, V8)", false), sparc("sparc64", "SPARC64 (V9)", true))
}
