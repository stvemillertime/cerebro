package arch

// RISC-V, RV32 and RV64, with the compressed (C) instructions compilers mix in. An
// instruction is stored least significant byte first, whatever its length. Free fields: t
// is the register that carries the value, s the source register of addi, o the stack offset.

func riscv(id, label string, is64 bool) *Arch {
	// addi after lui adds the low 12 bits, sign-extended; RV64 compilers use addiw there.
	lo := "aaaaaaaaaaaa sssss 000 ttttt 0010011"
	if is64 {
		lo = "aaaaaaaaaaaa sssss 000 ttttt 001!011"
	}
	li := []Alt{{Bits: "aaaaaaaaaaaa 00000 000 ttttt 0010011", Max: 0x7ff}, {Bits: "010 a ttttt bbbbb 01", Max: 31}} // li (addi from zero) | c.li
	// lui takes the upper 20 bits plus the carry out of addi's sign extension; c.lui holds 6 of them.
	wide := Seq{
		{Alts: []Alt{{Bits: rep("a", 20) + " ttttt 0110111"}, {Bits: "011 a ttttt bbbbb 01", Max: 0x1f7ff}}, Shift: 12, Add: 0x800, ZeroSkip: true},
		{Alts: append([]Alt{{Bits: lo, Min: 0x800}}, li...), ZeroSkip: true},
	}
	// A narrow value with its top bit set is zero-extended by clang and sign-extended by
	// GCC, so the bits above it are left open. A 16-bit value from 0xf800 sign-extends to
	// one that needs no lui (li -1); clang's lui 0x10 for those is not modelled.
	narrow := Seq{
		{Alts: []Alt{{Bits: rep("?", 16) + "aaaa ttttt 0110111"}, {Bits: "011 ? ttttt ?aaaa 01"}}, Shift: 12, Add: 0x800, ZeroSkip: true},
		{Alts: append([]Alt{{Bits: lo, Min: 0x800}}, li...), ZeroSkip: true},
	}
	byteLoad := []Alt{{Bits: "????aaaaaaaa 00000 000 ttttt 0010011"}, li[1], {Bits: "010 a ttttt bbbbb 01", Min: 0xe0}} // li | c.li | c.li of a negative
	store := func(funct3 string) Alt {                                                                                  // through sp (x2) or s0 (x8)
		return Alt{Bits: "ooooooo ttttt 0?0!0 " + funct3 + " ooooo 0100011"}
	}
	return &Arch{ID: id, Label: label, Unit: 2, Whole: true, Sample: map[byte]uint64{'t': 10, 's': 10},
		Refs: []string{"https://github.com/riscv/riscv-isa-manual"},
		Notes: "Models li (addi, c.li) and lui+addi (addiw on RV64, c.lui), where lui carries the upper 20 bits plus one when bit 11 is set, then sb/sh/sw (c.swsp) through sp or s0. " +
			"The stores have few fixed bits, so short strings give weak patterns. Eight-byte values are loaded from a literal pool, which the plain-text pattern finds.",
		Load: map[int]Seq{1: {{Alts: byteLoad}}, 2: narrow, 4: wide},
		Save: map[int]Seq{
			1: {{Alts: []Alt{store("000")}}},                                // sb
			2: {{Alts: []Alt{store("001")}}},                                // sh
			4: {{Alts: []Alt{store("010"), {Bits: "110 oooooo ttttt 10"}}}}, // sw | c.swsp
		},
		// jal ra over the data: the offset counts bytes from the jal, its bits shuffled.
		Call: &CallSpec{Op: Seq{one("a dddddddddd c bbbbbbbb 00001 1101111")}, Imm: func(n int) uint64 { return uint64(4+(n+3)/4*4) >> 1 }, Align: 4},
		gate: gate{elf: 243, elfClass: map[bool]int{false: 1, true: 2}[is64]},
	}
}

func riscvArchs() {
	register(riscv("riscv32", "RISC-V (RV32)", false), riscv("riscv64", "RISC-V (RV64)", true))
}
