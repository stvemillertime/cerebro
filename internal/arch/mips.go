package arch

import "strings"

// MIPS32 and MIPS64, both byte orders. Free fields: t is the register that carries the
// value, s the source register of ori, o the stack offset. In the parts form t is never
// $zero: a value loaded into it is thrown away, so no compiler does it, and tables of
// words such as 24 00 00 41 read as li $zero, 'A'. ori is left as it is: its t shares a
// byte with s, and spelling that byte out would take some hundred alternatives.

func mips(id, label string, be, is64 bool) *Arch {
	li := "001?01 00000 ttttt" + rep("a", 16) // li: addiu r, $zero, imm16 or ori r, $zero, imm16
	store := func(op string) Seq {            // base register 24-31, which holds sp (29) and fp (30)
		return Seq{one(op + " 11!!? ttttt ???????? oooooooo")}
	}
	twin := ""
	if is64 { // the same code as MIPS32 in the same byte order
		twin = strings.Replace(id, "mips64", "mips", 1)
	}
	return &Arch{ID: id, Label: label, Twin: twin, Unit: 4, CodeBE: be, DataBE: be, Sample: map[byte]uint64{'t': 1, 's': 1},
		Notes: "Models li (addiu/ori from $zero) and lui+ori, then sb/sh/sw through sp or fp. Eight-byte values are built with shifts and adds that hide the string's bytes, so there is no 8-byte form.",
		Load: map[int]Seq{
			// A byte with its top bit set is loaded zero-extended by clang (addiu $1,$zero,233)
			// and sign-extended by GCC (li $2,-23, addiu with 0xffe9); sb stores the low byte
			// of either.
			1: {{Alts: []Alt{{Bits: li, NonZero: 't'}, {Bits: "001001 00000 ttttt 11111111" + rep("a", 8), Min: 0x80, NonZero: 't'}}}},
			2: {{Alts: []Alt{{Bits: li, NonZero: 't'}}}},
			4: {{Alts: []Alt{{Bits: "001111 00000 ttttt" + rep("a", 16), NonZero: 't'}}, Shift: 16, ZeroSkip: true}, {Alts: []Alt{{Bits: "001101 sssss ttttt" + rep("a", 16)}, {Bits: "001001 00000 ttttt" + rep("a", 16), Max: 0x7fff, NonZero: 't'}}, ZeroSkip: true}}, // lui; ori, or addiu from $zero alone for a value it does not sign-extend
		},
		Save: map[int]Seq{1: store("101000"), 2: store("101001"), 4: store("101011")}, // sb, sh, sw
		// bal over the data: the branch field counts words from the delay slot.
		Call: &CallSpec{Op: Seq{one("0000 0100 0001 0001" + rep("a", 16))}, Imm: func(n int) uint64 { return uint64(1+(n+3)/4) & 0xffff }, Slot: 4, Align: 4},
		gate: gate{elf: 8, elfBE: be, elfClass: map[bool]int{false: 1, true: 2}[is64]},
	}
}

func mipsArchs() {
	register(
		mips("mips", "MIPS32, big-endian", true, false),
		mips("mipsel", "MIPS32, little-endian", false, false),
		mips("mips64", "MIPS64, big-endian", true, true),
		mips("mips64el", "MIPS64, little-endian", false, true),
	)
	registry["mipsel"].gate.pe = []int{0x166, 0x169}
}
