package arch

// x86 and x64. Immediates are stored least significant byte first, so the string's bytes
// appear in order inside each instruction.

const disp32 = " oooooooo ???????? ???????? ????????"

// x86addr lists the ModRM forms that address the stack. reg is the three-bit register
// field: "000" for the immediate stores (it is an opcode extension there), "rrr" for
// register stores, where the pattern also leaves the two mode bits free rather than spell
// out every register.
func x86addr(reg string) []Alt {
	m8, m32, m0 := "01", "10", "00"
	if reg != "000" {
		m8, m32, m0, reg = "?!", "!?", "??", "???"
	}
	return []Alt{
		{Bits: m8 + reg + "101 oooooooo", Base: "bp"},  // [ebp + disp8]
		{Bits: m32 + reg + "101" + disp32, Base: "bp"}, // [ebp + disp32]
		// Through any other register: size-optimised code takes the buffer's address once
		// (lea rdi, [rsp+8]) and stores through that. Only with base=reg: see Alt.Base. The
		// first chunk has no displacement and the others eight bits of it: a buffer past
		// 127 bytes is not modelled, nor a base in r8 to r15 (see Alt.Low).
		{Bits: m8 + reg + "nnn oooooooo", Base: "reg"},          // [reg + disp8]
		{Bits: m0 + reg + "nnn", Base: "reg", Head: true},       // [reg]
		{Bits: m8 + reg + "100 00100100 oooooooo", Base: "sp"},  // [esp + disp8]
		{Bits: m32 + reg + "100 00100100" + disp32, Base: "sp"}, // [esp + disp32]
		{Bits: m0 + reg + "100 00100100", Base: "sp"},           // [esp]
	}
}

func imm(bytes int) string { return rep("a", 8*bytes) }

const (
	rex    = "0100!00? " // REX with W and B free: 40, 41, 48, 49
	popReg = "0101!???"  // pop r32/r64
	movR32 = "1011!???"  // mov r32, imm32
	pushI8 = "01101010"  // push imm8
)

func x86(id, label, notes string, x64 bool) *Arch {
	// opcode gives the opcode bytes, with an optional REX prefix on x64.
	opcode := func(prefix, op string) Part {
		p := Part{Alts: []Alt{{Bits: prefix + op}}}
		if x64 && prefix == "" {
			p.Alts = append(p.Alts, Alt{Bits: rex + op, Low: true})
		} else if x64 {
			p.Alts = append(p.Alts, Alt{Bits: prefix + "0100000? " + op, Low: true}) // REX.W would undo the 16-bit prefix
		}
		return p
	}
	store := func(prefix, op string, size int) Seq {
		return Seq{opcode(prefix, op), {Alts: x86addr("000")}, one(imm(size))}
	}
	// A store from r8-r15 carries a REX prefix, between the 16-bit prefix and the opcode.
	save := func(prefix, op string) Seq {
		p := Part{Alts: []Alt{{Bits: prefix + op}}}
		if x64 {
			p.Alts = append(p.Alts, Alt{Bits: prefix + "0100 0!0? " + op, Low: true})
		}
		return Seq{p, {Alts: x86addr("rrr")}}
	}
	a := &Arch{ID: id, Label: label, Notes: notes, Unit: 1, ImmLE: true, Bases: true, Sample: map[byte]uint64{'n': 7},
		Store: map[int]Seq{
			1: store("", "11000110", 1),          // mov byte [..], imm8
			2: store("01100110 ", "11000111", 2), // mov word [..], imm16
			4: store("", "11000111", 4),          // mov dword [..], imm32 (with REX.W: a sign-extended qword)
		},
		Load: map[int]Seq{
			1: {{Alts: []Alt{{Bits: movR32 + imm(4)}, {Bits: "1011???? " + imm(1)}, {Bits: pushI8 + imm(1) + popReg, Max: 0x7f}}}}, // mov r32 | mov r8 | push/pop
			2: {{Alts: []Alt{{Bits: movR32 + imm(4)}, {Bits: "01100110 " + movR32 + imm(2)}, {Bits: pushI8 + imm(1) + popReg, Max: 0x7f}}}},
			4: {{Alts: []Alt{{Bits: movR32 + imm(4)}, {Bits: "01101000" + imm(4) + popReg}}}}, // mov r32 | push imm32, pop
		},
		Save: map[int]Seq{
			1: save("", "10001000"),          // mov [..], r8
			2: save("01100110 ", "10001001"), // mov [..], r16
			4: save("", "10001001"),          // mov [..], r32
		},
		// push imm32, or push imm8 for a small value: assemblers pick the short form
		Push: &PushSpec{Size: 4, Op: Seq{{Alts: []Alt{{Bits: "01101000" + imm(4)}, {Bits: pushI8 + imm(1), Max: 0x7f}}}}, Zero: pushZero(x64)},
		// The call over the string is all the pattern holds: what follows may pop the
		// address (pop esi), or take it as the argument it already is (call [LoadLibraryA]).
		Call: &CallSpec{Op: Seq{one("11101000" + imm(4))}, Imm: func(n int) uint64 { return uint64(n) }, Align: 1},
	}
	if x64 {
		a.Merged = &Merged{}                    // the Go compiler, on amd64
		movabs := "0100100? " + movR32 + imm(8) // movabs r64, imm64
		a.Load[8] = Seq{one(movabs)}
		a.Save[8] = Seq{one("01001?0? 10001001"), {Alts: x86addr("rrr")}}                                // mov [..], r64
		a.Load[2][0].Alts = append(a.Load[2][0].Alts, Alt{Bits: "01100110 0100000! " + movR32 + imm(2)}) // mov r8w-r15w, imm16
		// movabs then push of the register; a value that fits is pushed directly (sign-extended).
		// A push of r8 to r15 has a REX prefix of its own (49 ba .. 41 52 for r10): without
		// it the byte after the movabs pushes one of the first eight registers, which do
		// not hold the string.
		a.Push = &PushSpec{Size: 8, Zero: pushZero(true),
			Op: Seq{{Alts: []Alt{{Bits: "01001000 " + movR32 + imm(8) + popRegAsPush}, {Bits: "01001001 " + movR32 + imm(8) + "01000001 " + popRegAsPush},
				{Bits: "01101000" + imm(4), Max: 0x7fffffff}, {Bits: pushI8 + imm(1), Max: 0x7f}}}}}
	}
	return a
}

const popRegAsPush = "0101 0???" // push r64

// pushZero is the push of a terminator of its own: push 0, or the push of a register that
// holds zero (xor eax, eax; push eax), the other way shellcode writes it. Which register
// holds zero, and where it was zeroed, is left open; on x64 it can be r8 to r15.
func pushZero(x64 bool) Seq {
	alts := []Alt{{Bits: pushI8 + "00000000"}, {Bits: popRegAsPush}}
	if x64 {
		alts = append(alts, Alt{Bits: "01000001 " + popRegAsPush})
	}
	return Seq{{Alts: alts}}
}

func x86Archs() {
	register(
		x86("x86", "x86 (32-bit)",
			"Stores are matched through ebp or esp with an 8- or 32-bit displacement, and with base=reg through another register that holds the buffer's address, as size-optimised code does (lea rdi, [rsp+8]; mov byte [rdi+1], 'i'). With base=reg a chunk that comes three times or more in the string may also be stored from a register that holds it (mov al, 'l'; mov [rdi+6], al). A compiler may interleave other code or reorder the stores; gap and order cover the usual cases. A terminator pushed on its own is push 0 or the push of any register, taken to hold zero (xor eax, eax; push eax). A call over the string is matched up to the string's end: what follows may pop the address or pass it on as an argument.", false),
		x86("x64", "x64 (64-bit x86)",
			"As x86, plus REX-prefixed stores and movabs of eight bytes at a time followed by a store. The push form is movabs into a register followed by a push of it.", true),
	)
	registry["x86"].gate = gate{elf: 3, pe: []int{0x14c}, macho: 7}
	registry["x64"].gate = gate{elf: 62, pe: []int{0x8664}, macho: 0x01000007, macho64: true}
}
