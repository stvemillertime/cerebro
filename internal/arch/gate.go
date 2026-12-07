package arch

import (
	"fmt"
	"strings"
)

// gate holds the machine identifiers that file headers use for an architecture.
type gate struct {
	elf      int   // e_machine
	elf2     int   // a second e_machine value for the same code (SPARC32PLUS)
	elfBE    bool  // EI_DATA is big-endian
	elfClass int   // EI_CLASS when it must be checked (MIPS32 and MIPS64 share e_machine)
	pe       []int // IMAGE_FILE_HEADER.Machine
	macho    int   // cputype; 0 when the architecture has no Mach-O form
	macho64  bool
	machoBE  bool   // the Mach-O header is big-endian (PowerPC, m68k)
	peOnly   string // a whole condition for a platform that lives in PE files (.NET)
	own      string // a whole condition for a platform with its own file format
}

// Gate returns a YARA-X condition that is true for files whose header names this
// architecture, in the selected formats. It is empty when the architecture has no form in
// any of them. A Mach-O universal (fat) file passes without its slices being inspected. A
// platform with a file format of its own (class, dex, wasm) is gated on that format when
// no single format is selected.
func (a *Arch) Gate(pe, elf, macho bool) string {
	g := a.gate
	var terms []string
	if elf && g.elf != 0 {
		t := "uint32be(0) == 0x7f454c46"
		if g.elfClass != 0 {
			t += fmt.Sprintf(" and uint8(4) == %d", g.elfClass)
		}
		order, read := 1, "uint16"
		if g.elfBE {
			order, read = 2, "uint16be"
		}
		machine := fmt.Sprintf("%s(18) == %d", read, g.elf)
		if g.elf2 != 0 {
			machine = fmt.Sprintf("(%s or %s(18) == %d)", machine, read, g.elf2)
		}
		t += fmt.Sprintf(" and uint8(5) == %d and %s", order, machine)
		terms = append(terms, t)
	}
	if pe && len(g.pe) > 0 {
		var ms []string
		for _, m := range g.pe {
			ms = append(ms, fmt.Sprintf("uint16(uint32(0x3c) + 4) == %#04x", m))
		}
		m := ms[0]
		if len(ms) > 1 {
			m = "(" + strings.Join(ms, " or ") + ")"
		}
		terms = append(terms, "uint16be(0) == 0x4d5a and uint32(uint32(0x3c)) == 0x00004550 and "+m)
	}
	if pe && g.peOnly != "" {
		terms = append(terms, g.peOnly)
	}
	if macho && g.macho != 0 {
		// The magic is read big-endian whatever the header's byte order, so that the number
		// reads as the bytes in the file; the cputype is read in the header's order.
		magic, read := "0xcefaedfe", "uint32"
		if g.macho64 {
			magic = "0xcffaedfe"
		}
		if g.machoBE {
			magic, read = "0xfeedface", "uint32be"
			if g.macho64 {
				magic = "0xfeedfacf"
			}
		}
		// A universal (fat) file starts with the magic Java class files also use; there the
		// next field is a class-file version (45 or more), here a small count of slices.
		terms = append(terms, fmt.Sprintf("uint32be(0) == %s and %s(4) == %#08x", magic, read, g.macho), "uint32be(0) == 0xcafebabe and uint32be(4) < 45")
	}
	if pe && elf && macho && g.own != "" {
		terms = append(terms, g.own)
	}
	switch len(terms) {
	case 0:
		return ""
	case 1:
		return terms[0]
	}
	return "(" + strings.Join(terms, " or ") + ")"
}
