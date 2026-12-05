package arch

import (
	"fmt"
	"strings"
)

// gate holds the machine identifiers that file headers use for an architecture.
type gate struct {
	elf      int   // e_machine
	elfBE    bool  // EI_DATA is big-endian
	elfClass int   // EI_CLASS when it must be checked (MIPS32 and MIPS64 share e_machine)
	pe       []int // IMAGE_FILE_HEADER.Machine
	macho    int   // cputype; 0 when the architecture has no Mach-O form
	macho64  bool
}

// Gate returns a YARA-X condition that is true for files whose header names this
// architecture, in the selected formats. It is empty when the architecture has no form in
// any of them. A Mach-O universal (fat) file passes without its slices being inspected.
func (a *Arch) Gate(pe, elf, macho bool) string {
	g := a.gate
	var terms []string
	if elf && g.elf != 0 {
		t := "uint32(0) == 0x464c457f"
		if g.elfClass != 0 {
			t += fmt.Sprintf(" and uint8(4) == %d", g.elfClass)
		}
		if g.elfBE {
			t += fmt.Sprintf(" and uint8(5) == 2 and uint16be(18) == %d", g.elf)
		} else {
			t += fmt.Sprintf(" and uint8(5) == 1 and uint16(18) == %d", g.elf)
		}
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
		terms = append(terms, "uint16(0) == 0x5a4d and uint32(uint32(0x3c)) == 0x00004550 and "+m)
	}
	if macho && g.macho != 0 {
		magic := "0xfeedface"
		if g.macho64 {
			magic = "0xfeedfacf"
		}
		terms = append(terms, fmt.Sprintf("uint32(0) == %s and uint32(4) == %#08x", magic, g.macho), "uint32(0) == 0xbebafeca")
	}
	switch len(terms) {
	case 0:
		return ""
	case 1:
		return terms[0]
	}
	return "(" + strings.Join(terms, " or ") + ")"
}
