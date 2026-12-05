// Package arch describes how each processor encodes the instructions that build a string on
// the stack, and turns those descriptions into YARA-X hex patterns and into concrete bytes.
package arch

import "github.com/stvemillertime/Cerebro-NG/internal/ir"

// nibbleValues lists the values a nibble may take under a mask (set bits are fixed). A
// fully free nibble gives nil: it is written as `?`.
func nibbleValues(v, mask byte) []byte {
	if mask == 0 {
		return nil
	}
	var out []byte
	for x := byte(0); x < 16; x++ {
		if x&mask == v&mask {
			out = append(out, x)
		}
	}
	return out
}

// ByteToken converts one byte with an arbitrary bit mask (set bits are fixed, clear bits
// are free) into what a YARA-X hex pattern can say. YARA-X can only leave a whole nibble
// free, so a nibble that is partly fixed is spelled out as an alternation of the values it
// can take: value 0xE8 under mask 0xE0 becomes `(e? | f?)`. The result matches exactly the
// bytes the mask allows.
func ByteToken(v, mask byte) ir.HexToken {
	his, los := nibbleValues(v>>4, mask>>4), nibbleValues(v&0x0f, mask&0x0f)
	var nibMask byte
	if his != nil {
		nibMask |= 0xf0
	} else {
		his = []byte{0}
	}
	if los != nil {
		nibMask |= 0x0f
	} else {
		los = []byte{0}
	}
	one := func(h, l byte) ir.HexToken {
		if nibMask == 0xff {
			return ir.HexToken{T: ir.TByte, V: h<<4 | l}
		}
		return ir.HexToken{T: ir.TMasked, V: h<<4 | l, Mask: nibMask}
	}
	if len(his)*len(los) == 1 {
		return one(his[0], los[0])
	}
	alt := ir.HexToken{T: ir.TAlt}
	for _, h := range his {
		for _, l := range los {
			alt.Options = append(alt.Options, []ir.HexToken{one(h, l)})
		}
	}
	return alt
}

// LooseToken is ByteToken with a budget. YARA-X spends compile time on every value a
// partly fixed byte can take, and runs of such bytes multiply, so a nibble that would need
// more than two options (or any at all, with widen set) gives up its fixed bits and
// becomes a wildcard. Nibbles that hold immediate bits (imm) are always kept exact: those
// bits are the string. The result matches every byte the mask allows, and possibly more.
func LooseToken(v, mask, imm byte, widen bool) ir.HexToken {
	for _, nib := range []byte{0xf0, 0x0f} {
		m := mask & nib
		if m == 0 || m == nib || imm&nib != 0 {
			continue
		}
		free := 0
		for b := nib; b != 0; b &= b - 1 {
			if m&(b&-b) == 0 {
				free++
			}
		}
		if widen || free > 1 {
			mask &^= nib
		}
	}
	partial := func(nib byte) bool { return mask&nib != 0 && mask&nib != nib }
	if partial(0xf0) && partial(0x0f) && imm == 0 {
		mask &^= 0x0f // two options in each nibble would make four for the byte
	}
	return ByteToken(v, mask)
}
