package arch

import (
	"fmt"
	"math/bits"

	"github.com/stvemillertime/Cerebro-NG/internal/ir"
)

// An instruction template is a string of bits, most significant first, as the processor
// manual draws it. Spaces are ignored.
//
//	0 1     fixed bits (the opcode)
//	a … h   immediate bits. One letter is one field; a split immediate uses several
//	        letters, and its value is the fields joined in alphabetical order.
//	?       a free bit, assembled as 0
//	!       a free bit, assembled as 1
//	other   a free field (register, stack offset), assembled from a sample value
//
// Free bits become wildcards in the pattern; fixed and immediate bits must match.

// Alt is one way to encode an instruction, or part of one.
type Alt struct {
	Bits string
	Base string // "bp" or "sp" when the encoding addresses the stack through that register
	Max  uint64 // when set, usable only for chunk values up to Max
}

// Part is a run of bytes with one or more alternative encodings. Shift selects which bits
// of the chunk value feed its immediate field.
type Part struct {
	Alts  []Alt
	Shift uint
}

// Seq is a sequence of parts: one instruction, or several that belong together.
type Seq []Part

func one(bits string) Part { return Part{Alts: []Alt{{Bits: bits}}} }

func rep(c string, n int) string {
	s := ""
	for i := 0; i < n; i++ {
		s += c
	}
	return s
}

func isImm(c byte) bool { return c >= 'a' && c <= 'h' }

// immWidth returns the number of immediate bits in a template.
func immWidth(tmpl string) int {
	n := 0
	for i := 0; i < len(tmpl); i++ {
		if isImm(tmpl[i]) {
			n++
		}
	}
	return n
}

func bswap(v uint64, width int) uint64 { return bits.ReverseBytes64(v) >> (64 - width) }

// encode fills a template. imm is the immediate value and known marks which of its bits
// are known; sample gives values for free fields. It returns the instruction bytes in
// memory order, with a mask whose set bits are the ones a pattern must fix.
func (a *Arch) encode(tmpl string, imm, known uint64, sample map[byte]uint64) (val, mask []byte, err error) {
	var s []byte
	width := map[byte]int{}
	for i := 0; i < len(tmpl); i++ {
		if c := tmpl[i]; c != ' ' {
			s = append(s, c)
			width[c]++
		}
	}
	if len(s) == 0 || len(s)%(8*a.Unit) != 0 {
		return nil, nil, fmt.Errorf("%s: template %q is %d bits, not a whole number of %d-byte units", a.ID, tmpl, len(s), a.Unit)
	}
	immW, immAt := 0, map[byte]int{}
	for c := byte('a'); c <= 'h'; c++ {
		immAt[c] = immW
		immW += width[c]
	}
	if a.ImmLE && immW > 8 {
		if immW%8 != 0 {
			return nil, nil, fmt.Errorf("%s: template %q has a %d-bit immediate, not whole bytes", a.ID, tmpl, immW)
		}
		imm, known = bswap(imm, immW), bswap(known, immW)
	}
	val, mask = make([]byte, len(s)/8), make([]byte, len(s)/8)
	seen := map[byte]int{}
	for i, c := range s {
		var bit, fixed uint64
		switch {
		case c == '0' || c == '1':
			bit, fixed = uint64(c-'0'), 1
		case c == '?':
		case c == '!':
			bit = 1
		case isImm(c):
			sh := immW - 1 - immAt[c] - seen[c]
			bit, fixed = imm>>sh&1, known>>sh&1
			seen[c]++
		case c >= 'i' && c <= 'z':
			bit = sample[c] >> (width[c] - 1 - seen[c]) & 1
			seen[c]++
		default:
			return nil, nil, fmt.Errorf("%s: template %q has an unknown character %q", a.ID, tmpl, c)
		}
		val[i/8] |= byte(bit) << (7 - i%8)
		mask[i/8] |= byte(fixed) << (7 - i%8)
	}
	if !a.CodeBE {
		for u := 0; u < len(val); u += a.Unit {
			for i, j := u, u+a.Unit-1; i < j; i, j = i+1, j-1 {
				val[i], val[j] = val[j], val[i]
				mask[i], mask[j] = mask[j], mask[i]
			}
		}
	}
	return val, mask, nil
}

// piece is a run of pattern tokens with two assembled samples: one taking the first
// alternative everywhere, one taking the last.
type piece struct {
	tokens []ir.HexToken
	asm    [2][]byte
}

func (p *piece) add(q piece) {
	p.tokens = append(p.tokens, q.tokens...)
	p.asm[0] = append(p.asm[0], q.asm[0]...)
	p.asm[1] = append(p.asm[1], q.asm[1]...)
}

func alternation(options [][]ir.HexToken) []ir.HexToken {
	if len(options) == 1 {
		return options[0]
	}
	return []ir.HexToken{{T: ir.TAlt, Options: options}}
}

// seq encodes a sequence for one chunk value. base narrows stack addressing to "bp" or
// "sp" ("" or "any" keeps both); off is the sample stack offset.
func (a *Arch) seq(s Seq, val, known uint64, base string, off uint64) (piece, error) {
	sample := map[byte]uint64{'o': off}
	for k, v := range a.Sample {
		sample[k] = v
	}
	var out piece
	for _, part := range s {
		var options [][]ir.HexToken
		var first, last []byte
		for _, alt := range part.Alts {
			if (alt.Base != "" && base != "" && base != "any" && alt.Base != base) || (alt.Max != 0 && val > alt.Max) {
				continue
			}
			w := immWidth(alt.Bits)
			m := ^uint64(0)
			if w < 64 {
				m = 1<<w - 1
			}
			v, mask, err := a.encode(alt.Bits, val>>part.Shift&m, known>>part.Shift&m, sample)
			if err != nil {
				return out, err
			}
			tokens := make([]ir.HexToken, len(v))
			for i := range v {
				tokens[i] = ByteToken(v[i], mask[i])
			}
			options = append(options, tokens)
			if first == nil {
				first = v
			}
			last = v
		}
		if len(options) == 0 {
			return out, fmt.Errorf("%s: no encoding for this value with base=%s", a.ID, base)
		}
		out.add(piece{alternation(options), [2][]byte{first, last}})
	}
	return out, nil
}
