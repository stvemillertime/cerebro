package arch

import (
	"fmt"
	"math/bits"
	"reflect"

	"github.com/stvemillertime/cerebro/internal/ir"
)

// An instruction template is a string of bits, most significant first, as the processor
// manual draws it. Spaces are ignored.
//
//	0 1     fixed bits (the opcode)
//	a … h   immediate bits. One letter is one field; a split immediate uses several
//	A … H   letters, and its value is the fields joined in alphabetical order, the
//	        lower-case letters first.
//	?       a free bit, assembled as 0
//	!       a free bit, assembled as 1
//	other   a free field (register, stack offset), assembled from a sample value
//
// Free bits become wildcards in the pattern; fixed and immediate bits must match.

// Alt is one way to encode an instruction, or part of one.
type Alt struct {
	Bits string
	// Base is "bp" or "sp" when the encoding addresses the stack through that register, and
	// "reg" when through any other register that holds the buffer's address. The last is
	// used only when asked for by name: it has few fixed bits, and in a pattern of byte
	// stores costs YARA-X hundreds of times the atoms of the other two (13,764 against 17
	// for "kernel32.dll" on x64).
	Base string
	// Low marks an encoding that base=reg leaves out: a REX prefix, which the eight low
	// registers do not need. Head marks one for the chunk at the start of the string only:
	// a store with no displacement.
	Low, Head bool
	// Enc marks an alternative whose immediate field is not the value's bits but an
	// encoding of them (AArch64's bitmask immediate): it gives the field, or false for a
	// value the instruction cannot load, which leaves the alternative out. Part.Enc is the
	// same for an instruction that stands in place of the others; this one stands beside
	// them.
	Enc func(val uint64) (field uint64, ok bool)
	// Narrow marks an encoding that differs from the others in several bytes and that only
	// some compilers write. Beside a gap with a wide range it is left out: YARA-X does not
	// reliably match an alternation of whole encodings there (see safe), and a pattern
	// without this one is better than none.
	Narrow bool
	Max    uint64 // when set, usable only for chunk values up to Max
	Min    uint64 // usable only for chunk values from Min
	Zero   bool   // usable only for a zero chunk (a move from the zero register)
	// NonZero names a free field that is never all zero bits: a destination register
	// where register 0 is hardwired to zero, as MIPS's $zero, and a load into it is
	// thrown away. The field must lie within one byte, best one whose other bits are
	// fixed: the byte is written out as every value it may take. Only the parts form
	// applies it (see seqParts).
	NonZero byte
}

// Part is a run of bytes with one or more alternative encodings. Shift selects which bits
// of the chunk value feed its immediate field.
type Part struct {
	Alts  []Alt
	Shift uint
	// Add is added to the chunk value before the shift. RISC-V's lui takes the upper bits
	// plus a carry (Add 0x800), because the addi that follows sign-extends its 12 bits.
	Add uint64
	// Min leaves the part out for chunk values below it: SPARC loads a value that fits 13
	// bits with one instruction and has no use for sethi.
	Min uint64
	// Width is how many bits of the value the part stands for, when an alternative has a
	// shorter immediate field than that: such an alternative is usable only when the bits
	// it has no room for are zero. Thumb loads the low half of a 32-bit value with movw,
	// or with the 8-bit movs when the half fits.
	Width uint
	// ZeroSkip marks an instruction that only adds bits to a value another instruction
	// started (movk, movt, lui/ori): compilers leave it out when its bits are all zero.
	ZeroSkip bool
	// Shared writes what the alternatives have in common once, outside the alternation:
	// lui's partner as (3? | 2?) ?? 72 6e, not as two instructions spelled out, which
	// YARA-X takes about half as long to compile. A part without it keeps the spelling
	// its rules have always had.
	Shared bool
	// Enc marks an instruction that loads the whole value by itself, in an immediate field
	// that is not the value's bits but an encoding of it: AArch64's orr from the zero
	// register with a bitmask immediate. Enc gives the field, or false for a value the
	// instruction cannot load or that compilers load otherwise. When it gives one, this
	// part is the whole sequence; when not, the part is left out. Only a value whose bits
	// are all known can be encoded.
	Enc func(val uint64) (field uint64, ok bool)
}

// whole picks the parts of s that load val: a part with Enc that takes the value alone,
// or else every part without Enc.
func (s Seq) whole(val, known uint64) Seq {
	var rest Seq
	for _, p := range s {
		if p.Enc == nil {
			rest = append(rest, p)
		} else if _, ok := p.Enc(val); ok && known == ^uint64(0) {
			return Seq{p}
		}
	}
	return rest
}

// wide is s without the alternatives marked Narrow, for a pattern whose gap has a wide
// range. A part left with no alternative keeps them all: the gap is then refused, as it
// would be without the mark.
func (s Seq) wide() Seq {
	out := make(Seq, len(s))
	for i, p := range s {
		out[i] = p
		var keep []Alt
		for _, alt := range p.Alts {
			if !alt.Narrow {
				keep = append(keep, alt)
			}
		}
		if len(keep) > 0 && len(keep) < len(p.Alts) {
			out[i].Alts = keep
		}
	}
	return out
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

// immLetters are the immediate field letters, most significant field first.
const immLetters = "abcdefghABCDEFGH"

func isImm(c byte) bool { return (c >= 'a' && c <= 'h') || (c >= 'A' && c <= 'H') }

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
func (a *Arch) encode(tmpl string, imm, known uint64, sample map[byte]uint64) (val, mask, immMask []byte, err error) {
	var s []byte
	width := map[byte]int{}
	for i := 0; i < len(tmpl); i++ {
		if c := tmpl[i]; c != ' ' {
			s = append(s, c)
			width[c]++
		}
	}
	unit := a.Unit
	if a.Whole {
		unit = len(s) / 8
	}
	if len(s) == 0 || len(s)%8 != 0 || len(s)%(8*a.Unit) != 0 {
		return nil, nil, nil, fmt.Errorf("%s: template %q is %d bits, not a whole number of %d-byte units", a.ID, tmpl, len(s), a.Unit)
	}
	immW, immAt := 0, map[byte]int{}
	for i := 0; i < len(immLetters); i++ {
		immAt[immLetters[i]] = immW
		immW += width[immLetters[i]]
	}
	if a.ImmLE && immW > 8 {
		if immW%8 != 0 {
			return nil, nil, nil, fmt.Errorf("%s: template %q has a %d-bit immediate, not whole bytes", a.ID, tmpl, immW)
		}
		imm, known = bswap(imm, immW), bswap(known, immW)
	}
	val, mask, immMask = make([]byte, len(s)/8), make([]byte, len(s)/8), make([]byte, len(s)/8)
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
			immMask[i/8] |= byte(fixed) << (7 - i%8)
			seen[c]++
		case c >= 'i' && c <= 'z':
			bit = sample[c] >> (width[c] - 1 - seen[c]) & 1
			seen[c]++
		default:
			return nil, nil, nil, fmt.Errorf("%s: template %q has an unknown character %q", a.ID, tmpl, c)
		}
		val[i/8] |= byte(bit) << (7 - i%8)
		mask[i/8] |= byte(fixed) << (7 - i%8)
	}
	if !a.CodeBE {
		for u := 0; u < len(val); u += unit {
			for i, j := u, u+unit-1; i < j; i, j = i+1, j-1 {
				val[i], val[j] = val[j], val[i]
				mask[i], mask[j] = mask[j], mask[i]
				immMask[i], immMask[j] = immMask[j], immMask[i]
			}
		}
	}
	return val, mask, immMask, nil
}

// piece is a run of pattern tokens with two assembled samples: one taking the first
// alternative everywhere, one taking the last.
type piece struct {
	tokens []ir.HexToken
	asm    [2][]byte
	// pre is how many more bytes the jump in front of this piece may skip: the length of
	// an optional load that is not spelled out (see op).
	pre int
}

// maxLen is the longest run of bytes a token sequence can match.
func maxLen(tokens []ir.HexToken) int {
	n := 0
	for _, t := range tokens {
		switch t.T {
		case ir.TJump:
			n += t.Max
		case ir.TAlt:
			m := 0
			for _, o := range t.Options {
				m = max(m, maxLen(o))
			}
			n += m
		default:
			n++
		}
	}
	return n
}

func (p *piece) add(q piece) {
	p.tokens = append(p.tokens, q.tokens...)
	p.asm[0] = append(p.asm[0], q.asm[0]...)
	p.asm[1] = append(p.asm[1], q.asm[1]...)
}

// maxOptions caps how many alternatives one instruction part is spelled out into.
const maxOptions = 12

// flat turns a run of tokens into every alternation-free sequence it stands for, nested
// alternations included. It returns nil when there are more than limit, or when a jump is
// in the way. YARA-X compiles a flat list of alternatives far faster than nested ones.
func flat(tokens []ir.HexToken, limit int) [][]ir.HexToken {
	out := [][]ir.HexToken{nil}
	for _, t := range tokens {
		choices := [][]ir.HexToken{{t}}
		switch t.T {
		case ir.TJump:
			return nil
		case ir.TAlt:
			choices = nil
			for _, o := range t.Options {
				f := flat(o, limit)
				if f == nil {
					return nil
				}
				choices = append(choices, f...)
			}
		}
		if len(out)*len(choices) > limit {
			return nil
		}
		var next [][]ir.HexToken
		for _, o := range out {
			for _, c := range choices {
				next = append(next, append(append([]ir.HexToken(nil), o...), c...))
			}
		}
		out = next
	}
	return out
}

// factor writes a set of alternatives as the tokens they all begin with, an alternation
// of what differs, and the tokens they all end with. No alternative is left empty.
func factor(options [][]ir.HexToken) []ir.HexToken {
	seen := map[string]bool{}
	var uniq [][]ir.HexToken
	shortest := -1
	for _, o := range options {
		if key := fmt.Sprint(o); !seen[key] {
			seen[key] = true
			uniq = append(uniq, o)
			if shortest < 0 || len(o) < shortest {
				shortest = len(o)
			}
		}
	}
	if len(uniq) == 1 {
		return uniq[0]
	}
	common := func(at func(o []ir.HexToken, i int) ir.HexToken, max int) int {
		n := 0
		for ; n < max; n++ {
			for _, o := range uniq[1:] {
				if !reflect.DeepEqual(at(o, n), at(uniq[0], n)) {
					return n
				}
			}
		}
		return n
	}
	pre := common(func(o []ir.HexToken, i int) ir.HexToken { return o[i] }, shortest-1)
	post := common(func(o []ir.HexToken, i int) ir.HexToken { return o[len(o)-1-i] }, shortest-1-pre)
	out := append([]ir.HexToken(nil), uniq[0][:pre]...)
	alt := ir.HexToken{T: ir.TAlt}
	for _, o := range uniq {
		alt.Options = append(alt.Options, o[pre:len(o)-post])
	}
	out = append(out, alt)
	return append(out, uniq[0][len(uniq[0])-post:]...)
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
	parts, err := a.seqParts(s, val, known, base, off, false)
	var out piece
	for _, p := range parts {
		out.add(p)
	}
	return out, err
}

// seqParts is seq with the instructions kept apart, for a caller that lets other code
// stand between them. nonZero spells out the NonZero fields of the alternatives; it is
// for the parts form, where one instruction is a pattern on its own, and is left out
// elsewhere, as the alternation it writes would multiply those of a longer pattern.
func (a *Arch) seqParts(s Seq, val, known uint64, base string, off uint64, nonZero bool) ([]piece, error) {
	sample := map[byte]uint64{'o': off}
	for k, v := range a.Sample {
		sample[k] = v
	}
	var all []piece
	s = s.whole(val, known)
	for i, part := range s {
		var out piece
		if val < part.Min {
			continue
		}
		if w := immWidth(part.Alts[0].Bits); part.ZeroSkip && w > 0 && w < 64 && (val+part.Add)>>part.Shift&(1<<w-1) == 0 {
			if i < len(s)-1 || len(all) > 0 {
				continue // nothing to add; an all-zero value keeps its last instruction
			}
		}
		type encoded struct {
			v, mask, imm []byte
			nz           int  // the byte that holds a NonZero field, or -1
			nzBits       byte // that field's bits in it
		}
		var encs []encoded
		for _, alt := range part.Alts {
			if (alt.Base != "" && base != "" && base != "any" && alt.Base != base) || (alt.Base == "reg" && base != "reg") || (alt.Low && base == "reg") || (alt.Head && off != sampleFrame) || (alt.Max != 0 && val > alt.Max) || val < alt.Min || (alt.Zero && val != 0) {
				continue
			}
			w := immWidth(alt.Bits)
			if uint(w) < part.Width && (val+part.Add)>>part.Shift&(1<<part.Width-1)>>uint(w) != 0 {
				continue // the field is too short for this value
			}
			m := ^uint64(0)
			if w < 64 {
				m = 1<<w - 1
			}
			field, fieldKnown := (val+part.Add)>>part.Shift&m, known>>part.Shift&m
			if part.Add != 0 {
				fieldKnown = m // a carry mixes the bits: such a part is only used on fully known chunks
			}
			if part.Enc != nil {
				field, _ = part.Enc(val)
				fieldKnown = m
			}
			if alt.Enc != nil {
				f, ok := alt.Enc(val)
				if !ok || known != ^uint64(0) {
					continue // not a value this instruction loads, or not all of it is known
				}
				field, fieldKnown = f, m
			}
			v, mask, imm, err := a.encode(alt.Bits, field, fieldKnown, sample)
			if err != nil {
				return all, err
			}
			e := encoded{v: v, mask: mask, imm: imm, nz: -1}
			if alt.NonZero != 0 && nonZero {
				if e.nz, e.nzBits, err = a.fieldByte(alt.Bits, alt.NonZero, field, fieldKnown, sample); err != nil {
					return all, err
				}
			}
			encs = append(encs, e)
		}
		if len(encs) == 0 {
			if base == "" || base == "any" {
				return all, SkipError(fmt.Sprintf("%s has no instruction that carries the value %#x in this form, skipped", a.ID, val))
			}
			return all, fmt.Errorf("%s: no encoding for this value with base=%s", a.ID, base)
		}
		// With several alternatives, a byte that itself needs an alternation would nest.
		// Spell the combinations out while they stay few; otherwise widen such bytes.
		build := func(widen bool) [][]ir.HexToken {
			var options [][]ir.HexToken
			for _, e := range encs {
				tokens := make([]ir.HexToken, len(e.v))
				for i := range e.v {
					tokens[i] = LooseToken(e.v[i], e.mask[i], e.imm[i], widen, a.ascii)
				}
				if e.nz >= 0 {
					// A stand-in while the combinations are spelled out; the byte's own
					// alternation goes in after, nested, so that it does not multiply them.
					tokens[e.nz] = ir.HexToken{T: ir.TByte, V: e.v[e.nz]}
				}
				if len(encs) == 1 {
					return [][]ir.HexToken{nonZeroAt(tokens, e.nz, e.v, e.mask, e.nzBits)}
				}
				flat := flat(tokens, maxOptions)
				if flat == nil {
					return nil
				}
				for _, f := range flat {
					options = append(options, nonZeroAt(f, e.nz, e.v, e.mask, e.nzBits))
				}
			}
			if len(options) > maxOptions {
				return nil
			}
			return options
		}
		options := build(false)
		if options == nil {
			options = build(true)
		}
		if options == nil {
			return all, fmt.Errorf("%s: an instruction needs more than %d alternatives", a.ID, maxOptions)
		}
		tokens := alternation(options)
		if part.Shared {
			tokens = factor(options)
		}
		out.add(piece{tokens: tokens, asm: [2][]byte{encs[0].v, encs[len(encs)-1].v}})
		all = append(all, out)
	}
	return all, nil
}

// fieldByte finds the byte of an encoded template that holds the free field c, and the
// field's bits in it.
func (a *Arch) fieldByte(tmpl string, c byte, imm, known uint64, sample map[byte]uint64) (int, byte, error) {
	ones := map[byte]uint64{}
	for k, v := range sample {
		ones[k] = v
	}
	ones[c] = ^uint64(0)
	zero := map[byte]uint64{}
	for k, v := range sample {
		zero[k] = v
	}
	zero[c] = 0
	v1, _, _, err := a.encode(tmpl, imm, known, ones)
	if err != nil {
		return -1, 0, err
	}
	v0, _, _, err := a.encode(tmpl, imm, known, zero)
	if err != nil {
		return -1, 0, err
	}
	at := -1
	for i := range v1 {
		if v1[i] != v0[i] {
			if at >= 0 {
				return -1, 0, fmt.Errorf("%s: field %q of template %q spans more than one byte", a.ID, c, tmpl)
			}
			at = i
		}
	}
	if at < 0 {
		return -1, 0, fmt.Errorf("%s: template %q has no field %q", a.ID, tmpl, c)
	}
	return at, v1[at] ^ v0[at], nil
}

// nonZeroAt puts at tokens[at] every byte that byte may be, under its mask with the bits
// of field left free, except those with all of field's bits zero: whole high nibbles as
// one masked token, the rest byte by byte. It does nothing when at is -1.
func nonZeroAt(tokens []ir.HexToken, at int, v, mask []byte, field byte) []ir.HexToken {
	if at < 0 {
		return tokens
	}
	fixed := mask[at] &^ field
	var opts [][]ir.HexToken
	for hi := 0; hi < 16; hi++ {
		var vals []byte
		for lo := 0; lo < 16; lo++ {
			b := byte(hi<<4 | lo)
			if b&fixed == v[at]&fixed && b&field != 0 {
				vals = append(vals, b)
			}
		}
		if len(vals) == 16 {
			opts = append(opts, []ir.HexToken{{T: ir.TMasked, V: byte(hi << 4), Mask: 0xf0}})
			continue
		}
		for _, b := range vals {
			opts = append(opts, []ir.HexToken{{T: ir.TByte, V: b}})
		}
	}
	out := append([]ir.HexToken(nil), tokens...)
	out[at] = ir.HexToken{T: ir.TAlt, Options: opts}
	return out
}
