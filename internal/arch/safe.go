package arch

import (
	"errors"
	"fmt"
	"math"

	"github.com/stvemillertime/cerebro/internal/ir"
)

// YARA-X 1.25 does not find every match of a hex pattern that has both an alternation and
// a jump longer than ten bytes: with either one alone it does. (Measured with random
// instances of such patterns: about one in twelve goes unmatched when bytes inside the
// jump happen to look like the token after it. testdata/yarax/README.md has the method.)
// A rule that silently misses is worse than a looser one, so no pattern leaves this package
// in that shape.
const maxAltJump = 10

// maxMatch is the longest match YARA-X 1.25 finds for a pattern with ranged jumps: 4096
// bytes (measured: 4073 matched, 4173 did not). A string long enough for its code to pass
// that can still match where the gaps are short.
const maxMatch = 4000

// longest is the most bytes a match of the tokens can span.
func longest(tokens []ir.HexToken) int {
	n := 0
	for _, t := range tokens {
		switch t.T {
		case ir.TJump:
			if t.Max < 0 { // unbounded: emitters write none, but it has no end
				return math.MaxInt / 2
			}
			n += t.Max
		case ir.TAlt:
			most := 0
			for _, o := range t.Options {
				most = max(most, longest(o))
			}
			n += most
		default:
			n++
		}
	}
	return n
}

func hasAlt(tokens []ir.HexToken) bool {
	for _, t := range tokens {
		if t.T == ir.TAlt {
			return true
		}
	}
	return false
}

// longJump reports whether a jump longer than maxAltJump is anywhere in the tokens.
func longJump(tokens []ir.HexToken) bool {
	for _, t := range tokens {
		if t.T == ir.TJump && t.Max > maxAltJump {
			return true
		}
		for _, o := range t.Options {
			if longJump(o) {
				return true
			}
		}
	}
	return false
}

// safe rewrites a pattern into one YARA-X matches reliably. A pattern with no alternation
// or no long jump is left alone. Otherwise:
//
//   - a long jump whose range is at most ten bytes wide becomes fixed wildcards and a
//     short jump: [6-16] is ?? ?? ?? ?? ?? ?? [0-10];
//   - if a wider one remains, every alternation that comes down to single bytes (a partly
//     fixed nibble, or encodings that differ in one byte) gives up the bits that differ:
//     (9c | 9d) becomes 9?;
//   - if alternations between longer encodings remain after that, the pattern can't be
//     made reliable and the gap is refused.
func safe(tokens []ir.HexToken) ([]ir.HexToken, error) {
	if !hasAlt(tokens) || !longJump(tokens) {
		return tokens, nil
	}
	out, wide := shortenJumps(tokens)
	if !wide {
		return out, nil
	}
	var loose []ir.HexToken
	for _, t := range out {
		if t.T != ir.TAlt {
			loose = append(loose, t)
			continue
		}
		// Encodings that differ in one byte only (the base register, say) are an
		// alternation between single bytes once what they share is pulled out.
		for _, f := range factor(t.Options) {
			if f.T != ir.TAlt {
				loose = append(loose, f)
				continue
			}
			m, ok := mergeBytes(f.Options)
			if !ok {
				return nil, errTooWide
			}
			loose = append(loose, m)
		}
	}
	return loose, nil
}

var errTooWide = errors.New("gap too wide")

// MaxGapRange is the widest gap range (max minus min) that every form of the architecture
// takes. Code the platform always has between its instructions uses up part of the limit.
func (a *Arch) MaxGapRange() int {
	w := 0
	for _, f := range []*Filler{a.Lead, a.Mid} {
		if f != nil {
			w = max(w, f.Max-f.Min)
		}
	}
	return maxAltJump - w
}

func (a *Arch) tooWide() error {
	return fmt.Errorf("the gap range is too wide here: YARA-X does not reliably match a pattern that has alternative encodings next to a jump with a range of more than %d bytes; for %s, give a gap whose max is at most %d above its min", maxAltJump, a.ID, a.MaxGapRange())
}

// shortenJumps rewrites every long jump with a narrow range, inside alternatives too, and
// reports whether a long jump is left.
func shortenJumps(tokens []ir.HexToken) (out []ir.HexToken, wide bool) {
	for _, t := range tokens {
		switch {
		case t.T == ir.TJump && t.Max > maxAltJump && t.Max-t.Min <= maxAltJump:
			for i := 0; i < t.Max-maxAltJump; i++ {
				out = append(out, ir.HexToken{T: ir.TMasked})
			}
			t.Min -= t.Max - maxAltJump
			t.Max = maxAltJump
		case t.T == ir.TJump && t.Max > maxAltJump:
			wide = true
		case t.T == ir.TAlt:
			alt := ir.HexToken{T: ir.TAlt}
			for _, o := range t.Options {
				so, w := shortenJumps(o)
				alt.Options, wide = append(alt.Options, so), wide || w
			}
			t = alt
		}
		out = append(out, t)
	}
	return out, wide
}

// mergeBytes turns an alternation between single bytes into one byte that keeps the
// nibbles all of them share. It matches every alternative, and other values of a nibble
// they differ in.
func mergeBytes(options [][]ir.HexToken) (ir.HexToken, bool) {
	mask, v := byte(0xff), byte(0)
	for i, o := range options {
		if len(o) != 1 || (o[0].T != ir.TByte && o[0].T != ir.TMasked) {
			return ir.HexToken{}, false
		}
		m := byte(0xff)
		if o[0].T == ir.TMasked {
			m = o[0].Mask
		}
		if i == 0 {
			v = o[0].V
		}
		mask &= m
		for _, nib := range []byte{0xf0, 0x0f} {
			if (o[0].V^v)&nib != 0 {
				mask &^= nib
			}
		}
	}
	if mask == 0xff {
		return ir.HexToken{T: ir.TByte, V: v}, true
	}
	return ir.HexToken{T: ir.TMasked, V: v & mask, Mask: mask}, true
}
