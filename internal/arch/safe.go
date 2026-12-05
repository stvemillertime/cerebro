package arch

import (
	"fmt"

	"github.com/stvemillertime/Cerebro-NG/internal/ir"
)

// YARA-X 1.25 does not find every match of a hex pattern that has both an alternation and
// a jump longer than ten bytes: with either one alone it does. (Measured with random
// instances of such patterns: about one in twelve goes unmatched when bytes inside the
// jump happen to look like the token after it. testdata/yarax/README.md has the method.)
// A rule that silently misses is worse than a looser one, so no pattern leaves this package
// in that shape.
const maxAltJump = 10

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
// or no long jump is left alone. Otherwise a long jump whose range is at most ten bytes
// wide becomes fixed wildcards and a short jump ([6-16] is ?? ?? ?? ?? ?? ?? [0-10]); if
// one is wider than that the alternations go instead, each replaced by the bytes its
// alternatives share. keepAlts is for a form whose alternation is its point (windowed):
// there a jump that wide is an error.
func safe(tokens []ir.HexToken, keepAlts bool) ([]ir.HexToken, error) {
	if !hasAlt(tokens) || !longJump(tokens) {
		return tokens, nil
	}
	var out []ir.HexToken
	wide := false
	for _, t := range tokens {
		switch {
		case t.T == ir.TJump && t.Max > maxAltJump && t.Max-t.Min <= maxAltJump:
			for i := 0; i < t.Max-maxAltJump; i++ {
				out = append(out, ir.HexToken{T: ir.TMasked})
			}
			t.Min -= t.Max - maxAltJump
			t.Max = maxAltJump
			out = append(out, t)
		case t.T == ir.TJump && t.Max > maxAltJump, t.T == ir.TAlt && longJump([]ir.HexToken{t}):
			wide = true
			out = append(out, t)
		default:
			out = append(out, t)
		}
	}
	if !wide {
		return out, nil
	}
	if keepAlts {
		return nil, fmt.Errorf("the gap range is too wide for this form: YARA-X does not match an alternation reliably next to a jump whose range spans more than %d bytes; narrow the gap", maxAltJump)
	}
	return trim(merge(tokens)), nil
}

// merge replaces each alternation by what its alternatives have in common: position by
// position from the start, the bits on which all agree; then a jump for the bytes only
// the longer ones have. The result matches everything the alternation matched, and more.
func merge(tokens []ir.HexToken) []ir.HexToken {
	var out []ir.HexToken
	add := func(t ir.HexToken) {
		if n := len(out); t.T == ir.TJump && n > 0 && out[n-1].T == ir.TJump {
			out[n-1].Min, out[n-1].Max = out[n-1].Min+t.Min, out[n-1].Max+t.Max // YARA-X warns about consecutive jumps
			return
		}
		out = append(out, t)
	}
	for _, t := range tokens {
		if t.T != ir.TAlt {
			add(t)
			continue
		}
		var opts [][]ir.HexToken
		shortest, longest, jumps := -1, 0, false
		for _, o := range t.Options {
			o = merge(o)
			lo, hi := 0, maxLen(o)
			for _, x := range o {
				switch x.T {
				case ir.TJump:
					lo, jumps = lo+x.Min, true
				default:
					lo++
				}
			}
			if shortest < 0 || lo < shortest {
				shortest = lo
			}
			longest = max(longest, hi)
			opts = append(opts, o)
		}
		shared := shortest
		if jumps {
			shared = 0 // the alternatives do not line up byte for byte
		}
		for i := 0; i < shared; i++ {
			mask, v := byte(0xff), opts[0][i].V
			for _, o := range opts {
				m := byte(0xff)
				if o[i].T == ir.TMasked {
					m = o[i].Mask
				}
				mask &= m
				for _, nib := range []byte{0xf0, 0x0f} {
					if (o[i].V^v)&nib != 0 {
						mask &^= nib
					}
				}
			}
			if mask == 0xff {
				add(ir.HexToken{T: ir.TByte, V: v})
			} else {
				add(ir.HexToken{T: ir.TMasked, V: v & mask, Mask: mask})
			}
		}
		if longest > shared {
			add(ir.HexToken{T: ir.TJump, Min: shortest - shared, Max: longest - shared})
		}
	}
	return out
}

// trim drops what says nothing at either end of a pattern: wildcards, and jumps, which
// YARA-X does not accept there.
func trim(t []ir.HexToken) []ir.HexToken {
	idle := func(x ir.HexToken) bool { return x.T == ir.TJump || wild(x) }
	for len(t) > 0 && idle(t[0]) {
		t = t[1:]
	}
	for len(t) > 0 && idle(t[len(t)-1]) {
		t = t[:len(t)-1]
	}
	return t
}
