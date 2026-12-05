package ir

import (
	"strings"
	"sync"
)

// YARA-X finds patterns by first searching for short literal pieces of them, which it
// calls atoms, with one Aho-Corasick automaton. One compilation holds at most MaxAtoms of
// them across all its rules; past that it stops with "too many atoms". Atoms estimates
// the number for one pattern, so that a large output can be divided into files that each
// compile.
//
// The engine does not take the fewest atoms. It ranks the candidate pieces by the quality
// of their worst atom, and four exact bytes always outrank three, so a piece with masked
// bytes is expanded into every value it can take, up to 16384 atoms for one pattern,
// rather than passed over for a shorter exact one. The estimate therefore follows the
// engine's own procedure: YARA-X 1.25, lib/src/compiler/atoms/ (quality.rs, mod.rs) and
// lib/src/re/thompson/compiler.rs (concat_seq, optimize_seq). testdata/yarax/README.md
// compares it with counts measured on the engine.

const (
	// MaxAtoms is the most atoms YARA-X accepts in one compilation.
	MaxAtoms = 1<<24 - 1
	// maxPatternAtoms is the most atoms the engine extracts from one piece of a pattern.
	maxPatternAtoms = 16384
	// atomSize is the atom length the engine aims for.
	atomSize = 4
	// chainGap is the longest jump the engine keeps inside one piece; at a longer one it
	// cuts the pattern into pieces that each get their own atoms.
	chainGap = 200
)

// Atoms estimates how many atoms YARA-X extracts from the pattern.
func (p Pattern) Atoms() int {
	if p.Kind == Hex {
		n := 0
		start := 0
		for i, t := range p.Tokens {
			if t.T == TJump && (t.Max < 0 || t.Max > chainGap) {
				n += pieceAtoms(p.Tokens[start:i])
				start = i + 1
			}
		}
		return n + pieceAtoms(p.Tokens[start:])
	}
	n := 1
	if p.Has(Ascii) && p.Has(Wide) {
		n = 2
	}
	b64 := 0
	if p.Has(Base64) {
		b64++
	}
	if p.Has(Base64Wide) {
		b64++
	}
	if b64 > 0 {
		n *= 3 * b64 // one form per alignment
	}
	if m, ok := p.Mod(Xor); ok {
		n *= m.Max - m.Min + 1
	}
	if p.Has(Nocase) {
		letters := 0
		for i, c := range p.Value {
			if i == atomSize {
				break
			}
			if c|0x20 >= 'a' && c|0x20 <= 'z' {
				letters++
			}
		}
		n <<= letters
	}
	return n
}

// byteQuality is the engine's score for one byte of an atom under a mask.
func byteQuality(b, mask byte) int {
	if mask != 0xff {
		ones := 0
		for m := mask; m != 0; m &= m - 1 {
			ones++
		}
		if ones == 0 {
			return -13
		}
		return 2*ones - (8 - ones)
	}
	switch {
	case b == 0x00:
		return 6
	case b == 0x20 || b == 0x90 || b == 0xcc || b == 0xff:
		return 12
	case b|0x20 >= 'a' && b|0x20 <= 'z':
		return 18
	}
	return 20
}

// windowQuality scores a run of bytes: the sum of the byte scores, raised for distinct
// exact bytes and lowered when the only one is a very common value.
func windowQuality(bytes, masks []byte) int {
	q := 0
	var seen [256]bool
	unique := 0
	var first byte
	for i, b := range bytes {
		m := byte(0xff)
		if masks != nil {
			m = masks[i]
		}
		q += byteQuality(b, m)
		if m == 0xff && !seen[b] {
			if unique == 0 {
				first = b
			}
			seen[b] = true
			unique++
		}
	}
	if unique == 1 {
		switch first {
		case 0x00, 0x20, 0x90, 0xcc, 0xff:
			return q - 5
		}
		return q + 2
	}
	return q + 2*unique
}

func atomQuality(lit []byte) int {
	if len(lit) == 0 {
		return -1 << 31
	}
	return windowQuality(lit, nil)
}

// maskedAtoms is the engine's count for a pattern of bytes and masks only: the best window
// of up to four bytes, expanded into every value its masks allow.
func maskedAtoms(bytes, masks []byte) int {
	bestQ, bestLo, bestHi := -1<<31, 0, 0
	for size := 1; size <= atomSize; size++ {
		q, lo, hi := -1<<31, 0, 0
		if len(bytes) < size { // a pattern shorter than the window is taken whole
			q, hi = windowQuality(bytes, masks), len(bytes)
		}
		for i := 0; i+size <= len(bytes); i++ {
			if w := windowQuality(bytes[i:i+size], masks[i:i+size]); w > q {
				q, lo, hi = w, i, i+size
			}
		}
		if bestHi == bestLo || q > bestQ || (q == bestQ && hi-lo < bestHi-bestLo) {
			bestQ, bestLo, bestHi = q, lo, hi
		}
	}
	combos := func() int {
		n := 1
		for _, m := range masks[bestLo:bestHi] {
			for b := byte(1); b != 0; b <<= 1 {
				if m&b == 0 {
					n *= 2
				}
			}
		}
		return n
	}
	for combos() > maxPatternAtoms { // trim: drop the last byte, then any wildcards before it
		bestHi--
		for bestHi > bestLo && masks[bestHi-1] == 0 {
			bestHi--
		}
	}
	if bestHi == bestLo {
		return 1
	}
	return combos()
}

// A literal set, as the engine's literal extractor returns it for one expression.
type litSet struct {
	lits    [][]byte
	inexact bool // some literal does not reach the end of what it stands for
	open    bool // nothing usable: a variable jump, or too many literals
}

func (s litSet) minLen() int {
	n := -1
	for _, l := range s.lits {
		if n < 0 || len(l) < n {
			n = len(l)
		}
	}
	return n
}

// expression is one element of a concatenation as the engine sees it: a run of exact
// bytes, one masked byte, an alternation, or a jump.
type expression struct {
	run []byte
	tok HexToken
}

func expressions(tokens []HexToken) []expression {
	var out []expression
	for _, t := range tokens {
		exact := t.T == TByte || (t.T == TMasked && t.Mask == 0xff)
		if exact && len(out) > 0 && out[len(out)-1].run != nil {
			out[len(out)-1].run = append(out[len(out)-1].run, t.V)
			continue
		}
		if exact {
			out = append(out, expression{run: []byte{t.V}})
			continue
		}
		if t.T == TJump && t.Min == t.Max && t.Min <= atomSize { // a few wildcards
			for i := 0; i < t.Min; i++ {
				out = append(out, expression{tok: HexToken{T: TMasked}})
			}
			continue
		}
		out = append(out, expression{tok: t})
	}
	return out
}

// extract is the literal set of one expression: its possible first bytes, up to four.
func extract(e expression) litSet {
	switch {
	case e.run != nil:
		if len(e.run) > atomSize {
			return litSet{lits: [][]byte{e.run[:atomSize]}, inexact: true}
		}
		return litSet{lits: [][]byte{e.run}}
	case e.tok.T == TMasked:
		var s litSet
		for v := 0; v < 256; v++ {
			if byte(v)&e.tok.Mask == e.tok.V&e.tok.Mask {
				s.lits = append(s.lits, []byte{byte(v)})
			}
		}
		return s
	case e.tok.T == TAlt:
		var s litSet
		for _, o := range e.tok.Options {
			l := crossAll(expressions(o))
			if l.open {
				return litSet{open: true}
			}
			s.lits = append(s.lits, l.lits...)
			s.inexact = s.inexact || l.inexact
			if len(s.lits) > maxPatternAtoms {
				return litSet{open: true}
			}
		}
		return s
	}
	return litSet{open: true}
}

// crossAll is the literal set of a whole concatenation, cut at four bytes.
func crossAll(es []expression) litSet {
	out := litSet{lits: [][]byte{{}}}
	for i, e := range es {
		s := extract(e)
		if s.open || len(out.lits)*len(s.lits) > maxPatternAtoms {
			out.inexact = true
			break
		}
		out = crossInto(out, s)
		if out.minLen() >= atomSize {
			out.inexact = out.inexact || i < len(es)-1
			break
		}
	}
	return keepFirst(out)
}

func crossInto(a, b litSet) litSet {
	out := litSet{inexact: a.inexact || b.inexact, lits: make([][]byte, 0, len(a.lits)*len(b.lits))}
	for _, x := range a.lits {
		for _, y := range b.lits {
			l := make([]byte, 0, len(x)+len(y))
			out.lits = append(out.lits, append(append(l, x...), y...))
		}
	}
	return out
}

func keepFirst(s litSet) litSet {
	for i, l := range s.lits {
		if len(l) > atomSize {
			s.lits[i], s.inexact = l[:atomSize], true
		}
	}
	return s
}

// pack turns a literal of up to four bytes into a map key.
func pack(l []byte) uint64 {
	k := uint64(len(l))
	for _, b := range l {
		k = k<<8 | uint64(b)
	}
	return k
}

// optimize is the engine's optimize_seq: literals that differ only in a last byte taking
// all 256 values become their common prefix, and repeated literals are dropped.
func optimize(lits [][]byte) [][]byte {
	if len(lits) < 2 {
		return lits
	}
	seen := make(map[uint64]bool, len(lits))
	out := make([][]byte, 0, len(lits))
	lasts := map[uint64]int{} // prefix -> how many different last bytes
	for _, l := range lits {
		if k := pack(l); !seen[k] {
			seen[k] = true
			out = append(out, l)
			if len(l) > 0 {
				lasts[pack(l[:len(l)-1])]++
			}
		}
	}
	if len(out) < 256 {
		return out
	}
	lits, out = out, out[:0:0]
	done := map[uint64]bool{}
	for _, l := range lits {
		if len(l) > 0 && lasts[pack(l[:len(l)-1])] == 256 {
			l = l[:len(l)-1]
			if done[pack(l)] {
				continue
			}
			done[pack(l)] = true
		}
		out = append(out, l)
	}
	return out
}

// The same instruction skeletons recur in thousands of patterns, and expanding one can
// mean 16384 literals, so the results are remembered by the tokens they came from.
var (
	memoMu sync.Mutex
	memo   = map[string]atomSet{}
)

func remembered(key string, compute func() atomSet) atomSet {
	memoMu.Lock()
	s, ok := memo[key]
	memoMu.Unlock()
	if ok {
		return s
	}
	s = compute()
	memoMu.Lock()
	if len(memo) > 1<<18 {
		memo = map[string]atomSet{}
	}
	memo[key] = s
	memoMu.Unlock()
	return s
}

func writeKey(sb *strings.Builder, tokens []HexToken) {
	for _, t := range tokens {
		switch t.T {
		case TByte:
			sb.Write([]byte{'b', t.V})
		case TMasked:
			sb.Write([]byte{'m', t.V & t.Mask, t.Mask})
		case TJump:
			sb.Write([]byte{'j', byte(t.Min), byte(t.Min >> 8), byte(t.Max), byte(t.Max >> 8)})
		case TAlt:
			sb.WriteByte('(')
			for _, o := range t.Options {
				writeKey(sb, o)
				sb.WriteByte('|')
			}
			sb.WriteByte(')')
		}
	}
}

func (e expression) key(sb *strings.Builder) {
	if e.run != nil {
		sb.WriteByte('r')
		if len(e.run) > atomSize {
			sb.Write(e.run[:atomSize])
			sb.WriteByte('+')
		} else {
			sb.Write(e.run)
		}
		sb.WriteByte(';')
		return
	}
	writeKey(sb, []HexToken{e.tok})
}

// atomSet is a candidate set of atoms with what the engine compares them by.
type atomSet struct {
	n, minLen, minQ int
	sumQ            int
	exact           bool
}

func newAtomSet(lits [][]byte, exact bool) atomSet {
	lits = optimize(optimize(lits)) // once when the set is built, once when it becomes atoms
	s := atomSet{n: len(lits), minLen: 1 << 30, minQ: 1 << 30, exact: exact}
	for _, l := range lits {
		q := atomQuality(l)
		s.sumQ += q
		if q < s.minQ {
			s.minQ = q
		}
		if len(l) < s.minLen {
			s.minLen = len(l)
		}
	}
	return s
}

func (s atomSet) avg() float64 { return float64(s.sumQ) / float64(s.n) }

// better is the engine's ordering of atom sets (AtomsQuality::cmp).
func (s atomSet) better(o atomSet) bool {
	if o.n == 0 {
		return s.n > 0
	}
	if s.n == 0 {
		return false
	}
	if d := s.minLen - o.minLen; d == 1 || d == -1 {
		if s.n*256 == o.n && s.avg()*2 >= o.avg() {
			return true
		}
		if o.n*256 == s.n && o.avg()*2 >= s.avg() {
			return false
		}
	}
	if s.minQ != o.minQ {
		return s.minQ > o.minQ
	}
	if s.minLen != o.minLen {
		return s.minLen > o.minLen
	}
	if d := s.avg() - o.avg(); d > 15 || d < -15 {
		return d > 0
	}
	si, oi := s.n, o.n
	if s.exact {
		si = 0
	}
	if o.exact {
		oi = 0
	}
	if si != oi {
		return si < oi
	}
	return s.exact && o.exact && s.n < o.n
}

// bestAtoms follows the engine over one concatenation: every run of exact bytes, masked
// byte and alternation proposes atoms, so does the concatenation from each position on,
// and the best set by the engine's ordering is kept.
func bestAtoms(tokens []HexToken, top bool) atomSet {
	var best atomSet
	propose := func(s atomSet) {
		if s.n > 0 && s.n <= maxPatternAtoms && s.better(best) {
			best = s
		}
	}
	es := expressions(tokens)
	seqs := make([]litSet, len(es))
	for i, e := range es {
		seqs[i] = extract(e)
		switch {
		case e.run != nil: // the best window of the run
			lo, q := 0, -1<<31
			for j := 0; j+atomSize <= len(e.run) || j == 0; j++ {
				hi := j + atomSize
				if hi > len(e.run) {
					hi = len(e.run)
				}
				if w := atomQuality(e.run[j:hi]); w > q {
					lo, q = j, w
				}
			}
			hi := lo + atomSize
			if hi > len(e.run) {
				hi = len(e.run)
			}
			propose(newAtomSet([][]byte{e.run[lo:hi]}, top && len(es) == 1 && len(e.run) <= atomSize))
		case e.tok.T == TMasked:
			if e.tok.Mask != 0 {
				propose(newAtomSet(seqs[i].lits, false))
			}
		case e.tok.T == TAlt:
			var sb strings.Builder
			e.key(&sb)
			tok, lits := e.tok, seqs[i]
			propose(remembered("u"+sb.String(), func() atomSet {
				union := atomSet{minLen: 1 << 30, minQ: 1 << 30}
				for _, o := range tok.Options {
					b := bestAtoms(o, false)
					if b.n == 0 {
						return atomSet{}
					}
					union.n += b.n
					union.sumQ += b.sumQ
					if b.minQ < union.minQ {
						union.minQ = b.minQ
					}
					if b.minLen < union.minLen {
						union.minLen = b.minLen
					}
				}
				return union
			}))
			if !lits.open {
				propose(remembered("x"+sb.String(), func() atomSet { return newAtomSet(lits.lits, false) }))
			}
		}
	}
	if len(es) < 2 {
		return best
	}
	for i := range es { // concat_seq from each position
		first := seqs[i]
		if first.open || (len(first.lits) == 256 && first.minLen() <= 1) {
			continue
		}
		tail := 0 // expressions at the end that may be empty are not candidates
		for j := len(es) - 1; j > i && !seqs[j].open && seqs[j].minLen() == 0; j-- {
			tail++
		}
		// Which expressions the cross product takes, worked out on counts alone.
		added, total, count, inexact := 0, 0, 1, false
		for _, s := range seqs[i : len(es)-tail] {
			if s.open || count*len(s.lits) > maxPatternAtoms {
				break
			}
			total += s.minLen()
			count *= len(s.lits)
			inexact = inexact || s.inexact
			added++
			if total >= atomSize || inexact {
				break
			}
		}
		if added == 0 {
			continue
		}
		exact := top && i == 0 && added == len(es) && !inexact
		var sb strings.Builder
		if exact {
			sb.WriteByte('e')
		} else {
			sb.WriteByte('c')
		}
		for _, e := range es[i : i+added] {
			e.key(&sb)
		}
		taken := seqs[i : i+added]
		propose(remembered(sb.String(), func() atomSet {
			out := litSet{lits: [][]byte{{}}}
			for _, s := range taken {
				out = crossInto(out, s)
			}
			return newAtomSet(keepFirst(out).lits, exact)
		}))
	}
	return best
}

// pieceAtoms estimates the atoms of one piece of a hex pattern.
func pieceAtoms(tokens []HexToken) int {
	if len(tokens) == 0 {
		return 0
	}
	var bytes, masks []byte
	simple := true
	for _, t := range tokens {
		switch {
		case t.T == TByte:
			bytes, masks = append(bytes, t.V), append(masks, 0xff)
		case t.T == TMasked:
			bytes, masks = append(bytes, t.V&t.Mask), append(masks, t.Mask)
		case t.T == TJump && t.Min == t.Max:
			for i := 0; i < t.Min; i++ {
				bytes, masks = append(bytes, 0), append(masks, 0)
			}
		default:
			simple = false
		}
	}
	if simple {
		return maskedAtoms(bytes, masks)
	}
	if n := bestAtoms(tokens, true).n; n > 0 {
		return n
	}
	return 1
}
