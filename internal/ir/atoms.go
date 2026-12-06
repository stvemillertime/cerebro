package ir

import (
	"slices"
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
// engine's own procedure. It is a port of the atom selection of YARA-X 1.25.0
// (https://github.com/VirusTotal/yara-x, BSD-3-Clause, Copyright (c) 2024. The
// YARA-X Authors. All Rights Reserved; licence text in CREDITS.md): the byte scores and best-window search of
// lib/src/compiler/atoms/quality.rs, the ordering of atom sets (AtomsQuality), the masked
// literal path of lib/src/re/hir.rs and atoms/mod.rs, and concat_seq, optimize_seq and the
// alternation handling of lib/src/re/thompson/compiler.rs, over a model of the literal
// sequences of the regex-syntax crate (https://github.com/rust-lang/regex, MIT or
// Apache-2.0) that those functions work on.
//
// It is a model, not the engine. Not modelled: YARA-X's fast regexp compiler
// (lib/src/re/fast/compiler.rs), which it tries first for patterns with jumps, and the
// removal of atoms that have another atom as a prefix. testdata/yarax/README.md compares
// the estimate with counts measured on the engine; gen does not rely on it when YARA-X is
// installed (a refused file is divided again).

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
		tokens := normalise(p.Tokens)
		n := 0
		start := 0
		for i, t := range tokens {
			if t.T == TJump && (t.Max < 0 || t.Max > chainGap) {
				n += pieceAtoms(tokens[start:i])
				start = i + 1
			}
		}
		return n + pieceAtoms(tokens[start:])
	}
	// One atom for the plain form and one for the wide form; nocase multiplies each by the
	// case variants of the letters in the window the engine takes its atom from.
	forms := 0
	if p.Has(Ascii) || !p.Has(Wide) {
		forms += caseVariants(p.Value, p.Has(Nocase))
	}
	if p.Has(Wide) {
		wide := make([]byte, 0, 2*len(p.Value))
		for _, c := range p.Value {
			wide = append(wide, c, 0)
		}
		forms += caseVariants(wide, p.Has(Nocase))
	}
	n := forms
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
	return n
}

// caseVariants is 1, or with nocase 2 to the number of letters in the best four-byte
// window of the text (the first of the highest quality, as the engine picks it).
func caseVariants(text []byte, nocase bool) int {
	if !nocase {
		return 1
	}
	lo, hi, best := 0, len(text), -1<<31
	for i := 0; i+atomSize <= len(text); i++ {
		if q := atomQuality(text[i : i+atomSize]); q > best {
			lo, hi, best = i, i+atomSize, q
		}
	}
	n := 1
	for _, c := range text[lo:hi] {
		if c|0x20 >= 'a' && c|0x20 <= 'z' {
			n *= 2
		}
	}
	return n
}

// normalise rewrites alternations the way the engine's regular-expression library does
// before atoms are chosen: nested alternations are flattened, alternatives that are single
// bytes become one masked byte when together they are exactly a mask (and not all ASCII,
// which the library keeps as a character class), and tokens that begin every alternative
// are moved in front of the alternation.
func normalise(tokens []HexToken) []HexToken {
	out := make([]HexToken, 0, len(tokens))
	for _, t := range tokens {
		if t.T != TAlt {
			out = append(out, t)
			continue
		}
		var opts [][]HexToken
		var flatten func(t HexToken)
		flatten = func(t HexToken) {
			for _, o := range t.Options {
				o = normalise(o)
				if len(o) == 1 && o[0].T == TAlt {
					flatten(o[0])
				} else {
					opts = append(opts, o)
				}
			}
		}
		flatten(t)
		same := func(a, b HexToken) bool {
			am, bm := a.Mask, b.Mask
			if a.T == TByte {
				am = 0xff
			}
			if b.T == TByte {
				bm = 0xff
			}
			fixed := (a.T == TByte || a.T == TMasked) && (b.T == TByte || b.T == TMasked)
			return fixed && am == bm && a.V&am == b.V&bm
		}
		for { // lift the common first token
			lift := len(opts) > 1
			for _, o := range opts {
				lift = lift && len(o) > 1 && same(o[0], opts[0][0])
			}
			if !lift {
				break
			}
			out = append(out, opts[0][0])
			for i := range opts {
				opts[i] = opts[i][1:]
			}
		}
		if m, ok := asMask(opts); ok {
			out = append(out, m)
		} else {
			out = append(out, HexToken{T: TAlt, Options: opts})
		}
	}
	return out
}

// asMask turns alternatives that are each one byte or masked byte into a single masked
// byte, when the values they allow are exactly those of a mask and not all ASCII.
func asMask(opts [][]HexToken) (HexToken, bool) {
	var allowed [256]bool
	for _, o := range opts {
		if len(o) != 1 || (o[0].T != TByte && o[0].T != TMasked) {
			return HexToken{}, false
		}
		m := o[0].Mask
		if o[0].T == TByte {
			m = 0xff
		}
		for v := 0; v < 256; v++ {
			if byte(v)&m == o[0].V&m {
				allowed[v] = true
			}
		}
	}
	and, or, n, high := byte(0xff), byte(0), 0, false
	for v, ok := range allowed {
		if ok {
			and, or, n = and&byte(v), or|byte(v), n+1
			high = high || v >= 0x80
		}
	}
	mask := ^(and ^ or)
	free := 0
	for b := byte(1); b != 0; b <<= 1 {
		if mask&b == 0 {
			free++
		}
	}
	if !high || n != 1<<free {
		return HexToken{}, false
	}
	return HexToken{T: TMasked, V: and, Mask: mask}, true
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
	for i, b := range bytes {
		m := byte(0xff)
		if masks != nil {
			m = masks[i]
		}
		q += byteQuality(b, m)
		if m == 0xff && !seen[b] {
			seen[b] = true
			unique++
		}
	}
	if unique == 1 {
		switch bytes[0] { // the engine looks at the window's first byte, exact or not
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

// lit is a literal of up to four bytes, packed into one word so that sets of thousands of
// them cost no allocation each: the length above bit 32, the bytes below it, first byte
// highest. Bytes past the fourth are never kept: the engine cuts every literal there.
type lit uint64

func litOf(b []byte) lit {
	l := lit(len(b)) << 32
	for _, c := range b {
		l = l&^0xffffffff | (l&0xffffff)<<8 | lit(c)
	}
	return l
}

func (l lit) len() int { return int(l >> 32) }

// join appends y, and reports whether the result was cut at four bytes.
func (l lit) join(y lit) (lit, bool) {
	n, ny := l.len()+y.len(), uint(y.len())
	v := uint64(uint32(l))<<(8*ny) | uint64(uint32(y))
	if n > atomSize {
		return lit(atomSize)<<32 | lit(uint32(v>>(8*uint(n-atomSize)))), true
	}
	return lit(n)<<32 | lit(v), false
}

// quality is atomQuality of the literal.
func (l lit) quality() int {
	n := l.len()
	if n == 0 {
		return -1 << 31
	}
	var b [atomSize]byte
	for i := 0; i < n; i++ {
		b[i] = byte(l >> (8 * uint(n-1-i)))
	}
	q, unique := 0, 0
	for i := 0; i < n; i++ {
		q += byteQuality(b[i], 0xff)
		first := true
		for j := 0; j < i; j++ {
			first = first && b[j] != b[i]
		}
		if first {
			unique++
		}
	}
	if unique == 1 {
		switch b[0] {
		case 0x00, 0x20, 0x90, 0xcc, 0xff:
			return q - 5
		}
		return q + 2
	}
	return q + 2*unique
}

// A literal set, as the engine's literal extractor returns it for one expression.
type litSet struct {
	lits    []lit
	inexact bool // some literal does not reach the end of what it stands for
	open    bool // nothing usable: a variable jump, or too many literals
	cut     bool // some literal was cut at four bytes while the set was being built
}

func (s litSet) minLen() int {
	n := -1
	for _, l := range s.lits {
		if n < 0 || l.len() < n {
			n = l.len()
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

// maskedLits are the one-byte literals of a masked byte, by value and mask. The slices are
// shared: nothing may write to them.
var (
	maskedMu   sync.Mutex
	maskedLits = map[uint16][]lit{}
)

func maskLits(v, mask byte) []lit {
	k := uint16(v&mask)<<8 | uint16(mask)
	maskedMu.Lock()
	defer maskedMu.Unlock()
	ls, ok := maskedLits[k]
	if !ok {
		for c := 0; c < 256; c++ {
			if byte(c)&mask == v&mask {
				ls = append(ls, lit(1)<<32|lit(c))
			}
		}
		maskedLits[k] = ls
	}
	return ls
}

// extract is the literal set of one expression: its possible first bytes, up to four. The
// literals it returns may be shared and must not be written to.
func extract(e expression) litSet {
	switch {
	case e.run != nil:
		if len(e.run) > atomSize {
			return litSet{lits: []lit{litOf(e.run[:atomSize])}, inexact: true}
		}
		return litSet{lits: []lit{litOf(e.run)}}
	case e.tok.T == TMasked:
		return litSet{lits: maskLits(e.tok.V, e.tok.Mask)}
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
	out := litSet{lits: []lit{0}}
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
	out.inexact, out.cut = out.inexact || out.cut, false
	return out
}

// crossInto is every literal of a followed by every literal of b. Cutting each result at
// four bytes as it is made gives the literals that cutting once at the end would.
func crossInto(a, b litSet) litSet {
	out := litSet{inexact: a.inexact || b.inexact, cut: a.cut, lits: make([]lit, 0, len(a.lits)*len(b.lits))}
	for _, x := range a.lits {
		for _, y := range b.lits {
			l, cut := x.join(y)
			out.lits = append(out.lits, l)
			out.cut = out.cut || cut
		}
	}
	return out
}

// optimize is the engine's optimize_seq: literals that differ only in a last byte taking
// all 256 values become their common prefix, and repeated literals are dropped. It works in
// place and leaves the literals in no particular order; only the set matters to the caller.
func optimize(lits []lit) []lit {
	if len(lits) < 2 {
		return lits
	}
	slices.Sort(lits)
	lits = slices.Compact(lits)
	if len(lits) < 256 {
		return lits
	}
	out := lits[:0]
	for i := 0; i < len(lits); {
		// Sorted, the literals with one prefix and every last byte are 256 neighbours.
		j := i + 1
		for j < len(lits) && lits[j]>>8 == lits[i]>>8 {
			j++
		}
		if n := lits[i].len(); n > 0 && j-i == 256 {
			out = append(out, lit(n-1)<<32|lit(uint32(lits[i])>>8))
		} else {
			out = append(out, lits[i:j]...)
		}
		i = j
	}
	return out
}

// The same instruction skeletons recur in thousands of patterns, and expanding one can
// mean 16384 literals, so the results are remembered by the tokens they came from.
var (
	memoMu   sync.Mutex
	memo     = map[string]atomSet{}
	memoInfo = map[string]seqInfo{}
)

func remembered(key []byte, compute func() atomSet) atomSet {
	memoMu.Lock()
	s, ok := memo[string(key)]
	memoMu.Unlock()
	if ok {
		return s
	}
	s = compute()
	memoMu.Lock()
	if len(memo) > 1<<18 {
		memo = map[string]atomSet{}
	}
	memo[string(key)] = s
	memoMu.Unlock()
	return s
}

func appendKey(k []byte, tokens []HexToken) []byte {
	for _, t := range tokens {
		switch t.T {
		case TByte:
			k = append(k, 'b', t.V)
		case TMasked:
			k = append(k, 'm', t.V&t.Mask, t.Mask)
		case TJump:
			k = append(k, 'j', byte(t.Min), byte(t.Min>>8), byte(t.Max), byte(t.Max>>8))
		case TAlt:
			k = append(k, '(')
			for _, o := range t.Options {
				k = append(appendKey(k, o), '|')
			}
			k = append(k, ')')
		}
	}
	return k
}

func (e expression) appendKey(k []byte) []byte {
	if e.run != nil {
		k = append(k, 'r')
		if len(e.run) > atomSize {
			k = append(append(k, e.run[:atomSize]...), '+')
		} else {
			k = append(k, e.run...)
		}
		return append(k, ';')
	}
	return appendKey(k, []HexToken{e.tok})
}

// atomSet is a candidate set of atoms with what the engine compares them by.
type atomSet struct {
	n, minLen, minQ int
	sumQ            int
	exact           bool
}

// newAtomSet measures the atoms a literal set becomes. It reorders lits and writes to them.
func newAtomSet(lits []lit, exact bool) atomSet {
	lits = optimize(optimize(lits)) // once when the set is built, once when it becomes atoms
	s := atomSet{n: len(lits), minLen: 1 << 30, minQ: 1 << 30, exact: exact}
	for _, l := range lits {
		q := l.quality()
		s.sumQ += q
		if q < s.minQ {
			s.minQ = q
		}
		if l.len() < s.minLen {
			s.minLen = l.len()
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

// seqInfo is what the engine's choice of expressions to join reads of a literal set: its
// counts. The literals themselves are only built for a set of atoms not yet remembered.
type seqInfo struct {
	n, minLen     int
	inexact, open bool
}

func infoOf(s litSet) seqInfo {
	return seqInfo{n: len(s.lits), minLen: s.minLen(), inexact: s.inexact, open: s.open}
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
	infos := make([]seqInfo, len(es))
	sets := make([]*litSet, len(es))
	seq := func(i int) litSet { // the literals of expression i, built when first asked for
		if sets[i] == nil {
			s := extract(es[i])
			sets[i] = &s
		}
		return *sets[i]
	}
	var key []byte
	for i, e := range es {
		switch {
		case e.run != nil: // the best window of the run
			infos[i] = seqInfo{n: 1, minLen: min(len(e.run), atomSize), inexact: len(e.run) > atomSize}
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
			propose(atomSet{n: 1, minLen: hi - lo, minQ: q, sumQ: q, exact: top && len(es) == 1 && len(e.run) <= atomSize})
		case e.tok.T == TMasked:
			lits := maskLits(e.tok.V, e.tok.Mask)
			infos[i] = seqInfo{n: len(lits), minLen: 1}
			if e.tok.Mask != 0 {
				key = append(key[:0], 'm', e.tok.V&e.tok.Mask, e.tok.Mask)
				propose(remembered(key, func() atomSet { return newAtomSet(slices.Clone(lits), false) }))
			}
		case e.tok.T == TAlt:
			key = e.appendKey(append(key[:0], 'u'))
			memoMu.Lock()
			info, ok := memoInfo[string(key[1:])]
			memoMu.Unlock()
			if !ok {
				info = infoOf(seq(i))
				memoMu.Lock()
				if len(memoInfo) > 1<<18 {
					memoInfo = map[string]seqInfo{}
				}
				memoInfo[string(key[1:])] = info
				memoMu.Unlock()
			}
			infos[i] = info
			tok := e.tok
			propose(remembered(key, func() atomSet {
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
			if !info.open {
				key[0] = 'x'
				propose(remembered(key, func() atomSet { return newAtomSet(slices.Clone(seq(i).lits), false) }))
			}
		default:
			infos[i] = seqInfo{minLen: -1, open: true}
		}
	}
	if len(es) < 2 {
		return best
	}
	for i := range es { // concat_seq from each position
		first := infos[i]
		if first.open || (first.n == 256 && first.minLen <= 1) {
			continue
		}
		tail := 0 // expressions at the end that may be empty are not candidates
		for j := len(es) - 1; j > i && !infos[j].open && infos[j].minLen == 0; j-- {
			tail++
		}
		// Which expressions the cross product takes, worked out on counts alone.
		added, total, count, inexact := 0, 0, 1, false
		for _, s := range infos[i : len(es)-tail] {
			if s.open || count*s.n > maxPatternAtoms {
				break
			}
			total += s.minLen
			count *= s.n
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
		key = append(key[:0], 'c')
		if exact {
			key[0] = 'e'
		}
		for _, e := range es[i : i+added] {
			key = e.appendKey(key)
		}
		propose(remembered(key, func() atomSet {
			out := litSet{lits: []lit{0}}
			for j := i; j < i+added; j++ {
				out = crossInto(out, seq(j))
			}
			return newAtomSet(out.lits, exact)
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
