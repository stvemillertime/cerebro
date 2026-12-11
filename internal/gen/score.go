package gen

import (
	"fmt"
	"math"
	"math/bits"
	"strings"

	"github.com/stvemillertime/cerebro/internal/ir"
)

// Qualities, worst first.
var Qualities = []string{"weak", "ok", "good"}

func qualityRank(q string) int {
	for i, x := range Qualities {
		if x == q {
			return i
		}
	}
	return -1
}

// Noise is a heuristic hint of how noisy a pattern is likely to be. It is not a measurement.
type Noise struct {
	Length      int      `json:"length"`
	Atom        int      `json:"atom"`      // longest run of fixed bytes; YARA-X wants at least 4
	FixedBits   int      `json:"fixedBits"` // bits the pattern pins down, counting partly masked bytes
	UniqueBytes int      `json:"uniqueBytes"`
	Entropy     float64  `json:"entropy"`  // bits per byte
	Evidence    int      `json:"evidence"` // FixedBits less what letters and modifiers take away; see Score
	Quality     string   `json:"quality"`
	Reasons     []string `json:"reasons"`
}

// minCodeBits is the fewest fixed bits a code pattern without a 4-byte atom may have and
// not be rated weak: about four characters' worth of load-and-store instructions.
const minCodeBits = 128

// A pattern is rated by its evidence: the bits a match pins down. A letter of a text
// pattern counts 6 bits and not 8, because text is everywhere in files and a run of letters
// is found in it far more often than a run of arbitrary bytes. nocase gives a bit back for
// every letter, and an xor range gives back the bits of its key, since the pattern matches
// under any of them.
//
// The thresholds come from scanning 2,150 system binaries (1.2 GB) with the default set for
// fourteen strings of 4 to 12 bytes. Every pattern that matched a file had under 36 bits by
// this count: four bytes of any kind, five letters ("hconn"), and four- and five-byte text
// under xor. No pattern of six letters or more matched anything.
//
// Text that is nothing but hex digits counts 4 bits a byte: it is one of sixteen
// characters at each place, and files are full of such runs (hashes, addresses, tables of
// numbers), so "3132333435", the hex of 12345, is found in them far more often than ten
// arbitrary bytes. In either case costs such text nothing more. And a pattern that is one
// short unit repeated (abcabcabcabc, or the encoding of a repeated string) counts its unit
// once: a file that repeats the unit at all tends to repeat it many times.
const (
	letterBits   = 6
	hexDigitBits = 4
	minEvidence  = 36 // below this a pattern is weak: six letters, or five bytes that are not letters
	goodEvidence = 64 // and from here, with eight fixed bytes in a row, it is good
)

func isLetter(b byte) bool { return b|0x20 >= 'a' && b|0x20 <= 'z' }

func isHexDigit(b byte) bool { return b >= '0' && b <= '9' || b|0x20 >= 'a' && b|0x20 <= 'f' }

// allHexDigits reports whether b is text made only of hex digits, which text made only of
// digits is too.
func allHexDigits(b []byte) bool {
	for _, c := range b {
		if !isHexDigit(c) {
			return false
		}
	}
	return len(b) > 0
}

// period is the length of the unit b is a repetition of, when it holds the unit at least
// twice over (a last copy may be cut short); otherwise len(b).
func period(b []byte) int {
next:
	for p := 1; p <= len(b)/2; p++ {
		for i := p; i < len(b); i++ {
			if b[i] != b[i-p] {
				continue next
			}
		}
		return p
	}
	return len(b)
}

var commonTokens = map[string]bool{}

func init() {
	for _, t := range strings.Fields("about admin alert array begin bool buffer byte char class close code config const count data date debug default delete " +
		"device double error event exit false file float format function handle header http https index info input install " +
		"items key length line list load local log main memory message name null number object open option output page path " +
		"print process public read result return root script search server service session size start state static status " +
		"string system temp test text this time title true type update user value version void while window windows write") {
		commonTokens[t] = true
	}
}

func entropy(b []byte) float64 {
	if len(b) == 0 {
		return 0
	}
	var counts [256]int
	for _, c := range b {
		counts[c]++
	}
	h := 0.0
	for _, c := range counts {
		if c > 0 {
			p := float64(c) / float64(len(b))
			h -= p * math.Log2(p)
		}
	}
	return math.Round(h*100) / 100
}

type hexStats struct {
	length      int
	fixed       []byte
	atom        int
	lead, trail int
	allFixed    bool
	bits        int // fixed bits; an alternation counts its weakest option
}

// stats walks a hex pattern. An alternation whose options are all fixed bytes continues
// the surrounding run by its shortest option; any other alternation breaks the run and
// counts only the atom every option can supply.
func stats(tokens []ir.HexToken) hexStats {
	s := hexStats{allFixed: true}
	run := 0
	extend := func(n int) {
		run += n
		if s.allFixed {
			s.lead = run
		}
		s.atom = max(s.atom, run)
	}
	for _, t := range tokens {
		switch t.T {
		case ir.TByte:
			s.length++
			s.fixed = append(s.fixed, t.V)
			s.bits += 8
			extend(1)
		case ir.TMasked:
			s.length++
			s.bits += bits.OnesCount8(t.Mask)
			run, s.allFixed = 0, false
		case ir.TJump:
			s.length += t.Min
			run, s.allFixed = 0, false
		case ir.TAlt:
			minLen, minLead, minAtom, minTrail, all := math.MaxInt, math.MaxInt, math.MaxInt, math.MaxInt, true
			minBits := math.MaxInt
			for i, o := range t.Options {
				os := stats(o)
				if i == 0 {
					s.fixed = append(s.fixed, os.fixed...)
				}
				minLen, minLead, minAtom, minTrail = min(minLen, os.length), min(minLead, os.lead), min(minAtom, os.atom), min(minTrail, os.trail)
				all = all && os.allFixed
				minBits = min(minBits, os.bits)
			}
			s.length += minLen
			s.bits += minBits
			if all {
				extend(minLen)
				continue
			}
			s.atom = max(s.atom, run+minLead, minAtom)
			if s.allFixed {
				s.lead = run + minLead
			}
			s.allFixed = false
			run = minTrail
			s.atom = max(s.atom, run)
		}
	}
	s.trail = run
	return s
}

// Score rates a pattern by what its own bytes and modifiers say. The input it was derived
// from plays no part: a long encoding of a short or common word is as selective as its
// length makes it.
func Score(p ir.Pattern) Noise {
	var fixed []byte
	n := Noise{Reasons: []string{}}
	if p.Kind == ir.Text {
		fixed = p.Value
		n.Atom, n.Length, n.FixedBits = len(p.Value), len(p.Value), 8*len(p.Value)
	} else {
		s := stats(p.Tokens)
		fixed, n.Atom, n.Length, n.FixedBits = s.fixed, s.atom, s.length, s.bits
	}
	n.Evidence = n.FixedBits
	var short []string // what the evidence was counted down for, for the reason
	// A unit repeated is counted once, whatever kind of bytes it is made of.
	unit := len(fixed)
	if p.Kind == ir.Text || n.Atom == n.Length {
		if unit = period(fixed); unit < len(fixed) {
			n.Evidence = 8 * unit
			short = append(short, fmt.Sprintf("the same %d byte(s) repeated", unit))
		}
	}
	if p.Kind == ir.Text {
		letters := 0
		for _, b := range p.Value[:unit] {
			if isLetter(b) {
				letters++
			}
		}
		if allHexDigits(p.Value) {
			n.Evidence = hexDigitBits * unit
			short = append(short, "all hex digits")
		} else {
			n.Evidence -= (8 - letterBits) * letters
			if letters == unit && letters > 0 {
				short = append(short, "all letters")
			}
			if p.Has(ir.Nocase) && letters > 0 {
				n.Evidence -= letters
				short = append(short, "in either case")
			}
		}
		if m, ok := p.Mod(ir.Xor); ok && m.Max > m.Min {
			keys := m.Max - m.Min + 1
			n.Evidence -= bits.Len(uint(keys - 1))
			short = append(short, fmt.Sprintf("under any of %d xor keys", keys))
		}
	}
	n.Quality = "ok"
	if n.Atom >= 8 && n.Evidence >= goodEvidence {
		n.Quality = "good"
	}
	weak := func(why string) { n.Reasons = append(n.Reasons, why); n.Quality = "weak" }
	switch {
	case p.Kind == ir.Hex && n.Atom < 4 && n.Atom >= 2 && n.FixedBits >= minCodeBits:
		// Code patterns on fixed-width instruction sets rarely have four fixed bytes in a
		// row, because register and offset fields cut into every word. Enough fixed bits
		// spread over the pattern still make it selective.
	case n.Atom < 4 && p.Kind == ir.Hex:
		weak(fmt.Sprintf("only %d fixed byte(s) in a row and %d fixed bits in all", n.Atom, n.FixedBits))
	case n.Atom < 4:
		weak(fmt.Sprintf("only %d fixed byte(s) in a row", n.Atom))
	case n.Evidence < minEvidence:
		weak(fmt.Sprintf("%s: too little to tell a match from chance", strings.Join(append([]string{fmt.Sprintf("only %d byte(s)", n.Length)}, short...), ", ")))
	}
	n.Entropy = entropy(fixed)
	if len(fixed) >= 4 && n.Entropy < 1.5 {
		weak(fmt.Sprintf("low entropy (%v bits/byte)", n.Entropy))
	}
	// A common word is weak where the file would hold it as it reads: as the pattern's own
	// text, not encoded by a modifier.
	if p.Kind == ir.Text && !p.Has(ir.Xor) && !p.Has(ir.Base64) && !p.Has(ir.Base64Wide) {
		if t := strings.ToLower(strings.TrimSpace(string(p.Value))); commonTokens[t] {
			weak(fmt.Sprintf("%q is a common token", strings.TrimSpace(string(p.Value))))
		}
	}
	seen := map[byte]bool{}
	for _, b := range fixed {
		seen[b] = true
	}
	n.UniqueBytes = len(seen)
	return n
}
