package gen

import (
	"fmt"
	"math"
	"math/bits"
	"strings"

	"github.com/stvemillertime/Cerebro-NG/internal/ir"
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
	Entropy     float64  `json:"entropy"` // bits per byte
	Quality     string   `json:"quality"`
	Reasons     []string `json:"reasons"`
}

// minCodeBits is the fewest fixed bits a code pattern without a 4-byte atom may have and
// not be rated weak: about four characters' worth of load-and-store instructions.
const minCodeBits = 128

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

// Score rates a pattern. plain is the input value it was derived from.
func Score(p ir.Pattern, plain string) Noise {
	var fixed []byte
	n := Noise{Reasons: []string{}}
	if p.Kind == ir.Text {
		fixed = p.Value
		n.Atom, n.Length, n.FixedBits = len(p.Value), len(p.Value), 8*len(p.Value)
	} else {
		s := stats(p.Tokens)
		fixed, n.Atom, n.Length, n.FixedBits = s.fixed, s.atom, s.length, s.bits
	}
	n.Quality = "good"
	if n.Atom < 8 {
		n.Quality = "ok"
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
	}
	n.Entropy = entropy(fixed)
	if len(fixed) >= 4 && n.Entropy < 1.5 {
		weak(fmt.Sprintf("low entropy (%v bits/byte)", n.Entropy))
	}
	if t := strings.ToLower(strings.TrimSpace(plain)); commonTokens[t] {
		weak(fmt.Sprintf("%q is a common token", strings.TrimSpace(plain)))
	}
	seen := map[byte]bool{}
	for _, b := range fixed {
		seen[b] = true
	}
	n.UniqueBytes = len(seen)
	return n
}
