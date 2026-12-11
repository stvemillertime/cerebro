package pipeline

import (
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/stvemillertime/cerebro/internal/diag"
	"github.com/stvemillertime/cerebro/internal/ir"
	"github.com/stvemillertime/cerebro/internal/transform"
)

// Output is one pattern a pipeline produced for one input.
type Output struct {
	Pattern     ir.Pattern
	Variant     string
	Limit       string // where the pattern can match, when a step said so for this output
	Samples     [][]byte
	Diagnostics []diag.Diagnostic
	// Group is not zero for one part of a group: the outputs of a run with the same Group
	// count only together, all found within Span bytes of one of them, in any order.
	Group, Span int
	// Either is not empty for one part of a pattern that was written as several because a
	// modifier's range had to be divided (xor without key 0x20 is xor(1-31) and
	// xor(33-255)). The outputs of a run with the same Either are one pattern: a string is
	// under one key, so a file that holds it matches one of them and never all.
	Either string
}

type item struct {
	bytes    []byte
	variants []string
	limit    string
	text     bool // the bytes are text in UTF-8: a step that works on characters reads them as such
}

func join(vs []string, v string) []string {
	if v == "" {
		return vs
	}
	return append(append([]string(nil), vs...), v)
}

// xorOfInput reports whether a text pattern with an xor modifier matches the input
// itself: its value is the input XORed with one key k, and k is in the modifier's range.
// Not with wide alone: YARA-X applies xor after widening, to the zero bytes too, so only
// key 0 gives back plain wide text. With ascii next to wide the ASCII form is matched as
// well, and wide protects nothing.
func xorOfInput(p ir.Pattern, input []byte) (byte, bool) {
	m, ok := p.Mod(ir.Xor)
	if !ok || wideOnly(p) || p.Has(ir.Base64) || p.Has(ir.Base64Wide) || len(input) == 0 || len(p.Value) != len(input) {
		return 0, false
	}
	k := p.Value[0] ^ input[0]
	for i, b := range p.Value {
		if b^input[i] != k {
			return 0, false
		}
	}
	return k, int(k) >= m.Min && int(k) <= m.Max
}

func wideOnly(p ir.Pattern) bool { return p.Has(ir.Wide) && !p.Has(ir.Ascii) }

// caseBit is the XOR key that turns a letter into the same letter of the other case.
const caseBit = 0x20

func flipCase(b []byte) string {
	out := make([]byte, len(b))
	for i, c := range b {
		out[i] = c ^ caseBit
	}
	return string(out)
}

// xorRanges gives the xor ranges for a pattern under single-byte XOR without key 0, under
// which the pattern would match itself: that is no encoding. layered says a step before
// the modifier changed the bytes; then a range from key 0 is a second layer, where 0 is
// that step alone, and it stays. With noCase the range also leaves out key 0x20, under
// which text matches its own letters in the other case (VirtualAlloc as vIRTUALaLLOC):
// that is asked for (Pipeline.NoCaseKey), since for a path, an address or a command the
// key is an encoding like any other. A key named on its own is kept. ok is false when the
// range stays as it is; ok with no ranges is a range that held only key 0.
func xorRanges(p ir.Pattern, layered, noCase bool) (ranges [][2]int, ok bool) {
	m, has := p.Mod(ir.Xor)
	if !has || (m.Min == 0 && layered) {
		return nil, false
	}
	lo := max(m.Min, 1)
	if lo > m.Max {
		return nil, true
	}
	if !noCase || lo == m.Max || lo > caseBit || m.Max < caseBit {
		if lo == m.Min {
			return nil, false
		}
		return [][2]int{{lo, m.Max}}, true
	}
	if lo < caseBit {
		ranges = append(ranges, [2]int{lo, caseBit - 1})
	}
	if m.Max > caseBit {
		ranges = append(ranges, [2]int{caseBit + 1, m.Max})
	}
	return ranges, true
}

// caseBitInRange reports whether st is xorb over a range of keys that holds 0x20. As the
// first step it XORs the text itself, where 0x20 only swaps the case of letters, so under
// Pipeline.NoCaseKey that key is left out, as the xor modifier leaves it out (xorRanges).
// A key named on its own is kept, and so is 0x20 in a later layer, where the bytes it
// changes are no text.
func caseBitInRange(st Step) bool {
	r, ok := st.Params["k"].(transform.Range)
	return st.T.ID == "xorb" && ok && r.Min <= caseBit && r.Max >= caseBit
}

// isCaseFlip reports whether out is in with every byte XORed with 0x20.
func isCaseFlip(out, in []byte) bool {
	if len(out) != len(in) {
		return false
	}
	for i := range in {
		if out[i] != in[i]^caseBit {
			return false
		}
	}
	return true
}

// skips counts the variants one step left out of one run, and keeps the first reason.
type skips struct {
	n     int
	first error
	hard  bool // a reason that is not a SkipError: the step failed, it did not decline
}

func (s *skips) add(err error) {
	if s.n == 0 {
		s.first = err
	}
	s.n++
	s.hard = s.hard || !errors.As(err, new(transform.SkipError))
}

// Run applies the pipeline to one input that is text: valid UTF-8 is read as its
// characters by the steps that work on characters. See RunBytes.
func (pl *Pipeline) Run(input []byte) ([]Output, []diag.Diagnostic) {
	return pl.run(input, utf8.Valid(input))
}

// Each is Run, or RunBytes for an input that is bytes, handing over the outputs as they
// are made instead of all at once: one at a time, and the parts of a group together. The
// slice is only good until yield returns. When yield returns false the rest are not made;
// one step can make millions from one input. What the run has to say comes back at the
// end, and belongs before what was handed over.
func (pl *Pipeline) Each(input []byte, bytes bool, yield func([]Output) bool) []diag.Diagnostic {
	return pl.each(input, !bytes && utf8.Valid(input), yield)
}

func (pl *Pipeline) run(input []byte, text bool) ([]Output, []diag.Diagnostic) {
	var outs []Output
	ds := pl.each(input, text, func(o []Output) bool {
		outs = append(outs, o...)
		return true
	})
	return outs, ds
}

// RunBytes applies the pipeline to one input that is bytes and no text (--hex): every
// step takes it byte by byte, whatever the bytes would read as.
func (pl *Pipeline) RunBytes(input []byte) ([]Output, []diag.Diagnostic) {
	return pl.run(input, false)
}

// asBytes is the remark for a step that works on characters and was given bytes outside
// ASCII that are no text any more: it takes them one by one. said keeps it to one a run.
func asBytes(st Step, said *bool) []diag.Diagnostic {
	if *said {
		return nil
	}
	*said = true
	return []diag.Diagnostic{diag.New(diag.Info, "pipeline/bytes-as-characters",
		"%s works on characters, and a step before it has changed the bytes of this text, which has characters outside ASCII: they are no longer UTF-8, so each byte is taken as one character", st.Text)}
}

// each applies the pipeline to one input. A step that can't handle the input gives no
// outputs and one diagnostic. A step that can't handle some of the variants an earlier
// step made leaves those out with one diagnostic, and the others go on: add(1-255) makes
// one variant with a zero byte, and that is no reason to lose the other 254.
func (pl *Pipeline) each(input []byte, text bool, yield func([]Output) bool) []diag.Diagnostic {
	cur := []item{{bytes: input, text: text}}
	// A remark on bytes taken as characters is for text that stopped being text on the
	// way. Bytes given as bytes, and text that never was UTF-8 (which the run reports
	// once for the input), need none.
	said := !text
	var emitted []transform.Emitted
	var emittedVariants [][]string
	var emittedGroup []int
	groups := 0
	var notes []diag.Diagnostic
	// settle is called after a step has seen every variant: left of them went on. It
	// reports the ones left out, and says whether the run ends here.
	settle := func(st Step, sk skips, of, left int) bool {
		switch {
		case sk.n == 0 && left > 0:
			return false
		case left == 0:
			err, sev := sk.first, diag.Error
			if err == nil { // a step that returns nothing and no reason
				err, sev = fmt.Errorf("gives no pattern for this input, skipped"), diag.Info
			} else if !sk.hard {
				sev = diag.Info
			}
			notes = []diag.Diagnostic{diag.New(sev, "pipeline/apply", "%s: %v", st.Text, err)}
			return true
		}
		sev := diag.Info
		if sk.hard {
			sev = diag.Warning
		}
		notes = append(notes, diag.New(sev, "pipeline/variants-skipped", "%s: %d of %d variants of the steps before it left out, the first because: %v", st.Text, sk.n, of, sk.first))
		return false
	}
	tooShort := func(st Step) error {
		return transform.SkipError(fmt.Sprintf("needs at least %d bytes, skipped", st.T.MinLen))
	}
	for si, st := range pl.Steps {
		var sk skips
		dropCase := pl.NoCaseKey && si == 0 && caseBitInRange(st)
		switch st.T.Kind {
		case transform.Bytes:
			var next []item
			for _, c := range cur {
				if len(c.bytes) < st.T.MinLen {
					sk.add(tooShort(st))
					continue
				}
				apply := st.T.Apply
				if c.text {
					apply = st.T.ApplyText
				} else if st.T.CharLevel(st.Params) && transform.NonASCII(c.bytes) {
					notes = append(notes, asBytes(st, &said)...)
				}
				vs, err := apply(c.bytes, st.Params)
				if err != nil {
					sk.add(err)
					continue
				}
				for _, v := range vs {
					if dropCase && isCaseFlip(v.Bytes, c.bytes) {
						notes = append(notes, diag.New(diag.Info, "pipeline/xor-case",
							"%s: XOR with 0x20 only swaps the case of letters, so under that key the pattern would be %q: the range leaves that key out, as asked (--no-xor-case)", st.Text, flipCase(c.bytes)))
						continue
					}
					if v.Note != "" {
						notes = append(notes, diag.New(diag.Info, "pipeline/limit", "%s: %s", st.Text, v.Note))
						continue
					}
					limit := c.limit
					if v.Limit != "" {
						limit = v.Limit
					}
					next = append(next, item{v.Bytes, join(c.variants, v.Name), limit, c.text && st.T.KeepsText})
				}
			}
			if settle(st, sk, len(cur), len(next)) {
				return notes
			}
			cur = next
		case transform.Emitter:
			before := len(emitted)
			for _, c := range cur {
				if len(c.bytes) < st.T.MinLen {
					sk.add(tooShort(st))
					continue
				}
				es, err := st.T.Emit(c.bytes, st.Params)
				if err != nil {
					sk.add(err)
					continue
				}
				groups++
				for _, e := range es {
					emitted = append(emitted, e)
					emittedVariants = append(emittedVariants, join(c.variants, e.Name))
					if e.Span > 0 {
						emittedGroup = append(emittedGroup, groups)
					} else {
						emittedGroup = append(emittedGroup, 0)
					}
				}
			}
			if settle(st, sk, len(cur), len(emitted)-before) {
				return notes
			}
		case transform.Modifier:
			var next []item
			for _, c := range cur {
				if len(c.bytes) < st.T.MinLen {
					sk.add(tooShort(st))
					continue
				}
				next = append(next, c)
			}
			if settle(st, sk, len(cur), len(next)) {
				return notes
			}
			cur = next
		}
	}
	if pl.hasEmitter() {
		var outs []Output // one output, or the parts of one group
		for i, e := range emitted {
			p := e.Pattern
			p.Mods = ir.SortMods(append(append([]ir.Modifier(nil), p.Mods...), pl.Mods...))
			ds := checkModifiers(ir.Hex, p.Mods, "") // code patterns take only private, even when one renders as text
			if e.Warning != "" {
				ds = append(ds, diag.New(diag.Warning, "stack/partial", "%s", e.Warning))
			}
			outs = append(outs, Output{Pattern: p, Variant: strings.Join(emittedVariants[i], "_"), Limit: e.Limit, Samples: e.Samples, Diagnostics: ds, Group: emittedGroup[i], Span: e.Span})
			if g := emittedGroup[i]; g != 0 && i+1 < len(emitted) && emittedGroup[i+1] == g {
				continue
			}
			if !yield(outs) {
				break
			}
			outs = outs[:0]
		}
		return notes
	}
	one := make([]Output, 1)
	give := func(o Output) bool {
		one[0] = o
		return yield(one)
	}
	ds := notes
	var wideStep Step
	for _, st := range pl.Steps {
		if st.T.ID == ir.Wide {
			wideStep = st
		}
	}
	for _, c := range cur {
		if pl.has(ir.Wide) && transform.NonASCII(c.bytes) {
			if c.text {
				o, d := pl.wideText(c)
				ds = append(ds, d...)
				for _, o := range o {
					if !give(o) {
						return ds
					}
				}
				continue
			}
			ds = append(ds, asBytes(wideStep, &said)...)
		}
		if pl.Family != "modifier" && string(c.bytes) == string(input) {
			// e.g. rot5 of a string with no digits, or reverse of a palindrome: the pattern
			// would be the string itself under the modifiers that follow, which those
			// modifiers give on their own.
			ds = append(ds, diag.New(diag.Info, "pipeline/unchanged", "%s leaves this input as it is, skipped", pl.Text))
			continue
		}
		p := ir.Pattern{Kind: ir.Text, Value: c.bytes, Mods: pl.Mods}
		if k, ok := xorOfInput(p, input); ok && pl.Family != "modifier" {
			// e.g. add(96) | xor on lowercase text: adding 0x60 is XOR with 0xa0 there.
			ds = append(ds, diag.New(diag.Info, "pipeline/unchanged",
				"%s is this input XORed with %#02x, which the xor modifier undoes: the pattern would match the plain string, skipped (xor(1-255) covers single-byte XOR)", pl.Text, k))
			continue
		}
		ranges, narrowed := xorRanges(p, string(c.bytes) != string(input), pl.NoCaseKey)
		if !narrowed {
			if !give(Output{Pattern: p, Variant: strings.Join(c.variants, "_"), Limit: c.limit, Diagnostics: checkValue(p)}) {
				return ds
			}
			continue
		}
		m, _ := p.Mod(ir.Xor)
		if len(ranges) == 0 {
			ds = append(ds, diag.New(diag.Info, "pipeline/unchanged", "%s: XOR with 0 leaves this input as it is, skipped", pl.Text))
			continue
		}
		if m.Min == 0 {
			ds = append(ds, diag.New(diag.Info, "pipeline/unchanged", "%s: XOR with 0 leaves this input as it is, so the xor range starts at key 1", pl.Text))
		}
		if len(ranges) > 1 || ranges[0][0] > max(m.Min, 1) || ranges[0][1] < m.Max {
			ds = append(ds, diag.New(diag.Info, "pipeline/xor-case",
				"%s: XOR with 0x20 only swaps the case of letters, so under that key the pattern would match %q: the xor range leaves that key out, as asked (--no-xor-case)", pl.Text, flipCase(c.bytes)))
		}
		for _, r := range ranges {
			q := p
			q.Mods = append([]ir.Modifier(nil), p.Mods...)
			for i := range q.Mods {
				if q.Mods[i].Kind == ir.Xor {
					q.Mods[i].Min, q.Mods[i].Max = r[0], r[1]
				}
			}
			v, either := c.variants, ""
			if len(ranges) > 1 {
				v = join(v, fmt.Sprintf("k%02x_%02x", r[0], r[1]))
				either = "xor:" + strings.Join(c.variants, "_")
			}
			if !give(Output{Pattern: q, Variant: strings.Join(v, "_"), Limit: c.limit, Diagnostics: checkValue(q), Either: either}) {
				return ds
			}
		}
	}
	return ds
}

// wideText gives the patterns for text outside ASCII under the wide modifier. YARA-X
// widens a literal byte by byte, so "é" wide is c3 00 a9 00, which no program holds: the
// pattern is the UTF-16LE text itself, with the modifiers that YARA-X applies after
// widening. With ascii the text as it is makes a second pattern.
func (pl *Pipeline) wideText(c item) ([]Output, []diag.Diagnostic) {
	without := func(kinds ...string) []ir.Modifier {
		var out []ir.Modifier
		for _, m := range pl.Mods {
			drop := false
			for _, k := range kinds {
				drop = drop || m.Kind == k
			}
			if !drop {
				out = append(out, m)
			}
		}
		return out
	}
	var outs []Output
	var ds []diag.Diagnostic
	wide := ir.Pattern{Kind: ir.Text, Value: transform.UTF16LE(c.bytes), Mods: without(ir.Wide, ir.Ascii)}
	variants := c.variants
	if pl.has(ir.Ascii) {
		// Without wide, ascii is what a pattern is anyway: left off, so that the pattern is
		// the one the same pipeline without ascii | wide gives, and the two are merged.
		ascii := ir.Pattern{Kind: ir.Text, Value: c.bytes, Mods: without(ir.Wide, ir.Ascii)}
		outs = append(outs, Output{Pattern: ascii, Variant: strings.Join(c.variants, "_"), Limit: c.limit, Diagnostics: checkValue(ascii)})
		variants = join(variants, "utf16")
	}
	if pl.has(ir.Fullword) {
		ds = append(ds, diag.New(diag.Warning, "pipeline/wide-fullword",
			"%s: the text has characters outside ASCII, so the pattern is its UTF-16LE bytes and not a literal with wide, and fullword then looks at single bytes: it checks the character after the text and not the one before it", pl.Text))
	}
	outs = append(outs, Output{Pattern: wide, Variant: strings.Join(variants, "_"), Limit: c.limit, Diagnostics: checkValue(wide)})
	return outs, ds
}
