package pipeline

import (
	"errors"
	"fmt"
	"strings"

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
}

type item struct {
	bytes    []byte
	variants []string
	limit    string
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

// oneCase reports whether b is all letters, and all of them of one case.
func oneCase(b []byte) bool {
	upper, lower := 0, 0
	for _, c := range b {
		switch {
		case c >= 'A' && c <= 'Z':
			upper++
		case c >= 'a' && c <= 'z':
			lower++
		default:
			return false
		}
	}
	return len(b) > 0 && (upper == 0 || lower == 0)
}

func flipCase(b []byte) string {
	out := make([]byte, len(b))
	for i, c := range b {
		out[i] = c ^ caseBit
	}
	return string(out)
}

// withoutCaseBit gives the xor ranges for a text pattern that is all letters of one case:
// the modifier's range without key 0x20, under which the pattern would match the same
// text in the other case, which nothing has encoded. ok is false when the range stays.
func withoutCaseBit(p ir.Pattern) (ranges [][2]int, ok bool) {
	m, has := p.Mod(ir.Xor)
	if !has || wideOnly(p) || m.Min > caseBit || m.Max < caseBit || !oneCase(p.Value) {
		return nil, false
	}
	if m.Min < caseBit {
		ranges = append(ranges, [2]int{m.Min, caseBit - 1})
	}
	if m.Max > caseBit {
		ranges = append(ranges, [2]int{caseBit + 1, m.Max})
	}
	return ranges, true
}

// Run applies the pipeline to one input. A step that can't handle the input gives no
// outputs and one diagnostic.
func (pl *Pipeline) Run(input []byte) ([]Output, []diag.Diagnostic) {
	cur := []item{{bytes: input}}
	var emitted []transform.Emitted
	var emittedVariants [][]string
	fail := func(sev string, st Step, err error) ([]Output, []diag.Diagnostic) {
		if errors.As(err, new(transform.SkipError)) {
			sev = diag.Info
		}
		return nil, []diag.Diagnostic{diag.New(sev, "pipeline/apply", "%s: %v", st.Text, err)}
	}
	for _, st := range pl.Steps {
		switch st.T.Kind {
		case transform.Bytes:
			var next []item
			for _, c := range cur {
				if len(c.bytes) < st.T.MinLen {
					return fail(diag.Info, st, fmt.Errorf("needs at least %d bytes, skipped", st.T.MinLen))
				}
				vs, err := st.T.Apply(c.bytes, st.Params)
				if err != nil {
					return fail(diag.Error, st, err)
				}
				for _, v := range vs {
					limit := c.limit
					if v.Limit != "" {
						limit = v.Limit
					}
					next = append(next, item{v.Bytes, join(c.variants, v.Name), limit})
				}
			}
			cur = next
		case transform.Emitter:
			for _, c := range cur {
				if len(c.bytes) < st.T.MinLen {
					return fail(diag.Info, st, fmt.Errorf("needs at least %d bytes, skipped", st.T.MinLen))
				}
				es, err := st.T.Emit(c.bytes, st.Params)
				if err != nil {
					return fail(diag.Error, st, err)
				}
				for _, e := range es {
					emitted = append(emitted, e)
					emittedVariants = append(emittedVariants, join(c.variants, e.Name))
				}
			}
		case transform.Modifier:
			for _, c := range cur {
				if len(c.bytes) < st.T.MinLen {
					return fail(diag.Info, st, fmt.Errorf("needs at least %d bytes, skipped", st.T.MinLen))
				}
			}
		}
	}
	var outs []Output
	if pl.hasEmitter() {
		for i, e := range emitted {
			p := e.Pattern
			p.Mods = ir.SortMods(append(append([]ir.Modifier(nil), p.Mods...), pl.Mods...))
			ds := checkModifiers(ir.Hex, p.Mods, "") // code patterns take only private, even when one renders as text
			if e.Warning != "" {
				ds = append(ds, diag.New(diag.Warning, "stack/partial", "%s", e.Warning))
			}
			outs = append(outs, Output{Pattern: p, Variant: strings.Join(emittedVariants[i], "_"), Limit: e.Limit, Samples: e.Samples, Diagnostics: ds})
		}
		return outs, nil
	}
	var ds []diag.Diagnostic
	for _, c := range cur {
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
		ranges, narrowed := withoutCaseBit(p)
		if !narrowed {
			outs = append(outs, Output{Pattern: p, Variant: strings.Join(c.variants, "_"), Limit: c.limit, Diagnostics: checkValue(p)})
			continue
		}
		ds = append(ds, diag.New(diag.Info, "pipeline/xor-case",
			"%s: XOR with 0x20 only changes the case of letters, so under that key the pattern would match %q, which nothing has encoded: the xor range leaves the key out", pl.Text, flipCase(c.bytes)))
		for _, r := range ranges {
			q := p
			q.Mods = append([]ir.Modifier(nil), p.Mods...)
			for i := range q.Mods {
				if q.Mods[i].Kind == ir.Xor {
					q.Mods[i].Min, q.Mods[i].Max = r[0], r[1]
				}
			}
			v := c.variants
			if len(ranges) > 1 {
				v = join(v, fmt.Sprintf("k%02x_%02x", r[0], r[1]))
			}
			outs = append(outs, Output{Pattern: q, Variant: strings.Join(v, "_"), Limit: c.limit, Diagnostics: checkValue(q)})
		}
	}
	return outs, ds
}
